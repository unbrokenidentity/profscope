use crate::cli::AnalyzeOpts;
use crate::parser::{BottomUpEntry, RawThreadDump};
use crate::runner::RawProfileData;
use anyhow::{bail, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileReport {
    pub profile_path: String,
    pub target_tail: Option<String>,
    pub missing_symbols: bool,
    pub threads: Vec<ThreadReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadReport {
    pub handle: String,
    pub name: String,
    pub cpu_ms: f64,
    pub components: Vec<ComponentStats>,
    pub hot_self_functions: Vec<FuncEntry>,
    pub hot_total_functions: Vec<FuncEntry>,
    pub annotations: Vec<FuncAnnotation>,
    pub top_down_excerpt: String,
    pub bottom_up_excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentStats {
    pub name: String,
    pub self_pct: f64,
    pub max_total_pct: f64,
    pub func_count: usize,
    pub top_function: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuncEntry {
    pub handle: String,
    pub name: String,
    pub component: String,
    pub self_pct: f64,
    pub total_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuncAnnotation {
    pub handle: String,
    pub name: String,
    pub self_pct: f64,
    pub total_pct: f64,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub before_path: String,
    pub after_path: String,
    pub before_target_tail: Option<String>,
    pub after_target_tail: Option<String>,
    pub before_nps: Option<u64>,
    pub after_nps: Option<u64>,
    pub nps_delta_pct: Option<f64>,
    pub thread_name: String,
    pub before_cpu_ms: f64,
    pub after_cpu_ms: f64,
    pub components: Vec<ComponentDelta>,
    pub functions: Vec<FuncDelta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentDelta {
    pub name: String,
    pub before_self: f64,
    pub after_self: f64,
    pub delta_self: f64,
    pub before_ms: f64,
    pub after_ms: f64,
    pub delta_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuncDelta {
    pub name: String,
    pub before_self: f64,
    pub after_self: f64,
    pub delta_self: f64,
}

pub fn is_focused_symbol(raw_name: &str, focus: Option<&str>) -> bool {
    let comp = extract_component(raw_name, focus, 2);
    !is_non_app_component(&comp)
}

pub fn build_report(raw: RawProfileData, opts: &AnalyzeOpts) -> ProfileReport {
    let threads: Vec<ThreadReport> = raw
        .threads
        .into_iter()
        .map(|dump| analyze_thread(dump, opts.focus.as_deref(), opts.depth, opts.tree_lines))
        .collect();

    let missing_symbols = detect_missing_symbols(&threads);

    ProfileReport {
        profile_path: raw.profile_path,
        target_tail: raw.target_tail,
        missing_symbols,
        threads,
    }
}

fn detect_missing_symbols(threads: &[ThreadReport]) -> bool {
    let mut total = 0usize;
    let mut unnamed = 0usize;
    for t in threads {
        for f in &t.hot_self_functions {
            total += 1;
            if is_unnamed_addr(&f.name) {
                unnamed += 1;
            }
        }
    }
    total > 0 && unnamed * 2 >= total
}

fn is_unnamed_addr(name: &str) -> bool {
    name.strip_prefix("fun_")
        .map(|hex| !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or(false)
}

fn analyze_thread(
    dump: RawThreadDump,
    focus: Option<&str>,
    depth: usize,
    tree_lines: usize,
) -> ThreadReport {
    struct Acc {
        self_pct: f64,
        max_total_pct: f64,
        func_count: usize,
        top_function: String,
        top_self: f64,
    }

    let mut comp_map: HashMap<String, Acc> = HashMap::new();
    let mut hot_self = Vec::new();

    let mut add_component_share = |comp: String, self_share: f64, total_pct: f64, fn_name: String| {
        if self_share <= 0.0 {
            return;
        }
        let acc = comp_map.entry(comp).or_insert_with(|| Acc {
            self_pct: 0.0,
            max_total_pct: 0.0,
            func_count: 0,
            top_function: fn_name.clone(),
            top_self: -1.0,
        });
        acc.self_pct += self_share;
        if total_pct > acc.max_total_pct {
            acc.max_total_pct = total_pct;
        }
        acc.func_count += 1;
        if self_share > acc.top_self {
            acc.top_function = fn_name;
            acc.top_self = self_share;
        }
    };

    for entry in &dump.bottom_up_entries {
        let comp = extract_component(&entry.name, focus, depth);
        let short_name = shorten_symbol(&entry.name);

        hot_self.push(FuncEntry {
            handle: entry.handle.clone(),
            name: short_name.clone(),
            component: comp.clone(),
            self_pct: round2(entry.self_pct),
            total_pct: round2(entry.total_pct),
        });

        if focus.is_some() && is_non_app_component(&comp) {
            let attributions = attribute_to_focused_callers(entry, focus, depth);
            let mut attributed_sum = 0.0;

            for (caller_comp, caller_fn, pct) in attributions {
                let share = pct.min((entry.self_pct - attributed_sum).max(0.0));
                if share > 0.0 {
                    attributed_sum += share;
                    add_component_share(caller_comp, share, pct, caller_fn);
                }
            }

            let remainder = (entry.self_pct - attributed_sum).max(0.0);
            if remainder >= 0.05 {
                add_component_share(comp, remainder, entry.total_pct, short_name);
            }
        } else {
            add_component_share(comp, entry.self_pct, entry.total_pct, short_name);
        }
    }

    let mut components: Vec<ComponentStats> = comp_map
        .into_iter()
        .map(|(name, acc)| ComponentStats {
            name,
            self_pct: round2(acc.self_pct),
            max_total_pct: round2(acc.max_total_pct),
            func_count: acc.func_count,
            top_function: acc.top_function,
        })
        .collect();

    components.sort_by(|a, b| b.self_pct.total_cmp(&a.self_pct));
    hot_self.sort_by(|a, b| b.self_pct.total_cmp(&a.self_pct));
    hot_self.truncate(20);

    let mut hot_total: Vec<FuncEntry> = dump
        .inclusive_funcs
        .into_iter()
        .filter(|f| f.name != "(root)")
        .filter_map(|f| {
            let component = extract_component(&f.name, focus, depth);
            if is_non_app_component(&component) {
                return None;
            }
            Some(FuncEntry {
                handle: f.handle,
                name: shorten_symbol(&f.name),
                component,
                self_pct: round2(f.self_pct),
                total_pct: round2(f.total_pct),
            })
        })
        .collect();
    hot_total.sort_by(|a, b| b.total_pct.total_cmp(&a.total_pct));
    hot_total.truncate(20);

    let annotations = dump
        .annotations
        .into_iter()
        .map(|a| FuncAnnotation {
            handle: a.handle,
            name: shorten_symbol(&a.name),
            self_pct: round2(a.self_pct),
            total_pct: round2(a.total_pct),
            body: a.body,
        })
        .collect();

    let trimmed_top_down = trim_top_down_startup(&dump.top_down_excerpt, focus);

    ThreadReport {
        handle: dump.info.handle,
        name: dump.info.name,
        cpu_ms: round2(dump.info.cpu_ms),
        components,
        hot_self_functions: hot_self,
        hot_total_functions: hot_total,
        annotations,
        top_down_excerpt: compress_recursion(&trimmed_top_down, tree_lines),
        bottom_up_excerpt: compress_recursion(&dump.bottom_up_excerpt, tree_lines),
    }
}

fn trim_top_down_startup(tree: &str, focus: Option<&str>) -> String {
    static FRAME_RE: OnceLock<Regex> = OnceLock::new();
    let frame_re = FRAME_RE.get_or_init(|| {
        Regex::new(r"^(?P<prefix>.*?)f-\d+\.\s+(?P<name>.+?)\s+\[total:").unwrap()
    });

    let lines: Vec<&str> = tree.lines().collect();
    let first_frame_idx = lines.iter().position(|l| frame_re.is_match(l));
    let Some(start_idx) = first_frame_idx else {
        return tree.to_string();
    };

    let first_app_idx = lines[start_idx..]
        .iter()
        .position(|l| {
            frame_re
                .captures(l)
                .map(|c| is_focused_symbol(&c["name"], focus))
                .unwrap_or(false)
        })
        .map(|rel| start_idx + rel);

    let Some(app_idx) = first_app_idx else {
        return tree.to_string();
    };

    if app_idx <= start_idx + 1 {
        return tree.to_string();
    }

    let skipped = app_idx - start_idx;
    let mut out = Vec::with_capacity(lines.len() - skipped + 1);
    out.extend_from_slice(&lines[..start_idx]);
    let marker = format!(".. [skipped {skipped} startup/std frames]");
    out.push(&marker);
    out.extend_from_slice(&lines[app_idx..]);
    out.join("\n")
}

fn attribute_to_focused_callers(
    entry: &BottomUpEntry,
    focus: Option<&str>,
    depth: usize,
) -> Vec<(String, String, f64)> {
    let mut out = Vec::new();
    let mut covered_indent: Option<usize> = None;

    for caller in &entry.callers {
        if caller.is_branch {
            if covered_indent.is_some_and(|cov| caller.indent_cols <= cov) {
                covered_indent = None;
            }
        } else if covered_indent.is_some_and(|cov| caller.indent_cols < cov) {
            covered_indent = None;
        }

        if covered_indent.is_some() {
            continue;
        }

        let comp = extract_component(&caller.name, focus, depth);
        if !is_non_app_component(&comp) {
            out.push((comp, shorten_symbol(&caller.name), caller.total_pct));
            covered_indent = Some(caller.indent_cols);
        }
    }

    out
}

fn is_non_app_component(comp: &str) -> bool {
    comp.starts_with('[')
}

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

fn compress_recursion(tree: &str, max_lines: usize) -> String {
    static FRAME_RE: OnceLock<Regex> = OnceLock::new();
    let frame_re = FRAME_RE.get_or_init(|| {
        Regex::new(r"^(?P<prefix>.*?)(?P<fid>f-\d+)\.\s+(?P<name>.+?)\s+\[total:\s*(?P<total>[0-9.]+)%,\s*self:\s*(?P<self>[0-9.]+)%\]").unwrap()
    });

    struct Run {
        fid: String,
        name: String,
        prefix: String,
        first_line: String,
        first_total: f64,
        last_total: f64,
        self_sum: f64,
        count: usize,
    }

    let mut out: Vec<String> = Vec::new();
    let mut active: Option<Run> = None;

    let flush = |run: Run, dest: &mut Vec<String>| {
        dest.push(run.first_line);
        if run.count > 1 {
            dest.push(format!(
                "{}.. [collapsed {} repeated recursive frames of {} ({:.1}% -> {:.1}%, self sum: {:.1}%)]",
                run.prefix,
                run.count - 1,
                shorten_symbol(&run.name),
                run.first_total,
                run.last_total,
                run.self_sum
            ));
        }
    };

    for line in tree.lines() {
        if let Some(caps) = frame_re.captures(line) {
            let fid = caps["fid"].to_string();
            let name = caps["name"].to_string();
            let total: f64 = caps["total"].parse().unwrap_or(0.0);
            let self_pct: f64 = caps["self"].parse().unwrap_or(0.0);

            if let Some(ref mut run) = active {
                if run.fid == fid && run.name == name {
                    run.count += 1;
                    run.last_total = total;
                    run.self_sum += self_pct;
                    continue;
                }
            }

            if let Some(prev) = active.take() {
                flush(prev, &mut out);
            }

            active = Some(Run {
                fid,
                name,
                prefix: caps["prefix"].to_string(),
                first_line: line.to_string(),
                first_total: total,
                last_total: total,
                self_sum: 0.0,
                count: 1,
            });
        } else {
            if let Some(prev) = active.take() {
                flush(prev, &mut out);
            }
            out.push(line.to_string());
        }
    }

    if let Some(prev) = active.take() {
        flush(prev, &mut out);
    }

    out.into_iter().take(max_lines).collect::<Vec<_>>().join("\n")
}

pub fn diff_reports(
    before: &ProfileReport,
    after: &ProfileReport,
    min_delta: f64,
) -> Result<DiffReport> {
    let b_thread = before
        .threads
        .first()
        .ok_or_else(|| anyhow::anyhow!("`before` report has no threads"))?;

    let a_thread = after
        .threads
        .iter()
        .find(|t| t.name == b_thread.name)
        .or_else(|| after.threads.first())
        .ok_or_else(|| anyhow::anyhow!("`after` report has no threads"))?;

    if before.threads.is_empty() || after.threads.is_empty() {
        bail!("cannot diff empty profile reports");
    }

    let b_comps: HashMap<&str, f64> = b_thread
        .components
        .iter()
        .map(|c| (c.name.as_str(), c.self_pct))
        .collect();
    let a_comps: HashMap<&str, f64> = a_thread
        .components
        .iter()
        .map(|c| (c.name.as_str(), c.self_pct))
        .collect();

    let mut all_comp_names: Vec<String> = b_comps
        .keys()
        .chain(a_comps.keys())
        .map(|s| (*s).to_string())
        .collect();
    all_comp_names.sort();
    all_comp_names.dedup();

    let mut comp_deltas: Vec<ComponentDelta> = all_comp_names
        .into_iter()
        .filter_map(|name| {
            let b = *b_comps.get(name.as_str()).unwrap_or(&0.0);
            let a = *a_comps.get(name.as_str()).unwrap_or(&0.0);
            let delta = round2(a - b);
            if delta.abs() >= min_delta {
                let b_ms = round2(b_thread.cpu_ms * b / 100.0);
                let a_ms = round2(a_thread.cpu_ms * a / 100.0);
                Some(ComponentDelta {
                    name,
                    before_self: round2(b),
                    after_self: round2(a),
                    delta_self: delta,
                    before_ms: b_ms,
                    after_ms: a_ms,
                    delta_ms: round2(a_ms - b_ms),
                })
            } else {
                None
            }
        })
        .collect();
    comp_deltas.sort_by(|x, y| y.delta_ms.abs().total_cmp(&x.delta_ms.abs()));

    let b_funcs: HashMap<&str, f64> = b_thread
        .hot_self_functions
        .iter()
        .map(|f| (f.name.as_str(), f.self_pct))
        .collect();
    let a_funcs: HashMap<&str, f64> = a_thread
        .hot_self_functions
        .iter()
        .map(|f| (f.name.as_str(), f.self_pct))
        .collect();

    let mut all_func_names: Vec<String> = b_funcs
        .keys()
        .chain(a_funcs.keys())
        .map(|s| (*s).to_string())
        .collect();
    all_func_names.sort();
    all_func_names.dedup();

    let mut func_deltas: Vec<FuncDelta> = all_func_names
        .into_iter()
        .filter_map(|name| {
            let b = *b_funcs.get(name.as_str()).unwrap_or(&0.0);
            let a = *a_funcs.get(name.as_str()).unwrap_or(&0.0);
            let delta = round2(a - b);
            if delta.abs() >= min_delta {
                Some(FuncDelta {
                    name,
                    before_self: round2(b),
                    after_self: round2(a),
                    delta_self: delta,
                })
            } else {
                None
            }
        })
        .collect();
    func_deltas.sort_by(|x, y| y.delta_self.abs().total_cmp(&x.delta_self.abs()));
    func_deltas.truncate(20);

    let before_nps = before.target_tail.as_deref().and_then(extract_nps);
    let after_nps = after.target_tail.as_deref().and_then(extract_nps);
    let nps_delta_pct = match (before_nps, after_nps) {
        (Some(b), Some(a)) if b > 0 => Some(round2(((a as f64 - b as f64) / b as f64) * 100.0)),
        _ => None,
    };

    Ok(DiffReport {
        before_path: before.profile_path.clone(),
        after_path: after.profile_path.clone(),
        before_target_tail: before.target_tail.clone(),
        after_target_tail: after.target_tail.clone(),
        before_nps,
        after_nps,
        nps_delta_pct,
        thread_name: a_thread.name.clone(),
        before_cpu_ms: round2(b_thread.cpu_ms),
        after_cpu_ms: round2(a_thread.cpu_ms),
        components: comp_deltas,
        functions: func_deltas,
    })
}

fn extract_nps(tail: &str) -> Option<u64> {
    static BENCH_NPS: OnceLock<Regex> = OnceLock::new();
    static UCI_NPS: OnceLock<Regex> = OnceLock::new();
    let bench_re = BENCH_NPS.get_or_init(|| Regex::new(r"(?i)\b(\d+)\s+nps\b").unwrap());
    let uci_re = UCI_NPS.get_or_init(|| Regex::new(r"(?i)\bnps\s+(\d+)\b").unwrap());

    for line in tail.lines().rev() {
        if let Some(c) = bench_re.captures(line) {
            return c[1].parse().ok();
        }
        if let Some(c) = uci_re.captures(line) {
            return c[1].parse().ok();
        }
    }
    None
}

pub fn extract_component(raw_name: &str, focus: Option<&str>, depth: usize) -> String {
    let (lib, sym) = match raw_name.split_once('!') {
        Some((l, s)) => (Some(l.trim()), s.trim()),
        None => (None, raw_name.trim()),
    };

    if let Some(lib_name) = lib {
        if is_os_library(lib_name) {
            return format!("[os:{lib_name}]");
        }
    }

    let cleaned = clean_rust_path(sym);
    let parts: Vec<&str> = cleaned.split("::").filter(|p| !p.is_empty()).collect();

    if parts.is_empty() {
        return lib
            .map(|l| format!("[lib:{l}]"))
            .unwrap_or_else(|| "[unknown]".to_string());
    }

    let first = parts[0];
    if first == "core" {
        if parts.get(1).copied() == Some("core_arch") {
            return "[simd]".to_string();
        }
        if parts.get(1).copied() == Some("sync") && parts.get(2).copied() == Some("atomic") {
            return "[atomic]".to_string();
        }
    }
    if matches!(first, "std" | "core" | "alloc") {
        return "[std]".to_string();
    }

    if let Some(prefix) = focus {
        let matches_focus = first.eq_ignore_ascii_case(prefix)
            || lib
                .map(|l| l.to_ascii_lowercase().contains(&prefix.to_ascii_lowercase()))
                .unwrap_or(false);
        if !matches_focus {
            return "[external]".to_string();
        }
    }

    let take_n = depth.max(1).min(parts.len());
    parts[..take_n].join("::")
}

fn clean_rust_path(sym: &str) -> String {
    static HASH_RE: OnceLock<Regex> = OnceLock::new();
    let hash_re = HASH_RE.get_or_init(|| Regex::new(r"::h[0-9a-f]{16}$").unwrap());

    let mut s = hash_re.replace(sym, "").into_owned();

    if let Some(rest) = s.strip_prefix('<') {
        if let Some(end_idx) = rest.find('>') {
            let inner = &rest[..end_idx];
            let target_type = inner.split(" as ").next().unwrap_or(inner).trim();
            let tail = &rest[end_idx + 1..];
            s = format!("{target_type}{tail}");
        }
    }

    let mut out = String::with_capacity(s.len());
    let mut angle_depth = 0usize;
    for ch in s.chars() {
        match ch {
            '<' => angle_depth += 1,
            '>' => angle_depth = angle_depth.saturating_sub(1),
            _ if angle_depth == 0 => out.push(ch),
            _ => {}
        }
    }

    out.trim_end_matches("::").to_string()
}

fn shorten_symbol(raw_name: &str) -> String {
    static HASH_RE: OnceLock<Regex> = OnceLock::new();
    let hash_re = HASH_RE.get_or_init(|| Regex::new(r"::h[0-9a-f]{16}$").unwrap());

    let sym = raw_name
        .split_once('!')
        .map(|(_, s)| s.trim())
        .unwrap_or(raw_name.trim());
    hash_re.replace(sym, "").into_owned()
}

fn is_os_library(lib: &str) -> bool {
    let lower = lib.to_ascii_lowercase();
    lower.contains("ntdll")
        || lower.contains("kernel32")
        || lower.contains("kernelbase")
        || lower.contains("ucrtbase")
        || lower.contains("vcruntime")
        || lower.contains("msvcrt")
        || lower.starts_with("libc.")
        || lower.starts_with("libpthread")
        || lower.starts_with("libm.")
        || lower.starts_with("libsystem")
}