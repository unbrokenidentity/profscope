use crate::analyzer::is_focused_symbol;
use crate::parser::{
    parse_bottom_up, parse_threads, parse_top_functions, BottomUpEntry, RawAnnotation,
    RawThreadDump, ThreadInfo,
};
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct RawProfileData {
    pub profile_path: String,
    pub target_tail: Option<String>,
    pub threads: Vec<RawThreadDump>,
}

struct SessionGuard {
    session_id: String,
}

impl SessionGuard {
    fn new() -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let session_id = format!("profscope-{}-{ts}", std::process::id());
        Self { session_id }
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let _ = run_tool("profiler-cli", &["stop", "--session", &self.session_id]);
    }
}

pub fn record_with_samply(output: &Path, target: &[String]) -> Result<Option<String>> {
    let out_str = output.to_string_lossy();
    let mut args = vec!["record", "-s", "-o", &out_str, "--"];
    for part in target {
        args.push(part.as_str());
    }

    eprintln!("[profscope] Recording with samply -> {}", output.display());

    let mut cmd = spawn_command("samply", &args)?;
    cmd.stdout(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("failed to execute `samply` (is it in PATH?)")?;

    let stdout_pipe = child.stdout.take();
    let reader = std::thread::spawn(move || -> String {
        let mut buf = String::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_string(&mut buf);
        }
        buf
    });

    let status = child.wait().context("failed to wait for `samply`")?;
    let captured_stdout = reader.join().unwrap_or_default();

    if !status.success() {
        bail!("samply exited with status {status}");
    }

    Ok(extract_tail(&captured_stdout, 3))
}

#[allow(clippy::too_many_arguments)]
pub fn collect_profile(
    profile_path: &Path,
    target_tail: Option<String>,
    thread_override: Option<&str>,
    top_threads: usize,
    focus: Option<&str>,
    annotate_count: usize,
    include_asm: bool,
    annotate_lines: usize,
) -> Result<RawProfileData> {
    if !profile_path.exists() {
        bail!("profile file not found: {}", profile_path.display());
    }

    let guard = SessionGuard::new();
    let sid = &guard.session_id;
    let path_str = profile_path.to_string_lossy();

    eprintln!("[profscope] Loading profile & symbol server...");
    run_checked(
        "profiler-cli",
        &["load", &path_str, "--with-samply", "--session", sid],
    )?;

    let info_out = run_checked("profiler-cli", &["profile", "info", "--session", sid])?;
    let all_threads = parse_threads(&info_out);

    let selected = pick_threads(&all_threads, thread_override, top_threads)?;
    let mut dumps = Vec::with_capacity(selected.len());

    for th in selected {
        eprintln!(
            "[profscope] Inspecting {} ({}, {:.1}ms)...",
            th.handle, th.name, th.cpu_ms
        );
        run_checked(
            "profiler-cli",
            &["thread", "select", &th.handle, "--session", sid],
        )?;

        let samples_out = run_checked(
            "profiler-cli",
            &["thread", "samples", "--limit", "250", "--session", sid],
        )?;
        let bottom_up_full = run_checked(
            "profiler-cli",
            &[
                "thread",
                "samples-bottom-up",
                "--max-lines",
                "1000",
                "--session",
                sid,
            ],
        )?;
        let top_down_full = run_checked(
            "profiler-cli",
            &[
                "thread",
                "samples-top-down",
                "--max-lines",
                "300",
                "--session",
                sid,
            ],
        )?;

        let bottom_up_entries = parse_bottom_up(&bottom_up_full);
        let annotations = if annotate_count > 0 {
            collect_annotations(
                sid,
                &bottom_up_entries,
                focus,
                annotate_count,
                include_asm,
                annotate_lines,
            )
        } else {
            Vec::new()
        };

        dumps.push(RawThreadDump {
            info: th,
            inclusive_funcs: parse_top_functions(&samples_out),
            bottom_up_entries,
            top_down_excerpt: top_down_full,
            bottom_up_excerpt: bottom_up_full,
            annotations,
        });
    }

    Ok(RawProfileData {
        profile_path: path_str.into_owned(),
        target_tail,
        threads: dumps,
    })
}

fn collect_annotations(
    sid: &str,
    entries: &[BottomUpEntry],
    focus: Option<&str>,
    count: usize,
    include_asm: bool,
    max_lines: usize,
) -> Vec<RawAnnotation> {
    let mode = if include_asm { "all" } else { "src" };
    let mut out = Vec::new();
    let mut seen_handles = HashSet::new();
    let mut seen_sources = HashSet::new();
    let max_attempts = count * 4;

    let mut candidates: Vec<&BottomUpEntry> = entries
        .iter()
        .filter(|e| is_focused_symbol(&e.name, focus))
        .collect();
    candidates.sort_by(|a, b| b.self_pct.total_cmp(&a.self_pct));

    for entry in candidates.into_iter().take(max_attempts) {
        if out.len() >= count {
            break;
        }
        if !seen_handles.insert(entry.handle.clone()) {
            continue;
        }

        let res = run_tool(
            "profiler-cli",
            &[
                "function",
                "annotate",
                &entry.handle,
                "--mode",
                mode,
                "--context",
                "2",
                "--session",
                sid,
            ],
        );

        let raw_text = match res {
            Ok(output) if output.status.success() => {
                let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if text.is_empty() {
                    continue;
                }
                text
            }
            _ => continue,
        };

        if !include_asm {
            if let Some(src_file) = extract_source_file(&raw_text) {
                if !seen_sources.insert(src_file) {
                    continue;
                }
            }
        }

        let body = format_hottest_annotation(&raw_text, max_lines);
        out.push(RawAnnotation {
            handle: entry.handle.clone(),
            name: entry.name.clone(),
            self_pct: entry.self_pct,
            total_pct: entry.total_pct,
            body,
        });
    }

    out
}

fn extract_source_file(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix("Source file:"))
        .map(|s| s.trim().to_string())
}

fn format_hottest_annotation(raw: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = raw.lines().collect();

    let hdr_idx = lines
        .iter()
        .position(|l| l.contains("Line") && l.contains("Self") && l.contains("Total"));

    let Some(table_hdr_idx) = hdr_idx else {
        return lines.into_iter().take(max_lines).collect::<Vec<_>>().join("\n");
    };

    let hdr_line = lines[table_hdr_idx];
    let Some(line_col_end) = hdr_line.find("Line").map(|i| i + 4) else {
        return lines.into_iter().take(max_lines).collect::<Vec<_>>().join("\n");
    };
    let Some(self_col_end) = hdr_line.find("Self").map(|i| i + 4) else {
        return lines.into_iter().take(max_lines).collect::<Vec<_>>().join("\n");
    };
    let Some(total_col_end) = hdr_line.find("Total").map(|i| i + 5) else {
        return lines.into_iter().take(max_lines).collect::<Vec<_>>().join("\n");
    };

    let sep_idx = lines
        .iter()
        .enumerate()
        .skip(table_hdr_idx + 1)
        .find(|(_, l)| l.trim_start().starts_with('─') || l.trim_start().starts_with("---"))
        .map(|(i, _)| i)
        .unwrap_or(table_hdr_idx);

    let mut header_out: Vec<String> = Vec::new();
    for line in &lines[..=sep_idx] {
        let t = line.trim();
        if t.starts_with("[Thread:")
            || t.starts_with("Function ")
            || t.starts_with("Thread:")
            || t.starts_with("Mode:")
            || t.starts_with("Showing:")
            || t.is_empty()
        {
            continue;
        }
        header_out.push((*line).to_string());
    }

    let mut hunks: Vec<Hunk> = Vec::new();
    let mut cur: Vec<&str> = Vec::new();

    for &line in &lines[sep_idx + 1..] {
        if line.trim() == "..." {
            if !cur.is_empty() {
                hunks.push(score_hunk(&cur, line_col_end, self_col_end, total_col_end));
                cur.clear();
            }
        } else {
            cur.push(line);
        }
    }
    if !cur.is_empty() {
        hunks.push(score_hunk(&cur, line_col_end, self_col_end, total_col_end));
    }

    if hunks.is_empty() {
        return lines.into_iter().take(max_lines).collect::<Vec<_>>().join("\n");
    }

    hunks.sort_by(|a, b| (b.self_sum, b.total_sum).cmp(&(a.self_sum, a.total_sum)));

    let mut out = header_out;
    let mut first = true;
    for hunk in hunks {
        let extra = hunk.lines.len() + usize::from(!first);
        if !first && out.len() + extra > max_lines {
            break;
        }
        if !first {
            out.push("       ...".to_string());
        }
        for l in hunk.lines {
            out.push(l.to_string());
        }
        first = false;
        if out.len() >= max_lines {
            break;
        }
    }

    out.into_iter().take(max_lines).collect::<Vec<_>>().join("\n")
}

fn score_hunk<'a>(
    hunk_lines: &[&'a str],
    line_col_end: usize,
    self_col_end: usize,
    total_col_end: usize,
) -> Hunk<'a> {
    let mut self_sum = 0u64;
    let mut total_sum = 0u64;

    for line in hunk_lines {
        self_sum += parse_col_u64(line, line_col_end, self_col_end);
        total_sum += parse_col_u64(line, self_col_end, total_col_end);
    }

    Hunk {
        self_sum,
        total_sum,
        lines: hunk_lines.to_vec(),
    }
}

fn parse_col_u64(line: &str, start: usize, end: usize) -> u64 {
    let slice: String = line.chars().skip(start).take(end.saturating_sub(start)).collect();
    let cleaned = slice.trim().replace(',', "");
    cleaned.parse::<u64>().unwrap_or(0)
}

struct Hunk<'a> {
    self_sum: u64,
    total_sum: u64,
    lines: Vec<&'a str>,
}

fn extract_tail(text: &str, max_lines: usize) -> Option<String> {
    let non_empty: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty.is_empty() {
        return None;
    }
    let start = non_empty.len().saturating_sub(max_lines);
    Some(non_empty[start..].join("\n"))
}

fn pick_threads(
    threads: &[ThreadInfo],
    override_handle: Option<&str>,
    top_n: usize,
) -> Result<Vec<ThreadInfo>> {
    if let Some(handle) = override_handle {
        if let Some(found) = threads.iter().find(|t| t.handle == handle) {
            return Ok(vec![found.clone()]);
        }
        return Ok(vec![ThreadInfo {
            handle: handle.to_string(),
            name: "manual".to_string(),
            cpu_ms: 0.0,
        }]);
    }

    if threads.is_empty() {
        bail!("no threads found in `profiler-cli profile info` output");
    }

    let mut sorted = threads.to_vec();
    sorted.sort_by(|a, b| b.cpu_ms.total_cmp(&a.cpu_ms));

    let active: Vec<ThreadInfo> = sorted.iter().filter(|t| t.cpu_ms > 0.0).cloned().collect();
    let pool = if active.is_empty() { sorted } else { active };

    Ok(pool.into_iter().take(top_n.max(1)).collect())
}

fn run_checked(bin: &str, args: &[&str]) -> Result<String> {
    let output = run_tool(bin, args)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "`{bin} {}` failed ({}): {}",
            args.join(" "),
            output.status,
            stderr.trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_tool(bin: &str, args: &[&str]) -> Result<Output> {
    spawn_command(bin, args)?
        .output()
        .with_context(|| format!("failed to read output from `{bin}`"))
}

fn spawn_command(bin: &str, args: &[&str]) -> Result<Command> {
    let mut cmd = Command::new(bin);
    cmd.args(args);

    #[cfg(windows)]
    if !bin.ends_with(".cmd") && !bin.ends_with(".exe") {
        let probe = Command::new(bin).arg("--version").output();
        if let Err(err) = probe {
            if err.kind() == ErrorKind::NotFound {
                let mut fallback = Command::new(format!("{bin}.cmd"));
                fallback.args(args);
                return Ok(fallback);
            }
        }
    }

    #[cfg(not(windows))]
    let _ = ErrorKind::NotFound;

    Ok(cmd)
}