use crate::analyzer::{DiffReport, ProfileReport};
use crate::cli::OutputFormat;
use anyhow::Result;
use std::fmt::Write;

pub fn render_profile(report: &ProfileReport, format: OutputFormat) -> Result<String> {
    match format {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(report)?),
        OutputFormat::Md => Ok(render_profile_md(report)),
        OutputFormat::Txt => Ok(render_profile_txt(report)),
    }
}

pub fn render_diff(diff: &DiffReport, format: OutputFormat) -> Result<String> {
    match format {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(diff)?),
        OutputFormat::Md => Ok(render_diff_md(diff)),
        OutputFormat::Txt => Ok(render_diff_txt(diff)),
    }
}

fn render_profile_md(report: &ProfileReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Profile Summary: `{}`\n", report.profile_path);

    if let Some(tail) = &report.target_tail {
        let _ = writeln!(out, "**Target output (tail):**\n```text\n{tail}\n```\n");
    }

    if report.missing_symbols {
        let _ = writeln!(
            out,
            "> **Warning:** Binary appears stripped/missing debug symbols (`fun_*`). Add `debug = 1` under `[profile.release]` in the target `Cargo.toml` to resolve module and function names.\n"
        );
    }

    for t in &report.threads {
        let _ = writeln!(
            out,
            "## Thread `{}` ({}) -- CPU: {:.1} ms\n",
            t.handle, t.name, t.cpu_ms
        );

        let _ = writeln!(out, "### Component Breakdown (by Self CPU %)");
        let _ = writeln!(out, "| Component | Self % | Max Total % | Funcs | Top Function |");
        let _ = writeln!(out, "|---|---:|---:|---:|---|");
        for c in t.components.iter().take(20) {
            let _ = writeln!(
                out,
                "| `{}` | {:.1}% | {:.1}% | {} | `{}` |",
                c.name, c.self_pct, c.max_total_pct, c.func_count, c.top_function
            );
        }

        let _ = writeln!(out, "\n### Hot Functions (Self %)");
        let _ = writeln!(out, "| Handle | Function | Component | Self % | Total % |");
        let _ = writeln!(out, "|---|---|---|---:|---:|");
        for f in &t.hot_self_functions {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | {:.1}% | {:.1}% |",
                f.handle, f.name, f.component, f.self_pct, f.total_pct
            );
        }

        if !t.hot_total_functions.is_empty() {
            let _ = writeln!(out, "\n### Top Inclusive Functions (Total %)");
            let _ = writeln!(out, "| Handle | Function | Component | Total % |");
            let _ = writeln!(out, "|---|---|---|---:|");
            for f in &t.hot_total_functions {
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | `{}` | {:.1}% |",
                    f.handle, f.name, f.component, f.total_pct
                );
            }
        }

        if !t.annotations.is_empty() {
            let _ = writeln!(out, "\n### Hot Source Annotations");
            for a in &t.annotations {
                let _ = writeln!(
                    out,
                    "\n#### `{}` (`{}` -- self: {:.1}%, total: {:.1}%)\n```text\n{}\n```",
                    a.name, a.handle, a.self_pct, a.total_pct, a.body
                );
            }
        }

        if !t.top_down_excerpt.is_empty() {
            let _ = writeln!(
                out,
                "\n### Call Tree (Top-Down)\n```text\n{}\n```",
                t.top_down_excerpt
            );
        }
        if !t.bottom_up_excerpt.is_empty() {
            let _ = writeln!(
                out,
                "\n### Call Tree (Bottom-Up)\n```text\n{}\n```",
                t.bottom_up_excerpt
            );
        }
        out.push('\n');
    }

    out
}

fn render_profile_txt(report: &ProfileReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "PROFILE: {}", report.profile_path);
    if let Some(tail) = &report.target_tail {
        let _ = writeln!(out, "\n[Target Output Tail]\n{tail}");
    }
    if report.missing_symbols {
        let _ = writeln!(
            out,
            "\nWARNING: Binary missing debug symbols (fun_*). Enable `[profile.release] debug = 1`."
        );
    }

    for t in &report.threads {
        let _ = writeln!(
            out,
            "\n=== THREAD {} ({}) | CPU: {:.1} ms ===",
            t.handle, t.name, t.cpu_ms
        );
        let _ = writeln!(out, "\n[Components by Self %]");
        for c in t.components.iter().take(20) {
            let _ = writeln!(
                out,
                "  {:<28} self: {:>5.1}%  max_total: {:>5.1}%  top: {}",
                c.name, c.self_pct, c.max_total_pct, c.top_function
            );
        }

        let _ = writeln!(out, "\n[Hot Functions by Self %]");
        for f in &t.hot_self_functions {
            let _ = writeln!(
                out,
                "  {:<7} self: {:>5.1}%  total: {:>5.1}%  [{}]  {}",
                f.handle, f.self_pct, f.total_pct, f.component, f.name
            );
        }

        if !t.annotations.is_empty() {
            let _ = writeln!(out, "\n[Hot Source Annotations]");
            for a in &t.annotations {
                let _ = writeln!(
                    out,
                    "\n--- {} ({} | self: {:.1}%) ---\n{}",
                    a.name, a.handle, a.self_pct, a.body
                );
            }
        }

        if !t.top_down_excerpt.is_empty() {
            let _ = writeln!(out, "\n[Top-Down]\n{}", t.top_down_excerpt);
        }
        if !t.bottom_up_excerpt.is_empty() {
            let _ = writeln!(out, "\n[Bottom-Up]\n{}", t.bottom_up_excerpt);
        }
    }

    out
}

fn render_diff_md(diff: &DiffReport) -> String {
    let mut out = String::new();
    let cpu_delta = diff.after_cpu_ms - diff.before_cpu_ms;
    let _ = writeln!(out, "# Profile Diff (`{}`)\n", diff.thread_name);
    let _ = writeln!(
        out,
        "- Before: `{}` ({:.1} ms)\n- After: `{}` ({:.1} ms, {:+.1} ms)",
        diff.before_path, diff.before_cpu_ms, diff.after_path, diff.after_cpu_ms, cpu_delta
    );
    if let (Some(bn), Some(an), Some(pct)) = (diff.before_nps, diff.after_nps, diff.nps_delta_pct) {
        let _ = writeln!(out, "- Speed: `{bn} nps` -> `{an} nps` (**{:+.1}%**)", pct);
    }
    if let (Some(bt), Some(at)) = (&diff.before_target_tail, &diff.after_target_tail) {
        let _ = writeln!(
            out,
            "- Before output: `{}`\n- After output: `{}`",
            bt.replace('\n', " | "),
            at.replace('\n', " | ")
        );
    }
    out.push('\n');

    let _ = writeln!(out, "## Component Deltas");
    let _ = writeln!(out, "| Component | Before % | After % | Delta % | Before ms | After ms | Delta ms |");
    let _ = writeln!(out, "|---|---:|---:|---:|---:|---:|---:|");
    for c in &diff.components {
        let _ = writeln!(
            out,
            "| `{}` | {:.1}% | {:.1}% | {:+.1}% | {:.1} | {:.1} | {:+.1} |",
            c.name, c.before_self, c.after_self, c.delta_self, c.before_ms, c.after_ms, c.delta_ms
        );
    }

    if !diff.functions.is_empty() {
        let _ = writeln!(out, "\n## Function Deltas (Self %)");
        let _ = writeln!(out, "| Function | Before | After | Delta |");
        let _ = writeln!(out, "|---|---:|---:|---:|");
        for f in &diff.functions {
            let _ = writeln!(
                out,
                "| `{}` | {:.1}% | {:.1}% | {:+.1}% |",
                f.name, f.before_self, f.after_self, f.delta_self
            );
        }
    }

    out
}

fn render_diff_txt(diff: &DiffReport) -> String {
    let mut out = String::new();
    let cpu_delta = diff.after_cpu_ms - diff.before_cpu_ms;
    let _ = writeln!(
        out,
        "DIFF ({}) | {:.1} ms -> {:.1} ms ({:+.1} ms)",
        diff.thread_name, diff.before_cpu_ms, diff.after_cpu_ms, cpu_delta
    );
    if let (Some(bn), Some(an), Some(pct)) = (diff.before_nps, diff.after_nps, diff.nps_delta_pct) {
        let _ = writeln!(out, "NPS: {bn} -> {an} ({:+.1}%)", pct);
    }

    let _ = writeln!(out, "\n[Components]");
    for c in &diff.components {
        let _ = writeln!(
            out,
            "  {:<28} {:>5.1}% -> {:>5.1}% ({:>+6.1}%) | {:>6.1}ms -> {:>6.1}ms ({:>+6.1}ms)",
            c.name,
            c.before_self,
            c.after_self,
            c.delta_self,
            c.before_ms,
            c.after_ms,
            c.delta_ms
        );
    }

    let _ = writeln!(out, "\n[Functions]");
    for f in &diff.functions {
        let _ = writeln!(
            out,
            "  {:>5.1}% -> {:>5.1}% ({:>+6.1}%)  {}",
            f.before_self, f.after_self, f.delta_self, f.name
        );
    }

    out
}