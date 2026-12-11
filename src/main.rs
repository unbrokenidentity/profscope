mod analyzer;
mod cli;
mod parser;
mod report;
mod runner;

use analyzer::{build_report, diff_reports, ProfileReport};
use anyhow::{Context, Result};
use clap::Parser;
use cli::{Cli, Commands, OutputFormat};
use report::{render_diff, render_profile};
use std::fs;
use std::path::{Path, PathBuf};

fn main() -> Result<()> {
    let cli = Cli::parse_from(preprocess_args());

    match cli.command {
        Commands::Run {
            output,
            mut analyze,
            target,
        } => {
            if analyze.focus.is_none() && !analyze.no_focus {
                if let Some(stem) = Path::new(&target[0]).file_stem().and_then(|s| s.to_str()) {
                    analyze.focus = Some(stem.replace('-', "_"));
                }
            }
            let tail = runner::record_with_samply(&output, &target)?;
            execute_analyze(&output, tail, &analyze)
        }
        Commands::Analyze { profile, analyze } => execute_analyze(&profile, None, &analyze),
        Commands::Diff {
            before,
            after,
            format,
            min_delta,
            report_file,
            quiet,
        } => {
            let before_rep: ProfileReport = read_json(&before)?;
            let after_rep: ProfileReport = read_json(&after)?;
            let diff = diff_reports(&before_rep, &after_rep, min_delta)?;
            let rendered = render_diff(&diff, format)?;
            emit_output(&rendered, report_file.as_deref(), quiet)
        }
    }
}

fn preprocess_args() -> Vec<String> {
    let mut args: Vec<String> = std::env::args().collect();
    if args.len() > 1 {
        let first = args[1].as_str();
        let is_known = matches!(
            first,
            "run" | "analyze" | "diff" | "help" | "-h" | "--help" | "-V" | "--version"
        );
        if !is_known {
            args.insert(1, "run".to_string());
        }
    }
    args
}

fn execute_analyze(
    profile_path: &Path,
    target_tail: Option<String>,
    opts: &cli::AnalyzeOpts,
) -> Result<()> {
    let raw = runner::collect_profile(
        profile_path,
        target_tail,
        opts.thread.as_deref(),
        opts.top_threads,
        opts.focus.as_deref(),
        opts.annotate,
        opts.asm,
        opts.annotate_lines,
    )?;

    let report = build_report(raw, opts);

    if let Some(json_path) = &opts.save_json {
        let json = serde_json::to_string_pretty(&report)?;
        fs::write(json_path, json)
            .with_context(|| format!("failed to write {}", json_path.display()))?;
        eprintln!("[profscope] Saved snapshot -> {}", json_path.display());
    }

    let default_report = match opts.format {
        OutputFormat::Md => Some(PathBuf::from("report.md")),
        OutputFormat::Txt => Some(PathBuf::from("report.txt")),
        OutputFormat::Json => None,
    };
    let report_path = if opts.no_report {
        None
    } else {
        opts.report_file.clone().or(default_report)
    };

    let rendered = render_profile(&report, opts.format)?;
    emit_output(&rendered, report_path.as_deref(), opts.quiet)
}

fn emit_output(content: &str, report_file: Option<&Path>, quiet: bool) -> Result<()> {
    if let Some(path) = report_file {
        fs::write(path, content)
            .with_context(|| format!("failed to write {}", path.display()))?;
        eprintln!("[profscope] Wrote report -> {}", path.display());
    }
    if !quiet {
        print!("{content}");
    }
    Ok(())
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let content =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_str(&content).with_context(|| format!("invalid JSON in {}", path.display()))
}