use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "profscope",
    version,
    about = "Component-level CPU profiler summary"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// record a command with samply and analyze the profile (default if omitted)
    Run {
        #[arg(short, long, default_value = "profile.json.gz")]
        output: PathBuf,

        #[command(flatten)]
        analyze: AnalyzeOpts,

        /// command and arguments to profile
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        target: Vec<String>,
    },

    /// analyze an existing samply profile (.json / .json.gz)
    Analyze {
        profile: PathBuf,

        #[command(flatten)]
        analyze: AnalyzeOpts,
    },

    /// compare two saved json snapshots (before vs after)
    Diff {
        before: PathBuf,
        after: PathBuf,

        #[arg(short, long, value_enum, default_value_t = OutputFormat::Md)]
        format: OutputFormat,

        /// minimum absolute self % delta to display
        #[arg(long, default_value_t = 0.2)]
        min_delta: f64,

        #[arg(short = 'r', long = "report-file")]
        report_file: Option<PathBuf>,

        #[arg(short = 'q', long)]
        quiet: bool,
    },
}

#[derive(Args, Debug, Clone)]
pub struct AnalyzeOpts {
    /// crate/namespace prefix to focus
    #[arg(long)]
    pub focus: Option<String>,

    /// disable automatic --focus inference from the binary name
    #[arg(long)]
    pub no_focus: bool,

    /// module nesting depth for component grouping
    #[arg(long, default_value_t = 2)]
    pub depth: usize,

    /// explicit thread handle (eg t-4) auto selects hottest threads if omitted
    #[arg(long)]
    pub thread: Option<String>,

    /// number of hottest threads to analyze when --thread is omitted
    #[arg(long, default_value_t = 1)]
    pub top_threads: usize,

    /// max lines to keep from compressed top-down and bottom-up call trees
    #[arg(long, default_value_t = 40)]
    pub tree_lines: usize,

    /// number of top hot app functions to annotate with source lines (0 to disable)
    #[arg(long, default_value_t = 3)]
    pub annotate: usize,

    /// include assembly instructions alongside source lines in annotations
    #[arg(long)]
    pub asm: bool,

    /// max lines per annotated function block
    #[arg(long, default_value_t = 35)]
    pub annotate_lines: usize,

    #[arg(short, long, value_enum, default_value_t = OutputFormat::Md)]
    pub format: OutputFormat,

    /// report output path (defaults to report.md / report.txt)
    #[arg(short = 'r', long = "report-file")]
    pub report_file: Option<PathBuf>,

    /// do not write report.md / report.txt to disk
    #[arg(long)]
    pub no_report: bool,

    /// save structured json snapshot for later diff runs
    #[arg(short = 's', long = "save-json")]
    pub save_json: Option<PathBuf>,

    /// suppress printing the report to stdout
    #[arg(short = 'q', long)]
    pub quiet: bool,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Md,
    Txt,
    Json,
}