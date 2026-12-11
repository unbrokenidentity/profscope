use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone)]
pub struct ThreadInfo {
    pub handle: String,
    pub name: String,
    pub cpu_ms: f64,
}

#[derive(Debug, Clone)]
pub struct FuncSample {
    pub handle: String,
    pub name: String,
    pub total_pct: f64,
    pub self_pct: f64,
    pub samples: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct BottomUpCaller {
    pub indent_cols: usize,
    pub is_branch: bool,
    pub name: String,
    pub total_pct: f64,
}

#[derive(Debug, Clone)]
pub struct BottomUpEntry {
    pub handle: String,
    pub name: String,
    pub total_pct: f64,
    pub self_pct: f64,
    pub callers: Vec<BottomUpCaller>,
}

#[derive(Debug, Clone)]
pub struct RawAnnotation {
    pub handle: String,
    pub name: String,
    pub self_pct: f64,
    pub total_pct: f64,
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct RawThreadDump {
    pub info: ThreadInfo,
    pub inclusive_funcs: Vec<FuncSample>,
    pub bottom_up_entries: Vec<BottomUpEntry>,
    pub top_down_excerpt: String,
    pub bottom_up_excerpt: String,
    pub annotations: Vec<RawAnnotation>,
}

pub fn parse_threads(info_text: &str) -> Vec<ThreadInfo> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^\s*(t-\d+):\s*(.+?)\s*(?:\[tid\s+\d+\]\s*)?-\s*([0-9.]+)(ms|s)\b").unwrap()
    });

    let mut out = Vec::new();
    for line in info_text.lines() {
        if let Some(caps) = re.captures(line) {
            let val: f64 = caps[3].parse().unwrap_or(0.0);
            let cpu_ms = if &caps[4] == "s" { val * 1000.0 } else { val };
            out.push(ThreadInfo {
                handle: caps[1].to_string(),
                name: caps[2].trim().to_string(),
                cpu_ms,
            });
        }
    }
    out
}

pub fn parse_top_functions(samples_text: &str) -> Vec<FuncSample> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^\s*(f-\d+)\.\s+(.+?)\s+-\s+total:\s*(\d+)\s*\(([0-9.]+)%\)").unwrap()
    });

    let mut out = Vec::new();
    for line in samples_text.lines() {
        if let Some(caps) = re.captures(line) {
            out.push(FuncSample {
                handle: caps[1].to_string(),
                name: caps[2].trim().to_string(),
                samples: caps[3].parse().ok(),
                total_pct: caps[4].parse().unwrap_or(0.0),
                self_pct: 0.0,
            });
        }
    }
    out
}

pub fn parse_bottom_up(text: &str) -> Vec<BottomUpEntry> {
    static FRAME_RE: OnceLock<Regex> = OnceLock::new();
    let frame_re = FRAME_RE.get_or_init(|| {
        Regex::new(
            r"^(?P<prefix>.*?)(?P<fid>f-\d+)\.\s+(?P<name>.+?)\s+\[total:\s*(?P<total>[0-9.]+)%,\s*self:\s*(?P<self>[0-9.]+)%\]",
        )
        .unwrap()
    });

    let mut out: Vec<BottomUpEntry> = Vec::new();

    for line in text.lines() {
        let Some(caps) = frame_re.captures(line) else {
            continue;
        };

        let prefix = &caps["prefix"];
        let fid = caps["fid"].to_string();
        let name = caps["name"].trim().to_string();
        let total_pct: f64 = caps["total"].parse().unwrap_or(0.0);
        let self_pct: f64 = caps["self"].parse().unwrap_or(0.0);

        if prefix.is_empty() {
            out.push(BottomUpEntry {
                handle: fid,
                name,
                total_pct,
                self_pct,
                callers: Vec::new(),
            });
        } else if let Some(last_root) = out.last_mut() {
            let is_branch = prefix.ends_with("├─ ") || prefix.ends_with("└─ ");
            last_root.callers.push(BottomUpCaller {
                indent_cols: prefix.chars().count(),
                is_branch,
                name,
                total_pct,
            });
        }
    }

    out
}