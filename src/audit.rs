//! Journal of what was asked and what happened. It never holds a value.

use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct Audit {
    path: PathBuf,
}

impl Audit {
    pub fn new(dir: &Path) -> Audit {
        Audit {
            path: dir.join("audit.jsonl"),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(&self, op: &str, refs: &[String], target: &str, outcome: &str, extra: Value) {
        let line = json!({
            "ts": crate::now(),
            "time": crate::model::fmt_time(crate::now()),
            "op": op,
            "refs": refs,
            "target": target,
            "outcome": outcome,
            "cwd": std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default(),
            "extra": extra,
        });
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(f, "{line}");
        }
    }
}
