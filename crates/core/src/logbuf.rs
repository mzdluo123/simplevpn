//! In-memory log for the diagnostics export. It never holds keys, passwords, domains or target
//! addresses: only this project's crates are recorded, and they do not log such data.

use std::{collections::VecDeque, fmt::Write, sync::Mutex};

use log::{LevelFilter, Log, Metadata, Record};
use tunnel_proto::http::unix_now;

const MAX_LINES: usize = 1000;

struct LogBuffer(Mutex<VecDeque<String>>);

static BUFFER: LogBuffer = LogBuffer(Mutex::new(VecDeque::new()));

impl Log for LogBuffer {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target().starts_with("tunnel_")
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format!("{} {:5} {}", unix_now(), record.level(), record.args());
        let mut lines = self.0.lock().unwrap();
        if lines.len() == MAX_LINES {
            lines.pop_front();
        }
        lines.push_back(line);
    }

    fn flush(&self) {}
}

/// Installs the buffer as the process logger. Harmless if another logger is installed.
pub fn install() {
    if log::set_logger(&BUFFER).is_ok() {
        log::set_max_level(LevelFilter::Info);
    }
}

pub fn export() -> String {
    let lines = BUFFER.0.lock().unwrap();
    let mut text = String::new();
    for line in lines.iter() {
        let _ = writeln!(text, "{line}");
    }
    text
}
