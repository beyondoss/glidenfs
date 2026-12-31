//! `status.json` in the state folder: how the run is going, replaced whole
//! each minute, and when it ends or fails. `run.sh status` reads it.
use crate::common::put;
use std::{
    fmt::Write as _,
    fs, io,
    os::unix::fs::MetadataExt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) enum Json {
    Null,
    Number(u64),
    /// Thousandths, said with a point.
    Thousandths(u64),
    Text(String),
    List(Vec<Json>),
    Map(Vec<(String, Json)>),
}

pub(crate) fn text(said: impl Into<String>) -> Json {
    Json::Text(said.into())
}

pub(crate) fn map<const N: usize>(fields: [(&str, Json); N]) -> Json {
    Json::Map(fields.map(|(k, v)| (k.to_owned(), v)).into())
}

fn quoted(said: &str, into: &mut String) {
    into.push('"');
    for c in said.chars() {
        match c {
            '"' | '\\' => into.extend(['\\', c]),
            '\n' => into.push_str("\\n"),
            c if c.is_control() => {
                let _ = write!(into, "\\u{:04x}", u32::from(c));
            }
            c => into.push(c),
        }
    }
    into.push('"');
}

impl Json {
    fn write(&self, into: &mut String) {
        match self {
            Self::Null => into.push_str("null"),
            Self::Number(n) => {
                let _ = write!(into, "{n}");
            }
            Self::Thousandths(n) => {
                let _ = write!(into, "{}.{:03}", n / 1000, n % 1000);
            }
            Self::Text(said) => quoted(said, into),
            Self::List(all) => {
                into.push('[');
                for (i, one) in all.iter().enumerate() {
                    into.push_str(if i > 0 { "," } else { "" });
                    one.write(into);
                }
                into.push(']');
            }
            Self::Map(all) => {
                into.push('{');
                for (i, (name, one)) in all.iter().enumerate() {
                    into.push_str(if i > 0 { ",\n" } else { "" });
                    quoted(name, into);
                    into.push(':');
                    one.write(into);
                }
                into.push('}');
            }
        }
    }
}

pub(crate) fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Replace `status.json` in `folder`, stamped with the time.
pub(crate) fn status<const N: usize>(folder: &Path, fields: [(&str, Json); N]) -> io::Result<()> {
    let Json::Map(mut all) = map(fields) else {
        return Ok(());
    };
    all.insert(0, ("written_at".to_owned(), Json::Number(unix_seconds())));
    let mut said = String::new();
    Json::Map(all).write(&mut said);
    put(&folder.join("status.json"), said.as_bytes())
}

/// Bytes of the disk a file or a folder of ordinary files takes.
pub(crate) fn disk(path: &Path) -> u64 {
    let Ok(of) = fs::symlink_metadata(path) else {
        return 0;
    };
    let under = if of.is_dir() {
        fs::read_dir(path).map_or(0, |all| all.flatten().map(|e| disk(&e.path())).sum())
    } else {
        0
    };
    of.blocks() * 512 + under
}
