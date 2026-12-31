//! What outlives the machine's run: the seed, how far the schedule is, and the
//! totals of every part, in a folder of a few MB that can be copied off while
//! the soak runs. `--resume` goes on from it with a fresh tree.
use crate::common::{fail, put};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

/// Totals by name: `seed`, `lend`, `full`, `part`, `scheduled`, `seconds`,
/// `checkpoints`, `cpu_us`, `written`, `fault <kind>`, `count <program>
/// <kind>`, `applied <mount>`.
#[derive(Clone, Default)]
pub(crate) struct State {
    pub(crate) folder: PathBuf,
    pub(crate) totals: BTreeMap<String, u64>,
}

impl State {
    pub(crate) fn load(folder: &Path) -> io::Result<Self> {
        let path = folder.join("state");
        let said = fs::read_to_string(&path)
            .map_err(|e| fail(format!("no state to resume in {}: {e}", folder.display())))?;
        let totals = said
            .lines()
            .map(|line| {
                let (name, n) = line.rsplit_once(' ')?;
                Some((name.to_owned(), n.parse().ok()?))
            })
            .collect::<Option<_>>()
            .ok_or_else(|| fail(format!("{} is not a state", path.display())))?;
        Ok(Self {
            folder: folder.to_owned(),
            totals,
        })
    }

    pub(crate) fn get(&self, name: &str) -> u64 {
        self.totals.get(name).copied().unwrap_or(0)
    }

    pub(crate) fn set(&mut self, name: impl Into<String>, n: u64) {
        self.totals.insert(name.into(), n);
    }

    pub(crate) fn add(&mut self, name: impl Into<String>, n: u64) {
        *self.totals.entry(name.into()).or_insert(0) += n;
    }

    pub(crate) fn save(&self) -> io::Result<()> {
        let said: String = self
            .totals
            .iter()
            .map(|(name, n)| format!("{name} {n}\n"))
            .collect();
        put(&self.folder.join("state"), said.as_bytes())
    }
}
