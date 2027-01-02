//! Plan (plain data), history (facts, no verdicts), checks (from the history alone), generator and shrinker. No I/O.

pub mod check;
pub mod generate;
pub mod history;
pub mod mount;
pub mod plan;
pub mod reach;
pub mod shrink;

use check::Violation;
use plan::{Plan, Step};
use std::collections::BTreeSet;
use std::fmt::Debug;

/// A kind of story: what a runner needs to draw, tell and judge one.
pub trait Story {
    type What: Copy + Debug + PartialEq + Sync + Send + serde::Serialize + serde::de::DeserializeOwned;
    type Event: Debug + PartialEq + serde::de::DeserializeOwned;
    type Situation: Copy + Ord + std::fmt::Display + Send;
    /// Whether a long sweep fails when a situation was never reached.
    const FAILS_UNREACHED: bool;

    /// Every situation a sweep should reach.
    fn situations() -> Vec<Self::Situation>;
    /// Why one may stay unreached, and which test has it then.
    fn excused(_situation: Self::Situation) -> Option<&'static str> {
        None
    }

    fn plan(seed: u64) -> Plan<Self::What>;
    fn judge(history: &[Self::Event]) -> Result<(), Violation>;
    fn reach(history: &[Self::Event]) -> BTreeSet<Self::Situation>;
    /// What was asked and answered, without when and in what order between askers, so that two plays can be compared.
    fn observed(history: &[Self::Event]) -> String {
        history.iter().map(|e| format!("{e:?}\n")).collect()
    }
    /// The one that a line of the product's own log tells of, where no program can see it.
    fn heard(_line: &str) -> Option<Self::Situation> {
        None
    }
    /// The act of a step, if it is one.
    fn act(step: &Step<Self::What>) -> Option<String>;
    /// Whether the story of `seed` is on a server that lends folders.
    fn lends(_seed: u64) -> bool {
        false
    }
    /// The act that found nothing to act on, if the event tells of one.
    fn skipped(event: &Self::Event) -> Option<&str>;
}

/// Clients that speak NFS to the server.
pub struct Wire;

impl Story for Wire {
    type What = plan::What;
    type Event = history::Event;
    type Situation = &'static str;
    const FAILS_UNREACHED: bool = false;

    fn situations() -> Vec<&'static str> {
        reach::SITUATIONS.to_vec()
    }

    fn plan(seed: u64) -> Plan {
        generate::plan(seed)
    }
    fn judge(history: &[history::Event]) -> Result<(), Violation> {
        check::judge(history)
    }
    fn reach(history: &[history::Event]) -> BTreeSet<&'static str> {
        reach::reach(history)
    }
    fn act(step: &Step) -> Option<String> {
        match step.what {
            plan::What::Act { act, .. } => Some(format!("{act:?}")),
            _ => None,
        }
    }
    fn skipped(event: &history::Event) -> Option<&str> {
        match event {
            history::Event::Skipped { act, .. } => Some(act),
            _ => None,
        }
    }
}
