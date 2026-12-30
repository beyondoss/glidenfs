//! Make a failing plan small: take steps away in ever smaller runs while the same promise still breaks the same way.

use crate::plan::{Plan, Step};

/// `breaks` plays a plan and says whether it still breaks the promise sought. At most `plays` plays.
pub fn shrink<W: Copy>(plan: &Plan<W>, mut plays: u32, mut breaks: impl FnMut(&Plan<W>) -> bool) -> Plan<W> {
    let mut best = plan.clone();
    let mut size = best.steps.len() / 2;
    while size > 0 {
        let mut at = 0;
        while at < best.steps.len() && plays > 0 {
            let end = (at + size).min(best.steps.len());
            let steps: Vec<Step<W>> = best.steps[..at].iter().chain(&best.steps[end..]).copied().collect();
            let smaller = Plan { steps, ..best.clone() };
            plays -= 1;
            if breaks(&smaller) {
                best = smaller;
            } else {
                at = end;
            }
        }
        size /= 2;
    }
    best
}
