//! What every step of the model holds, said in what a real server and holder
//! also have. The model asks its own steps (so none of these is stricter than
//! the model), and the simulator's stories ask each step the code took.
use glidenfs_kernels::ownership::{
    Node,
    holder::{Due, link_sends},
};

/// Whether a link may send `due`, or with `None` a GRANT, a RELEASE or a
/// sleep, of a session that has `reclaimed` all it had or not. The link of an
/// owner given up sends without asking.
pub fn may_send(reclaimed: bool, given_up: bool, due: Option<Due>) -> bool {
    given_up || link_sends(reclaimed, due)
}

/// Whether a GRANT listed everything that stands against it: every running
/// request in `busy`, every running move in `moving` (a chain may be listed
/// shorter, never elsewhere), every use of another client's in `held`, and a
/// wait for reclaims.
#[allow(clippy::too_many_arguments, reason = "the lists as the event has them")]
pub fn grant_lists(
    busy: &[Node],
    held: &[Node],
    moving: &[Node],
    grace: bool,
    running: &[(Node, bool)],
    used: &[Node],
    reclaiming: bool,
) -> Option<&'static str> {
    let listed = |list: &[Node], node: &Node| list.iter().any(|l| node.starts_with(l));
    if running.iter().any(|(node, _)| !listed(busy, node)) {
        return Some("a running request is not among the busy");
    }
    if running
        .iter()
        .any(|(node, moves)| *moves && !listed(moving, node))
    {
        return Some("a running move is not among the moving");
    }
    if used.len() > held.len() || used.iter().any(|node| !listed(held, node)) {
        return Some("a use of another client's is not among the held");
    }
    (reclaiming && !grace).then_some("no wait for reclaims is said while one lasts")
}
