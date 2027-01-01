//! What every step of the model holds, said in what a real server and holder
//! also have. The model asks its own steps (so none of these is stricter than
//! the model), and the simulator's stories ask each step the code took.
use glidenfs_kernels::ownership::{
    GrantId, Node, OwnerId,
    holder::{Due, link_sends},
    server::{Log, Server},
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

/// Whether the server may answer STALE for the grant: the table has it no more,
/// or its owner is being ended or is overdue, and is told nothing that lets it
/// answer alone.
pub fn stale_is_so(table: &Server, owner: OwnerId, number: GrantId) -> bool {
    let held = table
        .grants
        .iter()
        .any(|grant| grant.owner == owner && grant.number == number);
    let over = |log: &Log| log.owner == owner && (log.ending || log.fenced.is_some());
    !held || table.logs.iter().any(over)
}

/// Whether a holder may be told its log has run, or is saved, up to `upto`:
/// the server has `ran`, or has saved, that far.
pub fn told_is_so(upto: u64, reached: u64) -> bool {
    upto <= reached
}

/// Whether a table holds no log as saved past what has run of it.
pub fn saved_ran(table: &Server, ran: impl Fn(OwnerId) -> u64) -> bool {
    table
        .logs
        .iter()
        .all(|log| told_is_so(log.durable.0, ran(log.owner)))
}

/// The first grant of `loaded` that is `gone`: given back and answered, or
/// not there before the restart.
pub fn brought_back(
    loaded: &Server,
    gone: impl Fn(OwnerId, GrantId) -> bool,
) -> Option<(OwnerId, GrantId)> {
    let mut grants = loaded.grants.iter().map(|g| (g.owner, g.number));
    grants.find(|(owner, number)| gone(*owner, *number))
}

/// What a grant promises for as long as it is held: nothing that `used` says
/// another client has open, locked or delegated lies at or under `lent`. One
/// whose folder is not known (the empty chain) is not judged.
pub fn used_under(lent: &Node, used: &[Node]) -> bool {
    used.iter()
        .any(|node| !node.is_empty() && node.starts_with(lent))
}

/// Whether an ADOPT would say nothing: the link sends none, and takes the
/// grant as adopted.
pub fn nothing_to_adopt(opens: usize, locks: usize) -> bool {
    opens == 0 && locks == 0
}
