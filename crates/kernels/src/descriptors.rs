//! How the server divides its descriptor limit (`RLIMIT_NOFILE`): the few
//! descriptors of the process, then machine pools no volume has a share of,
//! each volume with a ceiling on what it may draw. The plan never promises
//! more than the limit, and succeeds exactly for limits of at least
//! [`MINIMUM`].
// Verus generates undocumented accessors.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// Standard streams, the control socket and its 64 clients, the pipes that
/// wake the control thread, the event loop's own, and files held briefly.
pub const STANDING: usize = 80;
/// What a volume holds from ADD to STOP: its listener and the loop's copy of
/// it, the two mounts it was opened through, its tree and private directory,
/// and the directories its records live in. Counted with 1,000 volumes served
/// (verify/one/proof.py).
pub const PER_VOLUME: usize = 11;
/// Its socket: the event loop wakes its threads for all connections at once.
pub const PER_CONNECTION: usize = 1;
/// Connections of one volume, at most: one for each client a volume records
/// for a restart (1,024) and 64 to spare, so that the client one past them is
/// told why at its mount instead of finding the connection closed.
pub const VOLUME_CONNECTIONS: usize = 1088;
/// Connections of the process, at most.
pub const MAX_CONNECTIONS: usize = 16_384;
/// Connections of the process, at least.
pub const MIN_CONNECTIONS: usize = 8;
/// Writeback descriptors of the process, at most.
pub const MAX_WRITEBACK: usize = 8192;
/// Writeback descriptors of one volume, at most.
pub const MAX_WRITEBACK_PER_VOLUME: usize = 128;
/// Descriptors held only while a request runs, when the limit allows: six for
/// each of 4,096 threads. With less a request can meet `EMFILE`, which another
/// request's end cures.
pub const MAX_TRANSIENT: usize = 24_576;
/// Transient descriptors kept however small the limit.
pub const MIN_TRANSIENT: usize = 8;
/// Largest resident table of one volume: what its State may pin, however high
/// the limit.
pub const MAX_TABLE: usize = 131_073;
/// Smallest resident table of one volume.
pub const MIN_TABLE: usize = 26;
/// Open files the smallest table serves. Fewer is not a useful server.
pub const MIN_OPENS: usize = 16;
/// Objects one request can hold in the table: current, saved, the locked
/// directory and the object it reaches.
pub const HOLDS: usize = 4;
/// One volume takes at most this part of the pool of objects, so that others
/// are left to the rest of them.
pub const SHARES: usize = 4;
/// The least limit that serves: the standing descriptors, the fewest
/// connections, one writeback descriptor, the transient ones, and a pool of
/// objects four smallest tables fit, each counted twice.
pub const MINIMUM: usize = 306;

/// What the pools hold and what one volume may draw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Connections of the process.
    pub connections: usize,
    /// Writeback descriptors of the process.
    pub writeback: usize,
    /// Writeback descriptors of one volume.
    pub writeback_ceiling: usize,
    /// Descriptors set aside for running requests.
    pub transient: usize,
    /// Descriptors of volumes: [`PER_VOLUME`] for each, and what their
    /// objects and open files pin.
    pub objects: usize,
    /// Resident objects of one volume, and its data descriptors: each this
    /// many at most.
    pub table: usize,
    /// OPEN records of one volume, and so its open files.
    pub opens: usize,
}

fn least_of(a: usize, b: usize) -> (m: usize)
    ensures m == if a < b { a } else { b },
{
    if a < b { a } else { b }
}

/// Divide `limit` descriptors, or refuse.
pub fn plan(limit: usize) -> (r: Option<Plan>)
    ensures
        // Liveness: every limit from the minimum up is served.
        r.is_some() <==> limit >= MINIMUM,
        r matches Some(p) ==> {
            // Everything that can be held at once fits the limit.
            &&& STANDING + PER_CONNECTION * p.connections + p.writeback + p.transient
                + p.objects <= limit
            // Open files and unflushed writes never fill the table, so a full
            // table is one that waiting can help.
            &&& p.opens + p.writeback_ceiling + HOLDS <= p.table <= MAX_TABLE
            &&& p.opens >= MIN_OPENS
            // One volume's table, nodes and data descriptors, is a part of the
            // pool only.
            &&& SHARES * (2 * p.table) <= p.objects
            &&& MIN_CONNECTIONS <= p.connections <= MAX_CONNECTIONS
            &&& 1 <= p.writeback <= MAX_WRITEBACK
            &&& 1 <= p.writeback_ceiling <= MAX_WRITEBACK_PER_VOLUME
        },
{
    if limit < MINIMUM {
        return None;
    }
    let surplus = limit - MINIMUM;
    let more_connections = least_of(surplus / 16, MAX_CONNECTIONS - MIN_CONNECTIONS);
    let more_writeback = least_of(surplus / 32, MAX_WRITEBACK - 1);
    let more_transient = least_of(surplus / 16, MAX_TRANSIENT - MIN_TRANSIENT);
    let connections = MIN_CONNECTIONS + more_connections;
    let writeback = 1 + more_writeback;
    let transient = MIN_TRANSIENT + more_transient;
    let objects = limit - STANDING - PER_CONNECTION * connections - writeback - transient;
    let table = least_of(objects / (2 * SHARES), MAX_TABLE);
    let ceiling = least_of(table / 4, MAX_WRITEBACK_PER_VOLUME);
    Some(Plan {
        connections,
        writeback,
        writeback_ceiling: ceiling,
        transient,
        objects,
        table,
        opens: table - ceiling - HOLDS,
    })
}

/// Whether a pool of objects with `free` of them left takes one more volume:
/// its standing descriptors, and after them one for every volume that holds
/// nothing yet (`budget`'s reserve).
pub fn admits(free: usize, reserve: usize) -> (r: bool)
    ensures r == (free >= PER_VOLUME + reserve),
{
    free >= PER_VOLUME && free - PER_VOLUME >= reserve
}

} // verus!
