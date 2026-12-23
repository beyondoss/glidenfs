//! How one process divides its descriptor limit (`RLIMIT_NOFILE`) between
//! everything that holds a descriptor. The plan never promises more than the
//! limit, always leaves room in the resident table beside the open files, and
//! succeeds exactly for limits of at least [`minimum`].
// Verus generates undocumented accessors.
#![allow(missing_docs)]
use crate::handle::lanes_of;
use vstd::prelude::*;

verus! {

/// Most exports one process serves.
pub const MAX_EXPORTS: usize = 256;
/// Standard streams, the control pipe and files held briefly at startup.
pub const STANDING: usize = 8;
/// A listener, the export root and the revocation marker's directory; an
/// export also has a socket for each lane of its open helper (`handle`).
pub const PER_EXPORT: usize = 3;
/// A socket and the two eventfds that may wake its threads.
pub const PER_CONNECTION: usize = 3;
/// Connections of the process, at most.
pub const MAX_CONNECTIONS: usize = 512;
/// Connections of the process, at least (and two per export).
pub const MIN_CONNECTIONS: usize = 8;
/// Writeback descriptors of the process, at most.
pub const MAX_WRITEBACK: usize = 1024;
/// Writeback descriptors of one export, at most.
pub const MAX_WRITEBACK_PER_EXPORT: usize = 128;
/// Descriptors held only while a request runs, when the limit allows: six for
/// each of 512 connection readers and 1,024 workers. With less a request can
/// meet `EMFILE`, which another request's end cures.
pub const MAX_TRANSIENT: usize = 9216;
/// Transient descriptors kept however small the limit.
pub const MIN_TRANSIENT: usize = 8;
/// Smallest resident table of one export.
pub const MIN_TABLE: usize = 26;
/// Open files the smallest table serves. Fewer is not a useful server.
pub const MIN_OPENS: usize = 16;
/// Objects one request can hold in the table: current, saved, the locked
/// directory and the object it reaches.
pub const HOLDS: usize = 4;

/// What each consumer may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Connections of the process.
    pub connections: usize,
    /// Writeback descriptors of the process.
    pub writeback: usize,
    /// Writeback descriptors of one export.
    pub writeback_ceiling: usize,
    /// Descriptors set aside for running requests.
    pub transient: usize,
    /// Resident objects of one export, and its data descriptors: each this many.
    pub table: usize,
    /// OPEN records of one export, and so its open files.
    pub opens: usize,
}

/// Names one export's catalog holds.
pub open spec fn names_of(exports: int) -> int {
    if 1048576int / exports < 131072 { 1048576int / exports } else { 131072 }
}

/// Names one export's catalog holds: no table needs to be larger.
pub fn names(exports: usize) -> (n: usize)
    requires 1 <= exports,
    ensures n == names_of(exports as int),
{
    let share = 1048576 / exports;
    if share < 131072 { share } else { 131072 }
}

/// The smallest share of the catalog still holds the smallest table.
proof fn names_hold_a_table(exports: int)
    requires 1 <= exports <= MAX_EXPORTS,
    ensures names_of(exports) >= 4096,
{
    assert(1048576int / exports >= 4096) by (nonlinear_arith)
        requires 1 <= exports <= 256;
}

/// Connections the smallest plan reserves.
pub open spec fn connections_floor(exports: int) -> int {
    if 2 * exports > 8 { 2 * exports } else { 8 }
}

/// The least limit that serves `exports`.
pub open spec fn minimum_of(exports: int) -> int {
    STANDING + PER_EXPORT * exports + exports * crate::handle::lanes_of_exports(exports)
        + PER_CONNECTION * connections_floor(exports) + exports
        + MIN_TRANSIENT + exports * (2 * MIN_TABLE)
}

/// The least limit that serves `exports`.
pub fn minimum(exports: usize) -> (least: usize)
    requires 1 <= exports <= MAX_EXPORTS,
    ensures least == minimum_of(exports as int),
{
    let connections = if 2 * exports > 8 { 2 * exports } else { 8 };
    assert(exports * (2 * MIN_TABLE) == 52 * exports) by (nonlinear_arith)
        requires MIN_TABLE == 26;
    let lanes = lanes_of(exports);
    assert(exports * lanes <= 4096) by (nonlinear_arith)
        requires exports <= 256, lanes <= 16;
    STANDING + PER_EXPORT * exports + exports * lanes + PER_CONNECTION * connections + exports
        + MIN_TRANSIENT
        + exports * (2 * MIN_TABLE)
}

fn least_of(a: usize, b: usize) -> (m: usize)
    ensures m == if a < b { a } else { b },
{
    if a < b { a } else { b }
}

/// Divide `limit` descriptors between the consumers, or refuse.
pub fn plan(limit: usize, exports: usize) -> (r: Option<Plan>)
    requires 1 <= exports <= MAX_EXPORTS,
    ensures
        // Liveness: every limit from the minimum up is served.
        r.is_some() <==> limit >= minimum_of(exports as int),
        r matches Some(p) ==> {
            // Everything that can be held at once fits the limit: each export's
            // table is counted twice, for its nodes and its data descriptors.
            &&& STANDING + PER_EXPORT * exports + exports * crate::handle::lanes_of_exports(exports as int)
                + PER_CONNECTION * p.connections + p.writeback
                + p.transient + exports * (2 * p.table) <= limit
            // Open files and unflushed writes never fill the table, so a full
            // table is one that waiting can help.
            &&& p.opens + p.writeback_ceiling + HOLDS <= p.table
            &&& p.opens >= MIN_OPENS
            &&& 2 * exports <= p.connections <= MAX_CONNECTIONS
            &&& exports <= p.writeback <= MAX_WRITEBACK
            &&& 1 <= p.writeback_ceiling <= MAX_WRITEBACK_PER_EXPORT
        },
{
    let least = minimum(exports);
    if limit < least {
        return None;
    }
    let surplus = limit - least;
    let floor = if 2 * exports > 8 { 2 * exports } else { 8 };
    let more_connections = least_of(surplus / 16, MAX_CONNECTIONS - floor);
    let more_writeback = least_of(surplus / 32, MAX_WRITEBACK - exports);
    let more_transient = least_of(surplus / 16, MAX_TRANSIENT - MIN_TRANSIENT);
    let spent = PER_CONNECTION * more_connections + more_writeback + more_transient;
    let left = surplus - spent;
    let pairs = 2 * exports;
    let grown = left / pairs;
    proof {
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(left as int, pairs as int);
        assert(pairs * grown <= left) by (nonlinear_arith)
            requires
                left == pairs * (left as int / pairs as int) + left as int % pairs as int,
                grown == left as int / pairs as int,
                left as int % pairs as int >= 0;
    }
    proof { names_hold_a_table(exports as int); }
    let cap = names(exports) + 1;
    let table = if grown < cap - MIN_TABLE { MIN_TABLE + grown } else { cap };
    proof {
        assert(exports * (2 * table) <= exports * (2 * MIN_TABLE) + pairs * grown)
            by (nonlinear_arith)
            requires table <= MIN_TABLE + grown, pairs == 2 * exports, exports >= 0;
    }
    let quarter = table / 4;
    let ceiling = least_of(quarter, MAX_WRITEBACK_PER_EXPORT);
    Some(Plan {
        connections: floor + more_connections,
        writeback: exports + more_writeback,
        writeback_ceiling: ceiling,
        transient: MIN_TRANSIENT + more_transient,
        table,
        opens: table - ceiling - HOLDS,
    })
}

} // verus!
