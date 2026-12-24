//! What a server that lends folders (`--owners`) adds to the RPC layer: the
//! ownership program's calls, and the way to the holder of a folder.
use super::{
    Hand, PROC_UNAVAIL, ReplyFrame, Verified, stream::ReplyStream, stream::socket::Socket,
};
use crate::{export::Export, xdr::Input};
use glidenfs_wire::owner as owner_wire;
use std::sync::Arc;

/// A call of the ownership program, off unless the server lends folders.
pub(super) fn owner_call(
    record: &[u8],
    verified: &Verified,
    out: &mut ReplyFrame,
    export: &Export,
    call: &mut crate::nfs::Call<'_>,
) {
    if verified.version != owner_wire::VERSION {
        // PROG_MISMATCH, and the one version served.
        out.words(&[2, owner_wire::VERSION, owner_wire::VERSION]);
        return;
    }
    if !crate::owner::rpc::has(verified.procedure) {
        out.word(PROC_UNAVAIL);
        return;
    }
    out.word(0);
    let mut args = Input(record.get(verified.args..).unwrap_or_default());
    let number = verified.procedure;
    let sys = call.sys;
    call.bindings().owner_calls = true;
    if crate::owner::rpc::call(
        export,
        call.bindings(),
        sys.as_ref(),
        number,
        &mut args,
        out,
    )
    .is_err()
    {
        out.garbage_args();
    }
}

/// Where a server that lends folders has something to say to the holder of one.
pub(super) fn push_to_owners(
    bindings: &mut crate::session::Bindings,
    hand: Hand<'_, '_>,
    replies: &Arc<ReplyStream<Arc<Socket>>>,
) {
    if hand.export.owners.is_some() {
        bindings.pusher = Some(Arc::new(crate::owner::StreamPusher::new(
            Arc::clone(replies),
            Arc::clone(&hand.capacity.buffers),
        )));
    }
}

/// The connection's bindings are about to drop.
pub(super) fn closed(export: &Export, named: glidenfs_state::Conn) {
    export.core.closed(named);
    if let Some(owners) = &export.owners {
        owners.closed(named.0);
    }
}
