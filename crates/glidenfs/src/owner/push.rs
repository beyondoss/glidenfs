//! The calls the server makes to an owner, on the connection it opened.
use crate::{buffers::Buffers, rpc::stream::ReplyStream, rpc::stream::Transport, rpc::ReplyFrame};
use glidenfs_wire::{
    codec::{Bytes, Xdr},
    owner::{GrantId, PROGRAM, Proceed, Recall, VERSION, procedure},
    xdr::Output,
};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};

/// The top bit keeps them apart from the ids an owner gives its own calls.
const FIRST_XID: u32 = 1 << 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Call {
    /// Give this grant back.
    Recall(u64),
    /// Ask again whatever was told to wait.
    Proceed,
}

/// Sends one call. It never waits for the peer: what the socket does not take
/// now the connection's reader sends later.
pub(crate) trait Pusher: Send + Sync {
    fn push(&self, call: &Call);
    /// Its owner has a newer connection.
    fn close(&self);
}

pub(crate) struct StreamPusher<T: Transport> {
    replies: Arc<ReplyStream<T>>,
    buffers: Arc<Buffers>,
    xid: AtomicU32,
}

impl<T: Transport> StreamPusher<T> {
    pub(crate) fn new(replies: Arc<ReplyStream<T>>, buffers: Arc<Buffers>) -> Self {
        Self {
            replies,
            buffers,
            xid: AtomicU32::new(0),
        }
    }
}

impl<T: Transport> Pusher for StreamPusher<T> {
    fn push(&self, call: &Call) {
        let xid = FIRST_XID | self.xid.fetch_add(1, Ordering::Relaxed);
        let mut frame = ReplyFrame::new(self.buffers.take());
        match record(xid, *call) {
            Ok(record) => {
                frame.0.clear();
                frame.0.extend_from_slice(&record);
                self.replies.post(frame);
            }
            Err(e) => crate::report::report(format_args!("an owner call did not encode: {e:?}")),
        }
    }

    fn close(&self) {
        self.replies.close();
    }
}

/// The record with four bytes kept for its mark (RFC 5531 §9, §11).
pub(super) fn record(xid: u32, call: Call) -> glidenfs_wire::xdr::Coded<Vec<u8>> {
    let procedure = match call {
        Call::Recall(_) => procedure::RECALL,
        Call::Proceed => procedure::PROCEED,
    };
    let mut out = Output::default();
    // CALL, RPC version 2, then AUTH_NONE credential and verifier.
    out.words(&[0, xid, 0, 2, PROGRAM, VERSION, procedure, 0, 0, 0, 0]);
    match call {
        Call::Recall(grant) => Recall {
            grant: GrantId(grant),
        }
        .encode(&mut out)?,
        Call::Proceed => Proceed { handle: Bytes(b"") }.encode(&mut out)?,
    }
    Ok(out.0)
}
