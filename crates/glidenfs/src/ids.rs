//! Identifiers several layers name. A leaf.

/// RFC 8881 §18.35: the `clientid4` of one client record.
#[derive(Debug, PartialEq, Eq, Hash, Copy, Clone)]
pub(crate) struct ClientId(pub u64);
