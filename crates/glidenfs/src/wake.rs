//! Telling a connection that something waits for it: a callback to send, room
//! in its budget, a full socket, the end of its volume. A leaf.
use std::sync::OnceLock;

/// What [`Wake::notify`] runs, set once by the connection's owner. Unset, a
/// wakeup has no one to tell, as on a transport with no event loop.
#[derive(Default)]
pub(crate) struct Wake(OnceLock<Box<dyn Fn() + Send + Sync>>);

impl Wake {
    pub(crate) fn on_notify(&self, tell: impl Fn() + Send + Sync + 'static) {
        self.0.get_or_init(|| Box::new(tell));
    }

    pub(crate) fn notify(&self) {
        if let Some(tell) = self.0.get() {
            tell();
        }
    }
}
