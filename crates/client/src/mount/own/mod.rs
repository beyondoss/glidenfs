//! A lent folder: what the kernel answers `Owned` is answered from the tree and
//! the log, with no message to the server.
//!
//! [`Mount::own`] is the one place a request is put to the holder's kernel.
//! `None` means the server answers it, and the handlers there ask nothing.
mod list;
mod route;

use super::{Asked, Mount, Step, rule::Ruling};
use crate::fuse::Call;

impl Mount {
    /// Answer `call` here if the kernel says so.
    pub(super) fn own(
        &self,
        asked: &mut Asked<'_, '_>,
        call: &Call<'_>,
    ) -> Result<Option<super::Reply>, Step> {
        let Some(about) = route::about(asked.node, call) else {
            return Ok(None);
        };
        match self.ruled_about(asked.unique, &about)? {
            Ruling::Server => Ok(None),
            Ruling::Owned => self.local(asked, call),
        }
    }

    /// The answer from the tree and the log; `None` gives the grant back and
    /// lets the server answer.
    fn local(
        &self,
        asked: &mut Asked<'_, '_>,
        call: &Call<'_>,
    ) -> Result<Option<super::Reply>, Step> {
        match *call {
            Call::Open {
                directory: true, ..
            } => self.opendir(asked).map(Some),
            Call::Readdir {
                handle,
                offset,
                size,
                plus: false,
            } => self.list(asked, handle, offset, size).map(Some),
            _ => {
                self.give_back(asked.unique)?;
                Ok(None)
            }
        }
    }
}
