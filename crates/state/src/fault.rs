//! F1 put back, for the model to find: a size SETATTR holds the file and then
//! wants the recovery book, while an OPEN by handle holds the book and then
//! wants the file. The design has no second lock; this adds one.

use crate::op::Op;
use crate::reserve::{Claim, Resource};
use crate::session::Stage;
use crate::state::{Ctx, State};
use crate::types::{Key, Types};

impl<T: Types> State<T> {
    /// Take the other lock, or wait for it holding the first.
    pub(crate) fn second_lock(&mut self, ctx: &mut Ctx<T>, key: Key) -> bool {
        let Some(req) = self.requests.get(key) else {
            return false;
        };
        let claim = match &req.op {
            Some(Op::SetAttr { .. }) => Claim::exclusive(Resource::Book),
            Some(op) => match op.file() {
                Some(file) => Claim::exclusive(Resource::Object(file)),
                None => return false,
            },
            None => return false,
        };
        let taken = self.acquire(ctx, key, &[claim]);
        if !taken {
            self.stage(key, Stage::SecondLock);
        }
        taken
    }
}
