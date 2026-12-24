//! For the model: drop from the state what no later step can tell apart, so
//! that two worlds that behave alike are one.

use crate::state::State;
use crate::types::Types;

/// A model table smaller than this can fill.
const FULL_POSSIBLE: usize = 12;

impl<T: Types> State<T> {
    /// The order of use matters only to a table that can fill.
    pub(crate) fn canonical_use(&mut self) {
        let ids: std::vec::Vec<T::Object> = if self.limits.handles.count < FULL_POSSIBLE {
            self.idle.values().copied().collect()
        } else {
            self.nodes.iter().map(|(id, _)| id).collect()
        };
        self.idle.clear();
        self.uses = 0;
        for id in ids {
            if let Some(node) = self.nodes.get_mut(id) {
                self.uses += 1;
                node.used = self.uses;
                self.idle.insert(self.uses, id);
            }
        }
    }

    /// With no lookup or reopening under way, no token or stamp is left to
    /// compare against.
    pub(crate) fn canonical_tokens(&mut self) {
        self.unnamings = 0;
        self.forgotten.settle();
        let ids: std::vec::Vec<T::Object> = self.nodes.iter().map(|(id, _)| id).collect();
        for id in ids {
            if let Some(node) = self.nodes.get_mut(id) {
                node.unnamed_at = 0;
            }
        }
    }

    /// Where no property reads change values.
    pub(crate) fn canonical_values(&mut self) {
        let seed = self.seed;
        self.forgotten.clear();
        let ids: std::vec::Vec<T::Object> = self.nodes.iter().map(|(id, _)| id).collect();
        for id in ids {
            if let Some(node) = self.nodes.get_mut(id) {
                node.change = seed;
            }
        }
    }
}
