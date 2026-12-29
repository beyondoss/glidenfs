//! One export's protocol state, carried to the process that serves it next
//! (`server::takeover`): everything State holds, the digest it knows a retry
//! by, its clock and the callback paths.
use super::*;
use crate::session::callback::CarriedBackchannel;
use crate::sync::lock;
use glidenfs_state::Carried;
use std::collections::HashMap;

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct CarriedCore {
    digest_key: [u8; 32],
    state: Carried<ObjectId, Arc<[u8]>, Callback>,
    backchannels: Vec<CarriedBackchannel>,
    /// The records grace expires, by their places.
    places: Vec<[u8; 32]>,
    /// The connection names given out, in this process.
    next_conn: u64,
}

fn broken(what: &str) -> io::Error {
    io::Error::other(format!("protocol state: {what}"))
}

impl Core {
    /// What a successor takes up, with the descriptors State holds in the
    /// order it names them. Nothing may be running.
    pub(crate) fn carry(&self) -> io::Result<(CarriedCore, Vec<Arc<Descriptor>>)> {
        if self.fence.down() {
            return Err(broken("the volume is fenced"));
        }
        let now = self.now();
        let mut descriptors: Vec<Arc<Descriptor>> = Vec::new();
        let mut places: HashMap<*const Descriptor, u32> = HashMap::new();
        let state = self
            .lock()
            .and_then(|state| {
                state.carry(
                    now,
                    |fd| {
                        *places.entry(Arc::as_ptr(fd)).or_insert_with(|| {
                            descriptors.push(Arc::clone(fd));
                            u32::try_from(descriptors.len().saturating_sub(1)).unwrap_or(u32::MAX)
                        })
                    },
                    |callback| (**callback).clone(),
                )
            })
            .ok_or_else(|| broken("not at rest"))?;
        let backchannels = self
            .backchannels
            .carry()
            .ok_or_else(|| broken("a callback path is broken"))?;
        let places = match &self.records {
            Some(records) => {
                let records = lock(records).map_err(|_status| broken("the records' lock"))?;
                records.places().to_vec()
            }
            None => Vec::new(),
        };
        let carried = CarriedCore {
            places,
            digest_key: self.digest_key,
            state,
            backchannels,
            next_conn: crate::session::next_conn(),
        };
        Ok((carried, descriptors))
    }

    /// The Core of an instance that goes on. Nothing is written and no time
    /// is counted against a lease.
    pub(crate) fn taken_up(
        limits: Limits,
        mut records: Option<Records>,
        carried: CarriedCore,
        descriptors: &[Arc<Descriptor>],
    ) -> io::Result<Arc<Self>> {
        let since = carried.state.time;
        crate::session::name_conns_from(carried.next_conn);
        let state = State::take_up(
            limits,
            carried.state,
            |at| descriptors.get(usize::try_from(at).ok()?).cloned(),
            |callback| Some(Arc::new(callback)),
        )
        .ok_or_else(|| broken("what was carried does not fit this server"))?;
        if let Some(records) = records.as_mut() {
            records.keep_places(carried.places);
        }
        let core = Self::around(state, records, since, carried.digest_key);
        core.backchannels
            .restore(carried.backchannels)
            .ok_or_else(|| broken("a callback path could not be made again"))?;
        Ok(core)
    }
}
