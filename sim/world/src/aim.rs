//! Faults aimed at a state (`What::When`). The thread that finds a machine in an armed state says so here and waits until the world has begun
//! the fault: a state may last a fifth of a millisecond. Nothing may be locked where [`now`] is called, and the wait ends by itself.

use sim_story::mount::{Fault, State};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const WAITING: u8 = 0;
const BEGUN: u8 = 1;
const GIVEN_UP: u8 = 2;

/// As long as a thread waits for a world that is busy with another turn.
const PATIENCE: Duration = Duration::from_secs(1);

struct Armed {
    id: usize,
    machine: u8,
    state: State,
    fault: Fault,
}

/// A state that was met. Dropping it lets the thread that met it go on.
pub(crate) struct Hit {
    pub(crate) machine: u8,
    pub(crate) state: State,
    pub(crate) fault: Fault,
    flag: Arc<AtomicU8>,
}

impl Drop for Hit {
    fn drop(&mut self) {
        let _ = self
            .flag
            .compare_exchange(WAITING, BEGUN, Ordering::SeqCst, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct Aims {
    armed: Vec<Armed>,
    met: Vec<Hit>,
}

static AIMS: Mutex<Aims> = Mutex::new(Aims {
    armed: Vec::new(),
    met: Vec::new(),
});
static MET: Condvar = Condvar::new();

fn aims() -> MutexGuard<'static, Aims> {
    AIMS.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn arm(id: usize, machine: u8, state: State, fault: Fault) {
    aims().armed.push(Armed {
        id,
        machine,
        state,
        fault,
    });
}

pub(crate) fn disarm(id: usize) {
    aims().armed.retain(|a| a.id != id);
}

/// `machine` is in `state`.
pub(crate) fn now(machine: u8, state: State) {
    let flag = {
        let mut aims = aims();
        let Some(at) = aims
            .armed
            .iter()
            .position(|a| a.machine == machine && a.state == state)
        else {
            return;
        };
        let Armed { fault, .. } = aims.armed.remove(at);
        let flag = Arc::new(AtomicU8::new(WAITING));
        aims.met.push(Hit {
            machine,
            state,
            fault,
            flag: Arc::clone(&flag),
        });
        flag
    };
    MET.notify_all();
    let until = Instant::now() + PATIENCE;
    while flag.load(Ordering::SeqCst) == WAITING && Instant::now() < until {
        std::thread::sleep(Duration::from_micros(50));
    }
    if flag
        .compare_exchange(WAITING, GIVEN_UP, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        eprintln!("replay-steps aim given up 1");
    }
}

/// The world's wait for its next turn at `until`: a state met before then.
pub(crate) fn wait(until: Instant) -> Option<Hit> {
    let mut aims = aims();
    loop {
        while !aims.met.is_empty() {
            let hit = aims.met.remove(0);
            // Who met it has gone on: the moment has passed.
            if hit.flag.load(Ordering::SeqCst) != GIVEN_UP {
                return Some(hit);
            }
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        aims = MET
            .wait_timeout(aims, left)
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0;
    }
}
