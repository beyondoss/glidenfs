//! Diagnostics on stderr and counters of peer-caused events. A leaf: it
//! imports nothing from the crate.
use std::{
    io::{self, Write},
    sync::atomic::{AtomicU64, Ordering},
};

// A failed diagnostic must not unwind a worker or poison filesystem locks.
pub(crate) fn report(message: std::fmt::Arguments<'_>) {
    #[cfg(test)]
    REPORTED.with(|said| said.borrow_mut().push(message.to_string()));
    let _ = writeln!(io::stderr().lock(), "{message}");
}

/// A named count of peer-caused events. A peer can cause one per request, so
/// the first, second, fourth, eighth... is reported, with the count: the log
/// stays small under a flood and still shows the number in a release build.
#[derive(Default)]
pub(crate) struct Counter(AtomicU64);

impl Counter {
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub(crate) fn bump(&self, name: &str, cause: &dyn std::fmt::Display) {
        let count = self.0.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            report(format_args!("{name}={count}: {cause}"));
        }
    }

    #[cfg(test)]
    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
thread_local! {
    static REPORTED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// How many diagnostics this thread has reported: a test reads what a fault
/// said, since stderr is not capturable in process.
#[cfg(test)]
pub(crate) fn reported() -> usize {
    REPORTED.with(|said| said.borrow().len())
}

/// What this thread's diagnostics from number `from` on said.
#[cfg(test)]
pub(crate) fn reports_since(from: usize) -> Vec<String> {
    REPORTED.with(|said| said.borrow().iter().skip(from).cloned().collect())
}
