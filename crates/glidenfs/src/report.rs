//! Diagnostics on stderr and counters of peer-caused events. A leaf: it
//! imports nothing from the crate.
use std::{
    io::{self, Write},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::atomic::{AtomicU64, Ordering},
    thread,
};

thread_local! {
    /// The port of the export this thread works for now: it names each
    /// diagnostic, since every volume writes the same stderr.
    static EXPORT: std::cell::Cell<Option<u16>> = const { std::cell::Cell::new(None) };
}

/// Names this thread's diagnostics after an export until it drops.
pub(crate) struct Labelled(Option<u16>);

impl Drop for Labelled {
    fn drop(&mut self) {
        EXPORT.set(self.0);
    }
}

/// Name this thread's diagnostics after the export on `port`.
pub(crate) fn labelled(port: Option<u16>) -> Labelled {
    Labelled(EXPORT.replace(port))
}

// A failed diagnostic must not unwind a worker or poison filesystem locks.
pub(crate) fn report(message: std::fmt::Arguments<'_>) {
    #[cfg(test)]
    REPORTED.with(|said| said.borrow_mut().push(message.to_string()));
    let mut out = io::stderr().lock();
    let _ = match EXPORT.get() {
        Some(port) => writeln!(out, "export {port}: {message}"),
        None => writeln!(out, "{message}"),
    };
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
        let count = self.0.fetch_add(1, Ordering::Relaxed).saturating_add(1);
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

/// A worker thread's result, or its panic reported and mapped to an error.
pub(crate) fn joined<T>(what: &str, result: thread::Result<T>) -> io::Result<T> {
    result.map_err(|panic| {
        report(format_args!(
            "{what} thread panicked: {}",
            panicked(&*panic)
        ));
        io::Error::other(format!("{what} stopped"))
    })
}

/// The message a panic carried.
pub(crate) fn panicked(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-string panic")
}

/// End the process: what is left cannot be trusted or cannot serve, and
/// whoever started it starts another. Nothing a client sends may lead here.
pub(crate) fn die(cause: &dyn std::fmt::Display) -> ! {
    report(format_args!("stopping: {cause}"));
    std::process::abort()
}

/// The life of the thread `what`, which every volume depends on: one that
/// panics ends the process rather than leave it serving without it.
pub(crate) fn vital(what: &str, life: impl FnOnce()) {
    if catch_unwind(AssertUnwindSafe(life)).is_err() {
        die(&format_args!("the {what} thread panicked"));
    }
}
