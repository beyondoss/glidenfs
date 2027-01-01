//! What `metrics` commands print, for both programs. A leaf: it imports nothing
//! of ours.
//!
//! [`metrics!`](crate::metrics!) declares a set once, each metric with its
//! name and help, and gives both the struct that is counted in and the function
//! that prints it: none is stored and not printed. A label is an enum
//! ([`Label`]), so no name, path or address a peer chooses can become one.
//!
//! Recording is a relaxed add: no lock, no allocation, nothing returned, and
//! nothing reads it but the printing.
use std::{
    fmt::Write as _,
    marker::PhantomData,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

/// The upper bounds of every histogram, in nanoseconds and in seconds.
const BOUNDS: [(u64, &str); 11] = [
    (100_000, "0.0001"),
    (250_000, "0.00025"),
    (1_000_000, "0.001"),
    (4_000_000, "0.004"),
    (16_000_000, "0.016"),
    (64_000_000, "0.064"),
    (250_000_000, "0.25"),
    (1_000_000_000, "1"),
    (4_000_000_000, "4"),
    (16_000_000_000, "16"),
    (64_000_000_000, "64"),
];

/// What one declared metric is.
pub trait Metric {
    /// `counter`, `gauge` or `histogram`.
    const KIND: &'static str;
    /// Its samples under `name`; `labels` is `a="b",c="d"` or empty.
    fn samples(&self, text: &mut Text, name: &str, labels: &str);
    /// Nothing was ever recorded: a labelled one is then left out.
    fn idle(&self) -> bool;
}

/// A count: a `counter`.
impl Metric for AtomicU64 {
    const KIND: &'static str = "counter";

    fn samples(&self, text: &mut Text, name: &str, labels: &str) {
        text.sample(name, labels, self.load(Ordering::Relaxed));
    }

    fn idle(&self) -> bool {
        self.load(Ordering::Relaxed) == 0
    }
}

/// A number read from its owner when the text is asked for. Unread, it is not
/// printed: an unknown is never a zero.
pub struct Gauge(AtomicU64);

/// The same for a count its owner keeps: a `counter`.
#[derive(Default)]
pub struct Count(Gauge);

/// The same for how long the oldest of something has been there.
#[derive(Default)]
pub struct Age(Gauge);

const UNREAD: u64 = u64::MAX;

impl Default for Gauge {
    fn default() -> Self {
        Self(AtomicU64::new(UNREAD))
    }
}

impl Gauge {
    /// It was read as `value`.
    pub fn set(&self, value: impl TryInto<u64>) {
        let value = value.try_into().unwrap_or(UNREAD - 1);
        self.0.store(value.min(UNREAD - 1), Ordering::Relaxed);
    }

    fn read(&self) -> Option<u64> {
        Some(self.0.load(Ordering::Relaxed)).filter(|&value| value != UNREAD)
    }
}

impl Count {
    /// Its owner has counted `value`.
    pub fn set(&self, value: impl TryInto<u64>) {
        self.0.set(value);
    }
}

impl Age {
    /// `None`: there is nothing, so nothing has waited.
    pub fn set(&self, oldest: Option<Duration>) {
        self.0.set(oldest.unwrap_or_default().as_nanos());
    }
}

impl Metric for Gauge {
    const KIND: &'static str = "gauge";

    fn samples(&self, text: &mut Text, name: &str, labels: &str) {
        if let Some(value) = self.read() {
            text.sample(name, labels, value);
        }
    }

    fn idle(&self) -> bool {
        self.read().is_none()
    }
}

impl Metric for Count {
    const KIND: &'static str = "counter";

    fn samples(&self, text: &mut Text, name: &str, labels: &str) {
        self.0.samples(text, name, labels);
    }

    fn idle(&self) -> bool {
        self.0.read().is_none_or(|value| value == 0)
    }
}

impl Metric for Age {
    const KIND: &'static str = "gauge";

    fn samples(&self, text: &mut Text, name: &str, labels: &str) {
        if let Some(nanos) = self.0.read() {
            text.seconds(name, labels, nanos);
        }
    }

    fn idle(&self) -> bool {
        self.0.idle()
    }
}

/// Durations, counted in fixed buckets.
#[derive(Default)]
pub struct Histogram {
    buckets: [AtomicU64; BOUNDS.len()],
    over: AtomicU64,
    nanos: AtomicU64,
}

impl Histogram {
    /// One more that took `took`.
    pub fn observe(&self, took: Duration) {
        let nanos = u64::try_from(took.as_nanos()).unwrap_or(u64::MAX);
        let within = BOUNDS.iter().position(|(bound, _)| nanos <= *bound);
        let bucket = within.and_then(|at| self.buckets.get(at));
        bucket.unwrap_or(&self.over).fetch_add(1, Ordering::Relaxed);
        self.nanos.fetch_add(nanos, Ordering::Relaxed);
    }
}

impl Metric for Histogram {
    const KIND: &'static str = "histogram";

    fn samples(&self, text: &mut Text, name: &str, labels: &str) {
        let and = if labels.is_empty() { "" } else { "," };
        let mut count = 0_u64;
        let bounds = BOUNDS
            .iter()
            .map(|(_, seconds)| *seconds)
            .zip(&self.buckets);
        for (seconds, bucket) in bounds.chain([("+Inf", &self.over)]) {
            count = count.saturating_add(bucket.load(Ordering::Relaxed));
            let labels = format!("{labels}{and}le=\"{seconds}\"");
            text.sample(&format!("{name}_bucket"), &labels, count);
        }
        let nanos = self.nanos.load(Ordering::Relaxed);
        text.seconds(&format!("{name}_sum"), labels, nanos);
        text.sample(&format!("{name}_count"), labels, count);
    }

    fn idle(&self) -> bool {
        let mut buckets = self.buckets.iter().chain([&self.over]);
        buckets.all(|bucket| bucket.load(Ordering::Relaxed) == 0)
    }
}

/// The values of one label: an enum, or what stands for one.
pub trait Label: Copy {
    /// The label's name.
    const KEY: &'static str;
    /// How many values there are.
    const SLOTS: usize;
    /// This value's place, below [`Label::SLOTS`].
    fn at(self) -> usize;
    /// The value at a place, if there is one.
    fn value(at: usize) -> Option<String>;
}

/// A label whose values are words: an enum, with its [`Label`].
#[macro_export]
macro_rules! labels {
    ($(#[$of:meta])* $vis:vis enum $name:ident: $key:literal {
        $($(#[$about:meta])* $value:ident = $word:expr,)*
    }) => {
        $(#[$of])*
        #[derive(Clone, Copy)]
        $vis enum $name { $($(#[$about])* $value,)* }

        impl $crate::metrics::Label for $name {
            const KEY: &'static str = $key;
            const SLOTS: usize = [$($word),*].len();

            fn at(self) -> usize {
                self as usize
            }

            fn value(at: usize) -> Option<String> {
                [$($word),*].get(at).map(|&word| word.to_owned())
            }
        }
    };
}

/// One metric for each value of a label.
pub struct By<L, M = AtomicU64> {
    each: Box<[M]>,
    label: PhantomData<L>,
}

impl<L: Label, M: Default> Default for By<L, M> {
    fn default() -> Self {
        Self {
            each: (0..L::SLOTS).map(|_| M::default()).collect(),
            label: PhantomData,
        }
    }
}

impl<L: Label, M> By<L, M> {
    /// The one of `label`.
    pub fn of(&self, label: L) -> Option<&M> {
        self.each.get(label.at())
    }
}

impl<L: Label> By<L> {
    /// `more` of `label`.
    pub fn add(&self, label: L, more: u64) {
        if let Some(count) = self.of(label) {
            count.fetch_add(more, Ordering::Relaxed);
        }
    }
}

impl<L: Label, M: Metric> Metric for By<L, M> {
    const KIND: &'static str = M::KIND;

    fn samples(&self, text: &mut Text, name: &str, labels: &str) {
        let and = if labels.is_empty() { "" } else { "," };
        for (at, metric) in self.each.iter().enumerate() {
            if metric.idle() {
                continue;
            }
            if let Some(value) = L::value(at) {
                let labels = format!("{labels}{and}{}=\"{value}\"", L::KEY);
                metric.samples(text, name, &labels);
            }
        }
    }

    fn idle(&self) -> bool {
        self.each.iter().all(Metric::idle)
    }
}

/// Declare a set of metrics: a struct of them, and `print`, which writes those
/// of several owners, each under the labels that name it.
#[macro_export]
macro_rules! metrics {
    (
        $(#[$of:meta])*
        $vis:vis struct $set:ident {
            $($(#[$about:meta])* $seen:vis $field:ident: $type:ty = $name:literal, $help:literal;)*
        }
    ) => {
        $(#[$of])*
        #[derive(Default)]
        $vis struct $set {
            $($(#[$about])* $seen $field: $type,)*
        }

        impl $set {
            /// The samples of each of `of`, a metric at a time.
            $vis fn print(of: &[(&str, &Self)], text: &mut $crate::metrics::Text) {
                use $crate::metrics::Metric;
                $(
                    text.family($name, <$type as Metric>::KIND, $help);
                    for (labels, set) in of {
                        set.$field.samples(text, $name, labels);
                    }
                )*
            }
        }
    };
}

/// Prometheus text. The samples of one name follow its [`Text::family`].
#[derive(Default)]
pub struct Text(String);

impl Text {
    /// Begin the samples of `name`.
    pub fn family(&mut self, name: &str, kind: &str, help: &str) {
        // A `String` takes all that is written to it.
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }

    /// One sample.
    pub fn sample(&mut self, name: &str, labels: &str, value: u64) {
        self.line(name, labels, format_args!("{value}"));
    }

    fn seconds(&mut self, name: &str, labels: &str, nanos: u64) {
        let (whole, part) = (nanos / 1_000_000_000, nanos % 1_000_000_000);
        self.line(name, labels, format_args!("{whole}.{part:09}"));
    }

    fn line(&mut self, name: &str, labels: &str, value: std::fmt::Arguments<'_>) {
        let _ = match labels {
            "" => writeln!(self.0, "{name} {value}"),
            _ => writeln!(self.0, "{name}{{{labels}}} {value}"),
        };
    }

    /// All of it.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
