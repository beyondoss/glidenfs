//! Report full scheduled demand, including failed and never-issued cycles.
//! Sorting and writing evidence happen only after all measured work finishes.
use super::*;
use std::io;

// Fixed storage per worker, including time spent in unsuccessful calls.
#[derive(Default)]
pub(super) struct Stage {
    calls: u64,
    failed: u64,
    total: Duration,
    max: Duration,
}

impl Stage {
    pub(super) fn measure<T>(&mut self, run: impl FnOnce() -> Result<T>) -> Result<T> {
        let start = Instant::now();
        let result = run();
        let elapsed = start.elapsed();
        self.calls += 1;
        self.failed += u64::from(result.is_err());
        self.total += elapsed;
        self.max = self.max.max(elapsed);
        result
    }
}

#[derive(Default)]
struct Stats {
    scheduled: u64,
    failures: u64,
    failed_sessions: u64,
    in_window: u64,
    sent_in_window: u64,
    finish: Duration,
    latency: Vec<Duration>,
    service: Vec<Duration>,
    queue: Vec<Duration>,
    stability: [u64; 3],
}

impl Stats {
    fn add(&mut self, plan: Plan, outcome: &Outcome) {
        self.scheduled += u64::from(plan.cycles);
        self.failed_sessions += u64::from(outcome.failure.is_some());
        for (i, sample) in (0..).zip(&outcome.samples) {
            self.sent_in_window += u64::from(sample.sent < plan.window());
            self.finish = self.finish.max(sample.finished);
            let Ok(level) = sample.committed else {
                self.failures += 1;
                continue;
            };
            if let Some(n) = self.stability.get_mut(level as usize) {
                *n += 1;
            }
            self.in_window += u64::from(sample.finished <= plan.window());
            let due = plan.due(i);
            self.latency.push(sample.finished.saturating_sub(due));
            self.service
                .push(sample.finished.saturating_sub(sample.sent));
            self.queue.push(sample.sent.saturating_sub(due));
        }
    }

    fn write(&mut self, log: &mut dyn Write, name: &str, window: Duration) -> io::Result<()> {
        let completed = self.latency.len() as u64;
        let unissued = self.scheduled - self.failures - completed;
        let elapsed = window.max(self.finish);
        let [unstable, data_sync, file_sync] = self.stability;
        write!(
            log,
            "summary {name} scheduled={} completed={completed} failed={} unissued={unissued} failed_sessions={} in_window={} elapsed_ns={} cycles_per_second={:.3} unstable={unstable} data_sync={data_sync} file_sync={file_sync}",
            self.scheduled,
            self.failures,
            self.failed_sessions,
            self.in_window,
            elapsed.as_nanos(),
            completed as f64 / elapsed.as_secs_f64()
        )?;
        write!(
            log,
            " sent_in_window={} fraction_served={:.6} late={}",
            self.sent_in_window,
            self.in_window as f64 / self.scheduled as f64,
            completed - self.in_window
        )?;
        for (label, times) in [
            ("scheduled", &mut self.latency),
            ("service", &mut self.service),
            ("queue", &mut self.queue),
        ] {
            times.sort_unstable();
            for q in [50, 95, 99] {
                let rank = (times.len() * q).div_ceil(100).saturating_sub(1);
                if let Some(d) = times.get(rank) {
                    write!(log, " {label}_p{q}_ns={}", d.as_nanos())?;
                } else {
                    write!(log, " {label}_p{q}_ns=NA")?;
                }
            }
        }
        writeln!(log)
    }
}

pub(super) fn report(
    log: &mut dyn Write,
    connected: &[(Plan, Ready)],
    outcomes: &[(Plan, Outcome)],
    volumes: usize,
    rate: u32,
    hot: u32,
    started: bool,
) -> io::Result<()> {
    let mut log = io::BufWriter::new(log);
    let window = outcomes
        .first()
        .ok_or_else(|| io::Error::other("empty load"))?
        .0
        .window();
    let offered = f64::from(rate) * (1.0 + f64::from(hot - 1) / volumes as f64);
    writeln!(
        log,
        "load sessions={} volumes={volumes} offered_cycles_per_second={offered} baseline_rate={rate} volume_zero_multiplier={hot} window_ns={} started={started} warmup_cycles_per_session=1 rpcs_per_cycle=6",
        outcomes.len(),
        window.as_nanos()
    )?;
    for (p, c) in connected {
        let l = c.limits;
        writeln!(
            log,
            "session={} volume={} offset={} request={} response={} cached={} ops={} slots={}",
            p.index, p.volume, p.base, l.request, l.response, l.cached, l.ops, l.slots
        )?;
    }
    let mut total = Stats::default();
    let mut stages: [Stage; 6] = Default::default();
    for (p, outcome) in outcomes {
        total.add(*p, outcome);
        for (all, worker) in stages.iter_mut().zip(&outcome.stages) {
            all.calls += worker.calls;
            all.failed += worker.failed;
            all.total += worker.total;
            all.max = all.max.max(worker.max);
        }
        if let Some(failure) = &outcome.failure {
            writeln!(
                log,
                "failure session={} volume={} reason={failure:?}",
                p.index, p.volume
            )?;
        }
    }
    total.write(&mut log, "all", window)?;
    let names = [
        "lookup_hit",
        "lookup_miss",
        "read_4k",
        "write_4k",
        "commit",
        "read_64k",
    ];
    for (name, stage) in names.into_iter().zip(stages) {
        writeln!(
            log,
            "stage={name} calls={} failed={} total_ns={} max_ns={}",
            stage.calls,
            stage.failed,
            stage.total.as_nanos(),
            stage.max.as_nanos()
        )?;
    }
    // Normalize by each volume's offered work. Waiting for the drain
    // would hide backlogs. A perfect score can still hide uniform overload.
    if hot > 1 {
        let mut neighbors = Stats::default();
        for (p, outcome) in outcomes.iter().filter(|(p, _)| p.volume != 0) {
            neighbors.add(*p, outcome);
        }
        neighbors.write(&mut log, "neighbors", window)?;
    }
    let (mut sum, mut squares) = (0.0, 0.0);
    for volume in 0..volumes {
        let mut stats = Stats::default();
        for (p, outcome) in outcomes.iter().filter(|(p, _)| p.volume == volume) {
            stats.add(*p, outcome);
        }
        stats.write(&mut log, &format!("volume={volume}"), window)?;
        let fraction = stats.in_window as f64 / stats.scheduled as f64;
        sum += fraction;
        squares += fraction * fraction;
    }
    if squares == 0.0 {
        writeln!(log, "jain_in_window=NA")?;
    } else {
        let jain = sum * sum / (volumes as f64 * squares);
        writeln!(log, "jain_in_window={jain:.6}")?;
    }
    writeln!(
        log,
        "session volume cycle scheduled_ns dispatched_ns finished_ns committed"
    )?;
    for (p, outcome) in outcomes {
        for (i, sample) in (0..).zip(&outcome.samples) {
            write!(
                log,
                "{} {} {i} {} {} {} ",
                p.index,
                p.volume,
                p.due(i).as_nanos(),
                sample.sent.as_nanos(),
                sample.finished.as_nanos()
            )?;
            match sample.committed {
                Ok(level) => writeln!(log, "{level}")?,
                Err(_) => writeln!(log, "failed")?,
            }
        }
    }
    log.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_counts_distinguish_failures_from_unissued_work() -> io::Result<()> {
        let mut outcome = Outcome::default();
        let [hit, miss, ..] = &mut outcome.stages;
        hit.measure(|| Ok(())).map_err(io::Error::other)?;
        let failure: Result<()> = miss.measure(|| Err("timeout".into()));
        assert_eq!(failure, Err("timeout".into()));
        let mut log = Vec::new();
        report(
            &mut log,
            &[],
            &[(Plan::new(0, 1, 1, 1, 1, 1), outcome)],
            1,
            1,
            1,
            true,
        )?;
        let text = String::from_utf8_lossy(&log);
        assert!(text.contains("stage=lookup_hit calls=1 failed=0"));
        assert!(text.contains("stage=lookup_miss calls=1 failed=1"));
        assert!(text.contains("stage=read_4k calls=0 failed=0"));
        Ok(())
    }

    #[test]
    fn fairness_measures_fraction_served_at_unequal_demand() -> io::Result<()> {
        let complete = |n| Outcome {
            samples: (0..n)
                .map(|i| Sample {
                    sent: Duration::from_millis(i * 10),
                    finished: Duration::from_millis(i * 10 + 1),
                    committed: Ok(0),
                })
                .collect(),
            ..Outcome::default()
        };
        let outcomes = [
            (Plan::new(0, 2, 2, 10, 1, 3), complete(3)),
            (Plan::new(1, 2, 2, 10, 1, 1), complete(1)),
        ];
        let mut log = Vec::new();
        report(&mut log, &[], &outcomes, 2, 10, 3, true)?;
        let text = String::from_utf8_lossy(&log);
        assert!(text.contains("jain_in_window=1.000000"), "{text}");
        Ok(())
    }

    #[test]
    fn late_work_stays_in_denominator_and_lost_work_is_explicit() -> io::Result<()> {
        let sample = |start, finish, committed| Sample {
            sent: Duration::from_millis(start),
            finished: Duration::from_millis(finish),
            committed,
        };
        let outcomes = [
            (
                Plan::new(0, 2, 2, 10, 3, 1),
                Outcome {
                    samples: vec![
                        sample(0, 300, Ok(0)),
                        sample(300, 700, Ok(2)),
                        sample(700, 800, Ok(0)),
                    ],
                    ..Outcome::default()
                },
            ),
            (
                Plan::new(1, 2, 2, 10, 3, 1),
                Outcome {
                    samples: vec![sample(100, 150, Err("timeout".into()))],
                    failure: Some("timeout".into()),
                    ..Outcome::default()
                },
            ),
        ];
        let mut text = Vec::new();
        report(&mut text, &[], &outcomes, 2, 10, 1, true)?;
        let text = String::from_utf8_lossy(&text);
        assert!(
            text.contains(
                "scheduled=6 completed=3 failed=1 unissued=2 failed_sessions=1 in_window=1"
            )
        );
        assert!(text.contains("elapsed_ns=800000000 cycles_per_second=3.750"));
        assert!(text.contains("scheduled_p99_ns=500000000"));
        assert!(text.contains("queue_p99_ns=300000000"));
        assert!(text.contains("0 0 2 400000000 700000000 800000000 0"));
        assert!(text.contains("jain_in_window=0.500000"));
        Ok(())
    }
}
