//! Deterministic round-robin arrivals. A delayed session never advances
//! its schedule based on a previous completion.
use std::time::Duration;

pub(super) const EXTENT: usize = 65536;

pub(crate) fn validate_load(
    sessions: usize,
    volumes: usize,
    rate: u32,
    cycles: u32,
    hot: u32,
) -> Result<(), String> {
    if !(1..=256).contains(&sessions)
        || !(1..=sessions).contains(&volumes)
        || !sessions.is_multiple_of(volumes)
        || sessions / volumes > 16
    {
        return Err(
            "expected 1..=256 sessions evenly divided across volumes, at most 16 per volume".into(),
        );
    }
    let total = sessions as u64 * u64::from(cycles);
    if !(1..=1_000_000).contains(&rate)
        || !(1..=1_000_000).contains(&total)
        || total > u64::from(rate) * 300
        || sessions as u64 > u64::from(rate) * 10
    {
        return Err("expected 1..=1000000 cycles/s, 1..=1000000 total cycles, up to 300s and <=10s between arrivals per session".into());
    }
    if hot == 0 || (hot > 1 && volumes == 1) {
        return Err("a hot volume needs a positive multiplier and at least one neighbor".into());
    }
    // The checks above bound total and rate to 10^6 and volumes to 256.
    let v = volumes as u64;
    let weights = v - 1 + u64::from(hot);
    if total / v * weights > 1_000_000 || u64::from(rate) * weights > 1_000_000 * v {
        return Err("skewed demand exceeds the rate or total sample cap".into());
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct Plan {
    pub index: usize,
    pub volume: usize,
    pub base: usize,
    pub cycles: u32,
    sessions: usize,
    rate: u32,
    shifted: bool,
}

impl Plan {
    pub fn new(
        index: usize,
        sessions: usize,
        volumes: usize,
        rate: u32,
        cycles: u32,
        hot: u32,
    ) -> Self {
        let weight = if index.is_multiple_of(volumes) {
            hot
        } else {
            1
        };
        Self {
            index,
            sessions,
            volume: index % volumes,
            base: index / volumes * EXTENT,
            rate: rate * weight,
            cycles: cycles * weight,
            shifted: weight > 1,
        }
    }
    fn time(self, ordinal: u64) -> Duration {
        Duration::from_nanos(ordinal * 1_000_000_000 / u64::from(self.rate))
    }
    pub fn due(self, cycle: u32) -> Duration {
        // Spread hot workers across the shortened period, half a hot
        // slot away from unchanged baseline arrivals on other volumes.
        let ordinal = u64::from(cycle) * self.sessions as u64 + self.index as u64;
        let nanos = ordinal * 1_000_000_000 + u64::from(self.shifted) * 500_000_000;
        Duration::from_nanos(nanos / u64::from(self.rate))
    }
    pub fn window(self) -> Duration {
        self.time(u64::from(self.cycles) * self.sessions as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_and_private_extents() -> Result<(), String> {
        for (sessions, volumes) in [(1, 1), (64, 4), (256, 256), (256, 16)] {
            validate_load(sessions, volumes, 1024, 4, 1)?;
            let mut extents = std::collections::BTreeSet::new();
            for i in 0..sessions {
                let p = Plan::new(i, sessions, volumes, 1024, 4, 1);
                assert!(p.base + EXTENT <= 1 << 20);
                assert!(extents.insert((p.volume, p.base)));
            }
        }
        for (n, v, r, c) in [
            (0, 0, 1, 1),
            (1, 0, 1, 1),
            (1, 2, 1, 1),
            (257, 257, 100, 10),
            (64, 1, 100, 10),
            (64, 5, 100, 10),
            (1, 1, 0, 1),
            (1, 1, 1, 0),
            (64, 4, 1, 1),
            (1, 1, 1, 301),
            (1, 1, 1_000_001, 1),
            (256, 256, 1_000_000, u32::MAX),
        ] {
            assert!(validate_load(n, v, r, c, 1).is_err());
        }
        Ok(())
    }

    #[test]
    fn hot_workers_share_the_window_without_moving_other_arrivals() -> Result<(), String> {
        for (n, v, rate, factor) in [(64, 4, 640, 64), (256, 256, 256, 1024)] {
            validate_load(n, v, rate, 4, factor)?;
            for i in 0..n {
                let base = Plan::new(i, n, v, rate, 4, 1);
                let p = Plan::new(i, n, v, rate, 4, factor);
                assert_eq!(p.window(), base.window());
                if i % v == 0 {
                    assert_eq!(p.cycles, 4 * factor);
                    assert!(p.due(0) > Duration::ZERO);
                } else {
                    assert_eq!(p.cycles, 4);
                    for j in 0..4 {
                        assert_eq!(p.due(j), base.due(j));
                    }
                }
                assert!(p.due(p.cycles - 1) < p.window());
            }
        }
        for factor in [0, u32::MAX] {
            assert!(validate_load(64, 4, 640, 4, factor).is_err());
        }
        assert!(validate_load(2, 1, 10, 4, 2).is_err());
        assert!(validate_load(64, 4, 640, 2100, 64).is_err());
        assert!(validate_load(64, 4, 500_000, 4, 8).is_err());
        Ok(())
    }

    #[test]
    fn scheduling_has_no_completion_feedback() {
        let a = Plan::new(0, 2, 1, 10, 4, 1);
        let b = Plan::new(1, 2, 1, 10, 4, 1);
        assert_eq!(a.due(0), Duration::ZERO);
        assert_eq!(b.due(0), Duration::from_millis(100));
        assert_eq!(a.due(1), Duration::from_millis(200));
        assert_eq!(b.due(3), Duration::from_millis(700));
        assert_eq!(b.window(), Duration::from_millis(800));
    }
}
