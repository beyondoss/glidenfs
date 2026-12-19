//! Judge a recovered file after a whole-file COMMIT that overlapped later
//! writes. RFC 8881 §18.3.3 flushes what was "previously written" with
//! UNSTABLE4, so only writes whose reply preceded the COMMIT request are
//! covered. Every other write sent before the COMMIT reply is racing: the
//! server may or may not have persisted it, but each unit must be whole.
use super::{BLOCK, FILE};

/// One racing write: the unit holds `old` or `new`, never anything else.
pub(crate) struct Racing {
    pub offset: usize,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
}

pub(crate) struct Plan {
    /// Bytes the COMMIT covers. Racing ranges hold their old content here.
    pub committed: Vec<u8>,
    pub racing: Vec<Racing>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Old,
    New,
}

#[derive(Debug)]
pub(crate) struct Judgement {
    /// First covered byte that differs: offset, expected, recovered.
    pub first_lost: Option<(usize, u8, u8)>,
    pub lost_bytes: usize,
    /// Per racing write: the outcome, or the first offset matching neither.
    pub racing: Vec<(usize, std::result::Result<Outcome, usize>)>,
}

impl Judgement {
    pub(crate) fn committed_ok(&self) -> bool {
        self.first_lost.is_none()
    }

    pub(crate) fn racing_ok(&self) -> bool {
        self.racing.iter().all(|(_, outcome)| outcome.is_ok())
    }

    pub(crate) fn summary(&self) -> String {
        let count = |wanted| self.racing.iter().filter(|(_, o)| *o == Ok(wanted)).count();
        match self.first_lost {
            None => format!(
                "committed=ok racing_old={} racing_new={} racing_torn={}",
                count(Outcome::Old),
                count(Outcome::New),
                self.racing.iter().filter(|(_, o)| o.is_err()).count()
            ),
            Some((offset, want, got)) => format!(
                "committed=LOST first_offset={offset} expected={want:#04x} recovered={got:#04x} lost_bytes={}",
                self.lost_bytes
            ),
        }
    }
}

impl Plan {
    pub(crate) fn judge(&self, recovered: &[u8]) -> Result<Judgement, String> {
        if recovered.len() != FILE || self.committed.len() != FILE {
            return Err(format!(
                "recovered {} bytes, expected {FILE}",
                recovered.len()
            ));
        }
        let mut racing = vec![false; FILE / BLOCK];
        for r in &self.racing {
            let end = r.offset + BLOCK;
            if r.offset % BLOCK != 0 || end > FILE || r.old.len() != BLOCK || r.new.len() != BLOCK {
                return Err(format!("invalid racing unit at {}", r.offset));
            }
            let slot = racing
                .get_mut(r.offset / BLOCK)
                .ok_or("racing unit range")?;
            if std::mem::replace(slot, true) {
                return Err(format!("racing unit {} listed twice", r.offset));
            }
        }
        let mut lost = Judgement {
            first_lost: None,
            lost_bytes: 0,
            racing: Vec::new(),
        };
        for (block, (want, got)) in self
            .committed
            .chunks_exact(BLOCK)
            .zip(recovered.chunks_exact(BLOCK))
            .enumerate()
        {
            if racing.get(block) == Some(&true) {
                continue;
            }
            for (i, (w, g)) in want.iter().zip(got).enumerate() {
                if w != g {
                    lost.lost_bytes += 1;
                    lost.first_lost.get_or_insert((block * BLOCK + i, *w, *g));
                }
            }
        }
        for r in &self.racing {
            let got = recovered
                .get(r.offset..r.offset + BLOCK)
                .ok_or("racing unit range")?;
            let outcome = if got == r.old {
                Ok(Outcome::Old)
            } else if got == r.new {
                Ok(Outcome::New)
            } else {
                let bad = got
                    .iter()
                    .zip(&r.old)
                    .zip(&r.new)
                    .position(|((g, o), n)| g != o && g != n)
                    .unwrap_or(0);
                Err(r.offset + bad)
            };
            lost.racing.push((r.offset, outcome));
        }
        Ok(lost)
    }
}

/// How one write's in-flight interval relates to the COMMIT's, in
/// nanoseconds on one monotonic clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Relation {
    /// The reply arrived before the COMMIT was sent: covered by the COMMIT.
    Settled,
    /// Sent before the COMMIT, reply after it was sent.
    Entering,
    /// Sent and answered while the COMMIT was in flight.
    Nested,
    /// Sent while the COMMIT was in flight, answered after its reply or never.
    Open,
    /// Sent after the COMMIT reply.
    After,
}

impl Relation {
    pub(crate) fn of(commit: (i128, i128), sent: i128, reply: Option<i128>) -> Self {
        let (start, end) = commit;
        match reply {
            Some(r) if r < start => Self::Settled,
            _ if sent > end => Self::After,
            Some(r) if sent > start && r < end => Self::Nested,
            _ if sent > start => Self::Open,
            _ => Self::Entering,
        }
    }

    /// A write sent while the COMMIT was in flight.
    pub(crate) fn overlaps(self) -> bool {
        matches!(self, Self::Nested | Self::Open)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(tag: u8) -> Vec<u8> {
        vec![tag; BLOCK]
    }

    fn set(image: &mut [u8], at: usize, tag: u8) -> Result<(), String> {
        image
            .get_mut(at * BLOCK..(at + 1) * BLOCK)
            .ok_or("outside the image")?
            .copy_from_slice(&block(tag));
        Ok(())
    }

    fn plan() -> Result<Plan, String> {
        let mut committed = vec![0; FILE];
        for (i, tag) in (1..=8).enumerate() {
            set(&mut committed, i, tag)?;
        }
        Ok(Plan {
            committed,
            racing: vec![
                Racing {
                    offset: 10 * BLOCK,
                    old: block(0),
                    new: block(0xaa),
                },
                Racing {
                    offset: 3 * BLOCK,
                    old: block(4),
                    new: block(0xbb),
                },
            ],
        })
    }

    fn outcomes(found: &Judgement) -> Vec<Result<Outcome, usize>> {
        found.racing.iter().map(|r| r.1).collect()
    }

    #[test]
    fn racing_units_may_be_old_or_new_and_are_reported() -> Result<(), String> {
        let plan = plan()?;
        let mut disk = plan.committed.clone();
        let old = plan.judge(&disk)?;
        assert!(old.committed_ok() && old.racing_ok());
        assert_eq!(outcomes(&old), [Ok(Outcome::Old), Ok(Outcome::Old)]);
        set(&mut disk, 10, 0xaa)?;
        let mixed = plan.judge(&disk)?;
        assert!(mixed.committed_ok() && mixed.racing_ok());
        assert_eq!(outcomes(&mixed), [Ok(Outcome::New), Ok(Outcome::Old)]);
        set(&mut disk, 3, 0xbb)?;
        let new = plan.judge(&disk)?;
        assert_eq!(outcomes(&new), [Ok(Outcome::New), Ok(Outcome::New)]);
        assert!(new.summary().contains("racing_new=2"));
        Ok(())
    }

    #[test]
    fn a_missing_committed_block_fails_at_its_offset() -> Result<(), String> {
        let plan = plan()?;
        for victim in [0, 5, 7] {
            let mut disk = plan.committed.clone();
            set(&mut disk, victim, 0)?;
            let found = plan.judge(&disk)?;
            assert!(!found.committed_ok());
            assert_eq!(found.first_lost.map(|l| l.0), Some(victim * BLOCK));
            assert_eq!(found.lost_bytes, BLOCK);
            assert!(
                found
                    .summary()
                    .contains(&format!("first_offset={}", victim * BLOCK))
            );
        }
        Ok(())
    }

    #[test]
    fn one_wrong_committed_byte_fails_even_beside_a_racing_write() -> Result<(), String> {
        let plan = plan()?;
        let mut disk = plan.committed.clone();
        set(&mut disk, 3, 0xbb)?;
        let at = 4 * BLOCK + 17;
        *disk.get_mut(at).ok_or("offset")? ^= 1;
        let found = plan.judge(&disk)?;
        assert_eq!(found.first_lost.map(|l| l.0), Some(at));
        assert_eq!(found.lost_bytes, 1);
        // Stray bytes in the untouched tail are not covered by any write.
        let mut stray = plan.committed.clone();
        *stray.get_mut(FILE - 1).ok_or("offset")? = 9;
        assert_eq!(plan.judge(&stray)?.first_lost.map(|l| l.0), Some(FILE - 1));
        Ok(())
    }

    #[test]
    fn a_racing_unit_that_is_neither_old_nor_new_is_torn() -> Result<(), String> {
        let plan = plan()?;
        let mut disk = plan.committed.clone();
        disk.get_mut(10 * BLOCK..10 * BLOCK + 100)
            .ok_or("range")?
            .fill(0xaa);
        let found = plan.judge(&disk)?;
        assert!(found.committed_ok() && !found.racing_ok());
        assert_eq!(outcomes(&found), [Err(10 * BLOCK), Ok(Outcome::Old)]);
        Ok(())
    }

    #[test]
    fn malformed_plans_and_short_images_are_rejected() -> Result<(), String> {
        let mut plan = plan()?;
        assert!(plan.judge(&vec![0; FILE - 1]).is_err());
        plan.racing.push(Racing {
            offset: 10 * BLOCK,
            old: block(0),
            new: block(1),
        });
        assert!(plan.judge(&vec![0; FILE]).is_err());
        Ok(())
    }

    #[test]
    fn relations_follow_the_in_flight_intervals() {
        let commit = (100, 200);
        assert_eq!(Relation::of(commit, 10, Some(99)), Relation::Settled);
        assert_eq!(Relation::of(commit, 90, Some(150)), Relation::Entering);
        assert_eq!(Relation::of(commit, 90, Some(250)), Relation::Entering);
        assert_eq!(Relation::of(commit, 120, Some(180)), Relation::Nested);
        assert_eq!(Relation::of(commit, 120, Some(250)), Relation::Open);
        assert_eq!(Relation::of(commit, 120, None), Relation::Open);
        assert_eq!(Relation::of(commit, 201, Some(300)), Relation::After);
        assert!(Relation::Nested.overlaps() && Relation::Open.overlaps());
        for no in [Relation::Settled, Relation::Entering, Relation::After] {
            assert!(!no.overlaps());
        }
    }
}
