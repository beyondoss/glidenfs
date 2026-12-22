//! Same-directory RENAME and reconnect checks.
use super::*;

use std::collections::BTreeMap;
use std::net::Shutdown;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(5);

// TYPE, CHANGE, SIZE, FSID and LEASE_TIME. Forty bytes of attribute values.
const ATTRS: u32 = (1 << 1) | (1 << 3) | (1 << 4) | (1 << 8) | (1 << 10);
const TOO_BIG_TO_CACHE: u32 = 10067;

/// One look at the watched directory: its change value, what LOOKUP found of
/// the two names, and the change value again. As for any client cache (RFC 8881
/// §10.8.1), the names belong to a value only when both reads gave it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Sighting {
    opened: u64,
    names: Names,
    closed: u64,
}

/// Which of RENAME's two names resolve to the renamed file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Names {
    item: bool,
    moved: bool,
}

const UNMOVED: Names = Names {
    item: true,
    moved: false,
};
const MOVED: Names = Names {
    item: false,
    moved: true,
};

/// What a watcher may see of a directory while one RENAME changes it from
/// `before` to `after`. A read that runs beside the RENAME cannot know which
/// names it saw, so it may report a value of its own between the two (RFC 8881
/// §5.8.1.4). Values never go down or leave that range, and no value is seen
/// with two different contents, counting the renaming client's own reads:
/// the old names under `before`, the new names under `after`.
fn judge_watch(before: u64, after: u64, seen: &[Sighting]) -> Result<()> {
    ensure(before < after, "RENAME did not advance the directory")?;
    let values = || seen.iter().flat_map(|s| [s.opened, s.closed]);
    ensure(values().is_sorted(), "watched change value went down")?;
    ensure(
        values().all(|v| (before..=after).contains(&v)),
        "watched change value outside the RENAME",
    )?;
    ensure(
        seen.last().is_some_and(|s| s.names == MOVED),
        "watcher never saw the move",
    )?;
    let mut contents = BTreeMap::from([(before, UNMOVED), (after, MOVED)]);
    for s in seen.iter().filter(|s| s.opened == s.closed) {
        ensure(
            *contents.entry(s.opened).or_insert(s.names) == s.names,
            "one change value, two directory contents",
        )?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum Scenario<'a> {
    AfterCommit(&'a [u8]),
    Plain,
    OversizedGetattr,
}

impl Trace<'_> {
    // §2.10.6.4. The RPC through RENAME is 144 bytes. A 60-byte GETATTR
    // exceeds the cache alone. Its error fits in 152. GETFH must not execute.
    pub(super) fn overflow_rename(&mut self, log: &mut impl Write) -> Result<()> {
        let (_, _, dir) = self.setup_with_cache(192)?;
        ensure(
            self.limits.cached == 192 && self.limits.ops >= 6,
            "unexpected cache or operation limit",
        )?;
        let item = self.resolve(Some(&dir), "item")?;
        // Prove that this GETATTR itself is supported and has the expected
        // wire size on this session before exercising the cached failure.
        let mut probe = self.sequence("GETATTR cache sizing", 3, true)?;
        probe.args.putfh(&dir)?;
        probe.args.words(&[9, 1, ATTRS]);
        let reply = self.rpc(probe)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(9)?;
        res.expect("GETATTR bitmap length", 1)?;
        res.expect("GETATTR attributes", ATTRS)?;
        res.expect("GETATTR data length", 40)?;
        res.expect("NF4DIR", 2)?;
        self.last_change = Some(res.quad()?);
        res.quad()?; // directory size
        res.take(16)?; // fsid
        ensure(res.word()? > 0, "zero lease")?;
        res.end()?;
        writeln!(
            log,
            "RENAME overflow cached={} response={} GETATTR=60",
            self.limits.cached, self.limits.response
        )
        .map_err(|e| e.to_string())?;
        self.lost_rename(&dir, &item, Scenario::OversizedGetattr, log)
    }

    pub(super) fn rename_request(&mut self, dir: &[u8], from: &str, to: &str) -> Result<Request> {
        self.rename_scenario(dir, from, to, Scenario::Plain)
    }

    fn rename_scenario(
        &mut self,
        dir: &[u8],
        from: &str,
        to: &str,
        scenario: Scenario<'_>,
    ) -> Result<Request> {
        let count = match scenario {
            Scenario::AfterCommit(_) => 7,
            Scenario::Plain => 4,
            Scenario::OversizedGetattr => 6,
        };
        let mut req = self.sequence(&format!("RENAME {from} to {to}"), count, true)?;
        if let Scenario::AfterCommit(file) = scenario {
            req.args.putfh(file)?;
            req.args.words(&[5, 0, 37, 601, 10]);
        }
        req.args.putfh(dir)?;
        req.args.words(&[32, 29]);
        req.args.opaque(from.as_bytes())?;
        req.args.opaque(to.as_bytes())?;
        if let Scenario::OversizedGetattr = scenario {
            req.args.words(&[9, 1, ATTRS, 10]);
        }
        Ok(req)
    }

    pub(super) fn object_change(&mut self, handle: &[u8]) -> Result<u64> {
        let mut req = self.sequence("GETATTR change", 3, true)?;
        req.args.putfh(handle)?;
        req.args.words(&[9, 1, 1 << 3]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(9)?;
        res.expect("bitmap length", 1)?;
        res.expect("change attribute", 1 << 3)?;
        res.expect("change length", 8)?;
        let change = res.quad()?;
        res.end()?;
        Ok(change)
    }

    pub(super) fn entry(&mut self, dir: &[u8], name: &str, expected: Option<&[u8]>) -> Result<()> {
        let mut req = self.sequence(&format!("LOOKUP {name} GETFH"), 4, true)?;
        req.args.putfh(dir)?;
        req.args.words(&[15]);
        req.args.opaque(name.as_bytes())?;
        req.args.words(&[10]);
        req.miss = expected.is_none();
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        if let Some(handle) = expected {
            res.op(15)?;
            self.handle(res, Some(handle))?;
        } else {
            res.expect("LOOKUP", 15)?;
            res.expect("missing entry", NOENT)?;
            res.end()?;
        }
        Ok(())
    }

    /// Whether `name` resolves in `dir`; when it does it must be `item`.
    fn finds(&mut self, dir: &[u8], name: &str, item: &[u8]) -> Result<bool> {
        let mut req = self.sequence(&format!("LOOKUP {name} GETFH"), 4, true)?;
        req.args.putfh(dir)?;
        req.args.words(&[15]);
        req.args.opaque(name.as_bytes())?;
        req.args.words(&[10]);
        let reply = self.exchange(&mut req, false)?;
        // The COMPOUND status follows the accepted RPC reply's five words.
        let mut status = Xdr(&reply);
        status.take(20)?;
        req.miss = status.word()? == NOENT;
        let mut res = Xdr(self.envelope(&reply, &req)?);
        res.op(22)?;
        if req.miss {
            res.expect("LOOKUP", 15)?;
            res.expect("missing entry", NOENT)?;
            res.end()?;
        } else {
            res.op(15)?;
            self.handle(res, Some(item))?;
        }
        Ok(!req.miss)
    }

    // A separate client must watch the move become visible before the first
    // retry. Its own slot cannot evict the missing reply from the original
    // session.
    fn watch_move(&mut self, item: &[u8]) -> Result<Vec<Sighting>> {
        let (client, _, dir) = self.setup()?;
        let start = Instant::now();
        let mut seen = Vec::new();
        loop {
            let opened = self.object_change(&dir)?;
            let moved = self.finds(&dir, "moved", item)?;
            let names = Names {
                item: self.finds(&dir, "item", item)?,
                moved,
            };
            let closed = self.object_change(&dir)?;
            seen.push(Sighting {
                opened,
                names,
                closed,
            });
            if names == MOVED {
                break;
            }
            ensure(start.elapsed() < TIMEOUT, "no directory move before retry")?;
            std::thread::sleep(Duration::from_millis(1));
        }
        self.destroy(client)?;
        Ok(seen)
    }

    pub(super) fn lost_rename(
        &mut self,
        dir: &[u8],
        item: &[u8],
        scenario: Scenario<'_>,
        log: &mut impl Write,
    ) -> Result<()> {
        self.entry(dir, "moved", None)?;
        let before = self.object_change(dir)?;
        ensure(
            self.last_change == Some(before),
            "unexpected pre-RENAME directory change",
        )?;
        let mut req = self.rename_scenario(dir, "item", "moved", scenario)?;
        self.step = "RENAME lost reply".into();
        let Channel::Live { stream, capture } = &mut self.channel else {
            return Err("reconnect requires a live fixture".into());
        };
        let io = |e: std::io::Error| e.to_string();
        let addr = stream.peer_addr().map_err(io)?;
        let original_port = stream.local_addr().map_err(io)?.port();
        let connect = || -> Result<TcpStream> {
            let socket = TcpStream::connect_timeout(&addr, TIMEOUT).map_err(io)?;
            socket.set_nodelay(true).map_err(io)?;
            socket.set_read_timeout(Some(TIMEOUT)).map_err(io)?;
            socket.set_write_timeout(Some(TIMEOUT)).map_err(io)?;
            Ok(socket)
        };
        // XID zero is reserved here for the unanswered call. The paired
        // capture stays complete and exchange() assigns fresh nonzero XIDs.
        Xdr(&req.args.0).expect("initial XID", 0)?;
        transport::send_call(stream, &req.args.0)?;
        writeln!(
            log,
            "RENAME sent unread seq={} slot=0 call={:02x?}",
            self.sequence, req.args.0
        )
        .map_err(io)?;

        let mut other = connect()?;
        let mut witness = Trace::new(
            Channel::Live {
                stream: &mut other,
                capture: *capture,
            },
            !self.report.nonce,
            "observer".into(),
        );
        let seen = witness
            .watch_move(item)
            .map_err(|e| format!("observer {}: {e}", witness.step))?;
        ensure(
            witness.session != self.session,
            "observer shares original session",
        )?;
        writeln!(
            log,
            "RENAME witnessed item absent, moved original FH, directory before {before}"
        )
        .map_err(io)?;

        // Closing before the witness races delivery to the Linux guest.
        // Wait for the effect, discard the unread reply, then retry over
        // a different transport. No delay or timestamp assumption is needed.
        stream.shutdown(Shutdown::Both).map_err(io)?;
        writeln!(log, "RENAME disconnected after witness without reading").map_err(io)?;
        **stream = connect()?;
        let commit = matches!(scenario, Scenario::AfterCommit(_));
        if commit {
            let retry_port = stream.local_addr().map_err(io)?.port();
            ensure(
                original_port != retry_port,
                "expected a distinct fixture connection",
            )?;
            writeln!(log, "COMMIT reconnect ports {original_port} {retry_port}").map_err(io)?;
        }
        // The directory entry can become visible while the original call
        // still syncs it. Retry SEQUENCE-only DELAY with identical slot and
        // sequence (§15.1.1.3). A misordered response during this race
        // (§2.10.6.2) cannot establish the cached success this test needs.
        let mut delay = Call::default();
        delay.words(&[1, 0, 0, 0, 0, 10008, 0, 1, 53, 10008]);
        let mut misordered = Call::default();
        misordered.words(&[1, 0, 0, 0, 0, 10063, 0, 1, 53, 10063]);
        let started = Instant::now();
        let first = loop {
            let reply = self.exchange(&mut req, true)?;
            ensure(
                reply != misordered.0,
                "inconclusive replay: SEQUENCE misordered after reconnect",
            )?;
            if reply != delay.0 {
                break reply;
            }
            writeln!(log, "RENAME SEQUENCE DELAY xid={}", self.pair).map_err(io)?;
            ensure(
                started.elapsed() < TIMEOUT,
                "RENAME retry remained in progress",
            )?;
            std::thread::sleep(Duration::from_millis(10));
        };
        let (status, count) = match scenario {
            Scenario::AfterCommit(_) => (0, 7),
            Scenario::Plain => (0, 4),
            Scenario::OversizedGetattr => (TOO_BIG_TO_CACHE, 5),
        };
        let result = self.response(&first, &req, status, count)?;
        let after = self.cached_rename_result(result, scenario)?;
        judge_watch(before, after, &seen)?;
        // §2.10.6.2 limits client retries to a lost connection. The older
        // RENAME cases separately probe unsolicited duplicates for robustness.
        let observed = if commit {
            "COMMIT replay"
        } else {
            let second = self.exchange(&mut req, true)?;
            ensure(
                self.response(&second, &req, status, count)? == result,
                "cached RENAME result changed after SEQUENCE",
            )?;
            "cached results twice"
        };
        self.entry(dir, "moved", Some(item))?;
        self.entry(dir, "item", None)?;
        ensure(
            self.object_change(dir)? == after,
            "directory changed on retry",
        )?;
        writeln!(
            log,
            "RENAME reconnected, {observed}, status={status} completed={count} directory unchanged at {after}"
        )
        .map_err(io)?;

        // Restore the original layout for the independent backing-store check.
        let undo = self.rename_request(dir, "moved", "item")?;
        let reply = self.rpc(undo)?;
        self.rename_result(&reply, None)
    }

    /// The `change_info4.after` of a RENAME reply whose `before` is the value
    /// this client held.
    fn cached_rename_result(&mut self, reply: &[u8], scenario: Scenario<'_>) -> Result<u64> {
        let mut res = Xdr(reply);
        if let Scenario::AfterCommit(handle) = scenario {
            res.op(22)?;
            res.op(5)?;
            ensure(
                self.verifier == Some(res.quad()?),
                "replayed COMMIT verifier",
            )?;
            res.op(10)?;
            ensure(res.opaque(128)? == handle, "replayed COMMIT filehandle")?;
        }
        // PUTFH and SAVEFH are 8 bytes each. RENAME includes two change_info4.
        self.rename_result(res.take(8 + 8 + 48)?, None)?;
        let after = self.last_change.ok_or("RENAME without a change value")?;
        if let Scenario::OversizedGetattr = scenario {
            res.expect("GETATTR", 9)?;
            res.expect("GETATTR cache overflow", TOO_BIG_TO_CACHE)?;
        }
        res.end()?;
        Ok(after)
    }

    pub(super) fn rename_result(&mut self, reply: &[u8], observed: Option<u64>) -> Result<()> {
        let mut res = Xdr(reply);
        for op in [22, 32, 29] {
            res.op(op)?;
        }
        // Same directory. Both change_info structures describe one mutation.
        let before = self.last_change;
        self.change(&mut res, true)?;
        let after = self.last_change;
        self.last_change = before;
        self.change(&mut res, true)?;
        ensure(
            self.last_change == after,
            "RENAME directory changes disagree",
        )?;
        if let Some(expected) = observed {
            ensure(
                after == Some(expected),
                "cached RENAME disagrees with observed change",
            )?;
        }
        res.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_overflow_preserves_rename_and_ends_at_getattr() -> Result<()> {
        let check = |tail: &[u32]| {
            let mut capture = std::io::empty();
            let mut trace = Trace::new(
                Channel::Replay {
                    capture: &mut capture,
                    pending: None,
                },
                0,
                String::new(),
            );
            trace.last_change = Some(10);
            let mut reply = Call::default();
            reply.words(&[22, 0, 32, 0, 29, 0]);
            for _ in 0..2 {
                reply.words(&[1, 0, 10, 0, 17]);
            }
            reply.words(tail);
            trace.cached_rename_result(&reply.0, Scenario::OversizedGetattr)
        };
        assert_eq!(check(&[9, 10067])?, 17);
        for bad in [&[][..], &[9], &[9, 10066], &[10, 10067], &[9, 10067, 10, 0]] {
            assert!(check(bad).is_err());
        }
        Ok(())
    }

    /// A unit test: a live run cannot produce the broken sightings. RFC 8881
    /// §5.8.1.4 and §10.8.1; each row breaks one rule of `judge_watch`.
    #[test]
    fn watched_directory_values_follow_the_rename() {
        const EMPTY: Names = Names {
            item: false,
            moved: false,
        };
        let see = |opened, names, closed| Sighting {
            opened,
            names,
            closed,
        };
        let judge = |seen: &[Sighting]| judge_watch(10, 20, seen).err();
        for good in [
            vec![see(10, UNMOVED, 10), see(13, EMPTY, 14), see(17, MOVED, 20)],
            vec![see(20, MOVED, 20)],
        ] {
            assert_eq!(judge(&good), None);
        }
        for (why, bad) in [
            (
                "watched change value went down",
                vec![see(14, UNMOVED, 13), see(20, MOVED, 20)],
            ),
            (
                "watched change value outside the RENAME",
                vec![see(9, UNMOVED, 10), see(20, MOVED, 20)],
            ),
            (
                "watched change value outside the RENAME",
                vec![see(20, MOVED, 21)],
            ),
            ("watcher never saw the move", vec![see(10, UNMOVED, 10)]),
            ("watcher never saw the move", vec![]),
            // The new names under the value the renaming client held.
            (
                "one change value, two directory contents",
                vec![see(10, MOVED, 10)],
            ),
            // The old names under the reply's after.
            (
                "one change value, two directory contents",
                vec![see(20, UNMOVED, 20), see(20, MOVED, 20)],
            ),
            // Between the two, among the watcher's own reads.
            (
                "one change value, two directory contents",
                vec![see(15, UNMOVED, 15), see(15, MOVED, 15)],
            ),
        ] {
            assert_eq!(judge(&bad).as_deref(), Some(why), "{bad:?}");
        }
        assert_eq!(
            judge_watch(10, 10, &[see(10, MOVED, 10)]).err().as_deref(),
            Some("RENAME did not advance the directory")
        );
    }

    #[test]
    fn rename_must_match_independent_change_observation() -> Result<()> {
        let check = |source, dest, observed| {
            let mut capture = std::io::empty();
            let mut trace = Trace::new(
                Channel::Replay {
                    capture: &mut capture,
                    pending: None,
                },
                0,
                String::new(),
            );
            trace.last_change = Some(10);
            let mut reply = Call::default();
            reply.words(&[22, 0, 32, 0, 29, 0]);
            for after in [source, dest] {
                reply.words(&[1]);
                reply.quad(10);
                reply.quad(after);
            }
            trace.rename_result(&reply.0, Some(observed))
        };
        check(17, 17, 17)?;
        assert!(check(17, 18, 17).is_err());
        assert!(check(18, 18, 17).is_err());
        Ok(())
    }
}
