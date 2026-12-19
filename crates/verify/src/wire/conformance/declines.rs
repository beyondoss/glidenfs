//! Check the OPEN state a client keeps when it gets no delegation or layout.
//! The session has no backchannel. Linux advertises an MDS but this export
//! has no layouts. RFC 8881 §§13.1, 18.16, 18.43.
use super::*;

#[derive(Clone, Copy)]
enum Probe {
    Want(u32),
    Layout { kind: u32, mode: u32 },
}

impl Probe {
    fn request(self, args: &mut Call, client: u64) -> Result<()> {
        let access = match self {
            Self::Want(want) => 3 | want,
            Self::Layout { .. } => 3,
        };
        args.words(&[18, 0, access, 0]);
        args.quad(client);
        args.opaque(b"declines")?;
        args.words(&[0, 0]); // NOCREATE, CLAIM_NULL
        args.opaque(b"item")?;
        args.words(&[10]);
        if let Self::Layout { kind, mode } = self {
            // Match CSID7's current stateid. No open or layout state before
            // this COMPOUND. The last GETFH must not execute.
            args.words(&[50, 0, kind, mode, 0, 0, 0, 8192, 0, 8192]);
            args.words(&[1, 0, 0, 0, 4096, 10]);
        }
        Ok(())
    }

    fn delegation(self, peer: Peer, res: &mut Xdr<'_>) -> Result<Option<u32>> {
        let want = match self {
            Self::Layout { .. } | Self::Want(0) => {
                res.expect("OPEN_DELEGATE_NONE", 0)?;
                return Ok(None);
            }
            Self::Want(want) => want,
        };
        res.expect("OPEN_DELEGATE_NONE_EXT", 3)?;
        let expected = match (peer, want) {
            (_, 0x400) => 0,              // NOT_WANTED
            (Peer::GlideNfs, 0x500) => 7, // CANCELLED
            (Peer::Linux, 0x500) => 0,
            (Peer::GlideNfs, _) => 3, // NOT_SUPP_FTYPE
            (Peer::Linux, _) => 2,    // RESOURCE
        };
        res.expect("ond_why", expected)?;
        if expected == 2 {
            ensure(!res.boolean()?, "promised callback without backchannel")?;
        }
        Ok(Some(expected))
    }
}

impl Trace<'_> {
    // Pinned new_pnfs_client_session requires the MDS bit before it
    // creates a session. Test that gate independently with a fresh owner.
    fn mds_hint(&mut self, peer: Peer, client: u64, log: &mut impl Write) -> Result<()> {
        let owner = format!("mds-{}", self.report.nonce);
        // Match EID1b's uncached SEQUENCE. Linux can refuse the cached
        // response under this session's negotiated limit (RFC 8881 §15.1.3.7).
        let mut req = self.sequence("EXCHANGE_ID USE_PNFS_MDS", 2, false)?;
        req.args.words(&[42]);
        req.args.quad(self.report.nonce);
        req.args.opaque(owner.as_bytes())?;
        req.args.words(&[0x20000, 0, 0]); // MDS, SP4_NONE, no implementation ID
        let reply = self.rpc(req)?;
        let (other, _, flags) = self.identity_reply(&reply)?;
        ensure(other != client, "MDS owner reused the session client ID")?;
        write!(log, "USE_PNFS_MDS requested, ").map_err(|e| e.to_string())?;
        peer.check_role(flags, log)?;

        // §18.50.3 permits teardown via a different client's session.
        let mut req = self.sequence("DESTROY_CLIENTID MDS owner", 2, true)?;
        req.args.words(&[57]);
        req.args.quad(other);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(57)?;
        res.end()
    }

    pub(super) fn declines(
        &mut self,
        peer: Peer,
        dir: &[u8],
        item: &[u8],
        client: u64,
        log: &mut impl Write,
    ) -> Result<()> {
        self.mds_hint(peer, client, log)?;
        // GETDLIST1 starts by asking about layouts on a directory.
        // The independent optional operation checks repeat this on a file.
        self.capabilities(peer, dir, log)?;
        let wants = [
            0, 0x100, 0x200, 0x300, 0x400, 0x10100, 0x20200, 0x30300, 0x500,
        ];
        // File, block and flex layouts, each requested for READ and RW.
        let layouts = [1, 3, 4].into_iter().flat_map(|kind| {
            [1, 2]
                .into_iter()
                .map(move |mode| Probe::Layout { kind, mode })
        });
        for probe in wants.into_iter().map(Probe::Want).chain(layouts) {
            let (operations, status, completed) = match probe {
                Probe::Want(_) => (4, 0, 4),
                Probe::Layout { .. } if peer == Peer::Linux => (6, 10059, 5),
                Probe::Layout { .. } => (6, 10004, 5),
            };
            let label = match probe {
                Probe::Want(want) => format!("OPEN want={want:#x}"),
                Probe::Layout { kind, mode } => format!("OPEN LAYOUTGET type={kind} iomode={mode}"),
            };
            let mut req = self.sequence(&label, operations, true)?;
            req.args.putfh(dir)?;
            probe.request(&mut req.args, client)?;
            let reply = self.exchange(&mut req, false)?;
            let mut res = Xdr(self.response(&reply, &req, status, completed)?);
            res.op(22)?;
            res.op(18)?;
            let state: Id = res.fixed()?;
            let mut id = Xdr(&state);
            id.expect("new OPEN state sequence", 1)?;
            ensure(
                id.0 != [0; 12] && id.0 != [0xff; 12],
                "reserved OPEN stateid",
            )?;
            res.boolean()?; // change_info.atomic
            ensure(res.quad()? == res.quad()?, "OPEN changed directory")?;
            ensure(res.word()? & 2 == 0, "unexpected OPEN_CONFIRM")?;
            let words = res.word()?;
            ensure(words <= 4, "oversized OPEN attrset")?;
            for _ in 0..words {
                res.expect("empty OPEN attrset", 0)?;
            }
            let reason = probe.delegation(peer, &mut res)?;
            res.op(10)?;
            ensure(res.opaque(128)? == item, "OPEN returned a different object")?;
            if let Probe::Layout { .. } = probe {
                res.expect("LAYOUTGET", 50)?;
                res.expect("layout refusal", status)?;
            }
            res.end()?;
            let file = Open {
                state,
                handle: item.to_vec(),
            };
            self.read(&file, 0, 31, Some(&[b'x'; 31]))?;
            self.close(&file, false)?;
            let result =
                reason.map_or_else(|| format!("status={status}"), |n| format!("ond_why={n}"));
            writeln!(log, "{label} {result} READ and CLOSE passed").map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_require_the_expected_union_arm_and_reason() -> Result<()> {
        let decode = |peer, want, words: &[u32]| {
            let mut wire = Call::default();
            wire.words(words);
            let mut reply = Xdr(&wire.0);
            Probe::Want(want).delegation(peer, &mut reply)?;
            reply.end()
        };
        let candidate = Peer::GlideNfs;
        decode(candidate, 0x100, &[3, 3])?;
        for words in [&[0][..], &[1], &[2], &[3], &[3, 0], &[3, 2, 0], &[3, 3, 0]] {
            assert!(decode(candidate, 0x100, words).is_err());
        }
        assert!(decode(candidate, 0x500, &[3, 0]).is_err());
        assert!(decode(candidate, 0x400, &[3, 7]).is_err());
        decode(Peer::Linux, 0x10100, &[3, 2, 0])?;
        assert!(decode(Peer::Linux, 0x10100, &[3, 2, 1]).is_err());
        Ok(())
    }
}
