//! RFC 8881 §§5.12, 13.1, 17. Check the advertised role before interpreting
//! optional operation results. The Linux fixture advertises an MDS.
use super::*;

const NOTSUPP: u32 = 10004;
const LAYOUT_ATTRS: u128 = (3 << 62) | (7 << 64) | (1 << 68);

impl Peer {
    pub(super) fn check_role(self, flags: u32, log: &mut impl Write) -> Result<()> {
        writeln!(log, "EXCHANGE_ID flags={flags:#x}").map_err(|e| e.to_string())?;
        let role = match self {
            Self::Linux => 0x20000,
            Self::GlideNfs => 0x10000,
        };
        ensure(flags & 0x70000 == role, "unexpected pNFS role")
    }

    fn check_attributes(self, supported: u128, returned: u128) -> Result<()> {
        ensure(
            supported & ((1 << 32) | (1 << 74)) == 0,
            "guard tests require unadvertised mimetype and mode_set_masked",
        )?;
        let layouts = match self {
            Self::GlideNfs => 0,
            Self::Linux => (1 << 62) | (3 << 64),
        };
        let expected = 0x81 | layouts;
        ensure(
            supported & (0x81 | LAYOUT_ATTRS) == expected && returned == expected,
            "unexpected layout attributes",
        )
    }
}

pub(super) fn bitmap(x: &mut Xdr<'_>) -> Result<u128> {
    let count = x.word()?;
    ensure(count <= 4, "attribute bitmap exceeds fixture limits")?;
    let mut mask = 0;
    for n in 0..count {
        mask |= u128::from(x.word()?) << (32 * n);
    }
    Ok(mask)
}

impl Trace<'_> {
    pub(super) fn capabilities(
        &mut self,
        peer: Peer,
        handle: &[u8],
        log: &mut impl Write,
    ) -> Result<()> {
        let mut req = self.sequence("layout attributes", 4, true)?;
        req.args.putfh(handle)?;
        // supported_attrs, named_attr and the readable layout attributes.
        // layout_hint (63) is write-only.
        req.args.words(&[9, 3, 0x81, 1 << 30, 0x17, 10]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(9)?;
        let returned = bitmap(&mut res)?;
        let mut attrs = Xdr(res.opaque(4096)?);
        let supported = bitmap(&mut attrs)?;
        writeln!(
            log,
            "GETATTR supported={supported:#x} returned={returned:#x}"
        )
        .map_err(|e| e.to_string())?;
        peer.check_attributes(supported, returned)?;
        ensure(!attrs.boolean()?, "named attributes advertised")?;
        if peer == Peer::Linux {
            attrs.expect("fs_layout_types count", 0)?;
            attrs.expect("layout_types count", 0)?;
            let blocksize = attrs.word()?;
            ensure(blocksize.is_power_of_two(), "invalid layout_blksize")?;
            writeln!(log, "layout_blksize={blocksize}").map_err(|e| e.to_string())?;
        }
        attrs.end()?;
        self.handle(res, Some(handle))?;
        Ok(())
    }

    pub(super) fn operation_support(
        &mut self,
        peer: Peer,
        dir: &[u8],
        file: &Open,
        log: &mut impl Write,
    ) -> Result<()> {
        self.capabilities(peer, &file.handle, log)?;
        // The OPEN state is valid for a first LAYOUTGET. It deliberately
        // isn't a delegation or a layout grant for the return/commit cases.
        for (name, op, before, use_state, after, linux) in [
            ("DELEGPURGE", 7, &[0, 0][..], false, &[][..], NOTSUPP),
            ("DELEGRETURN", 8, &[], true, &[], 10025),
            ("OPENATTR", 19, &[0], false, &[], NOTSUPP),
            ("GET_DIR_DELEGATION", 46, &[0; 10], false, &[], 0),
            (
                "GETDEVICEINFO",
                47,
                &[0, 0, 0, 0, 1, 4096, 0],
                false,
                &[],
                2,
            ),
            (
                "GETDEVICELIST",
                48,
                &[1, 1, 0, 0, 0, 0],
                false,
                &[],
                NOTSUPP,
            ),
            (
                "LAYOUTCOMMIT",
                49,
                &[0, 0, 0, 4096, 0],
                true,
                &[0, 0, 1, 0],
                10059,
            ),
            (
                "LAYOUTGET",
                50,
                &[0, 1, 1, 0, 0, 0, 4096, 0, 4096],
                true,
                &[4096],
                10059,
            ),
            ("LAYOUTRETURN", 51, &[0, 1, 3, 3], false, &[], 10059),
            ("WANT_DELEGATION", 56, &[0x100, 4], false, &[], NOTSUPP),
            // §8.8 prohibits these v4.0 operations regardless of role.
            // SETCLIENTID carries an eight-byte verifier, owner "test",
            // no callback program, empty network strings and no callback ID.
            ("OPEN_CONFIRM", 20, &[], true, &[0], NOTSUPP),
            ("RENEW", 30, &[0, 0], false, &[], 10022),
            (
                "SETCLIENTID",
                35,
                &[0, 0, 4, 0x74657374, 0, 0, 0, 0],
                false,
                &[],
                NOTSUPP,
            ),
            ("SETCLIENTID_CONFIRM", 36, &[0; 4], false, &[], NOTSUPP),
            (
                "RELEASE_LOCKOWNER",
                39,
                &[0, 0, 4, 0x74657374],
                false,
                &[],
                NOTSUPP,
            ),
        ] {
            let status = if peer == Peer::Linux { linux } else { NOTSUPP };
            let handle = if op == 46 { dir } else { &file.handle };
            let mut req = self.sequence(name, 4, true)?;
            req.args.putfh(handle)?;
            req.args.words(&[op]);
            req.args.words(before);
            if use_state {
                req.args.0.extend_from_slice(&file.state);
            }
            req.args.words(after);
            req.args.words(&[10]);
            let reply = self.exchange(&mut req, false)?;
            let mut res =
                Xdr(self.response(&reply, &req, status, if status == 0 { 4 } else { 3 })?);
            res.op(22)?;
            res.expect(name, op)?;
            res.expect("operation status", status)?;
            if status == 0 {
                res.expect("GDD4_UNAVAIL", 1)?;
                res.expect("will_signal_avail", 0)?;
                self.handle(res, Some(handle))?;
            } else {
                res.end()?;
            }
            writeln!(log, "{name} status={status}").map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_mixed_roles_and_inconsistent_attribute_claims() -> Result<()> {
        let mut log = Vec::new();
        let fixture = Peer::GlideNfs;
        fixture.check_role(0x10000, &mut log)?;
        for flags in [0, 0x20001, 0x30000, 0x50000, 0x70000] {
            assert!(fixture.check_role(flags, &mut log).is_err());
        }
        fixture.check_attributes(0x81 | (1 << 67), 0x81)?;
        for bit in [32, 62, 63, 64, 65, 66, 68, 74] {
            let extra = 0x81 | (1 << bit);
            assert!(fixture.check_attributes(extra, 0x81).is_err());
            assert!(fixture.check_attributes(0x81, extra).is_err());
        }
        assert!(fixture.check_attributes(1, 0x81).is_err());
        assert!(fixture.check_attributes(0x81, 1).is_err());
        assert!(Peer::Linux.check_attributes(0x81, 0x81).is_err());
        Ok(())
    }
}
