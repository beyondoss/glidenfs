//! RFC 8881 §§18.40–44. No layout is available on either fixture. Exercise
//! the requests that still make sense without inventing a grant or device.
use super::*;

const NOTSUPP: u32 = 10004;
const NOFILEHANDLE: u32 = 10020;
const LAYOUTUNAVAILABLE: u32 = 10059;
const BLOCK_VOLUME: u32 = 3;
const FLEX_FILES: u32 = 4;
const READ: u32 = 1;
const RW: u32 = 2;

fn refusal(mut res: Xdr<'_>, op: u32, status: u32) -> Result<()> {
    res.expect("layout operation", op)?;
    res.expect("layout refusal", status)?;
    res.end()
}

impl Trace<'_> {
    pub(super) fn layouts(
        &mut self,
        peer: Peer,
        dir: &[u8],
        file: &Open,
        log: &mut impl Write,
    ) -> Result<()> {
        let before = self.object_change(&file.handle)?;
        let mut probe = |label: &str, fh: Option<&[u8]>, op, args: &Call, linux| {
            let count = 3 + u32::from(fh.is_some());
            let mut req = self.sequence(label, count, false)?;
            if let Some(handle) = fh {
                req.args.putfh(handle)?;
            }
            req.args.words(&[op]);
            req.args.0.extend_from_slice(&args.0);
            req.args.words(&[24]); // PUTROOTFH would succeed even without a current FH.
            let status = match peer {
                Peer::GlideNfs => NOTSUPP,
                Peer::Linux => linux,
            };
            let reply = self.exchange(&mut req, false)?;
            let mut res = Xdr(self.response(&reply, &req, status, count - 1)?);
            if fh.is_some() {
                res.op(22)?;
            }
            refusal(res, op, status)?;
            writeln!(log, "{label} status={status}").map_err(|e| e.to_string())
        };

        for kind in [BLOCK_VOLUME, FLEX_FILES] {
            // GETDLIST1 and GETDINFO1 never enter their loops on empty lists.
            let mut list = Call::default();
            list.words(&[kind, u32::MAX, 0, 0, 0, 0]);
            probe(
                &format!("GETDEVICELIST type={kind}"),
                Some(dir),
                48,
                &list,
                NOTSUPP,
            )?;
            let mut info = Call::default();
            info.words(&[0, 0, 0, 0, kind, u32::MAX, 0]);
            let handle = if kind == BLOCK_VOLUME {
                dir
            } else {
                &file.handle
            };
            let label = format!("GETDEVICEINFO unknown type={kind}");
            probe(&label, Some(handle), 47, &info, NOENT)?;
            probe(&format!("{label} no FH"), None, 47, &info, NOENT)?;
        }

        // §12.5.2. A refused first request leaves us without layout state.
        // Keep using the OPEN stateid. The zero sequence variant is the
        // GETLAYOUT100 open stateid, never a zero-sequence layout stateid.
        let mut any_seq = file.state;
        any_seq
            .first_chunk_mut::<4>()
            .ok_or("short OPEN stateid")?
            .fill(0);
        for (kind, mode, length, min, state) in [
            (BLOCK_VOLUME, RW, 8192, 8192, file.state),
            (BLOCK_VOLUME, RW, 16384, 16384, file.state),
            // GETLAYOUT1 and LAYOUTCOMMIT1 ask for four blocks. The
            // isolated Linux export reports layout_blksize=1024.
            (BLOCK_VOLUME, RW, 4096, 4096, file.state),
            (BLOCK_VOLUME, READ, u64::MAX, 4096, file.state),
            (BLOCK_VOLUME, READ, u64::MAX, 4096, any_seq),
            (FLEX_FILES, RW, 8192, 8192, file.state),
            (FLEX_FILES, RW, u64::MAX, 8192, file.state),
            (FLEX_FILES, READ, u64::MAX, 8192, file.state),
            // The pinned flex helper specifies 4196 bytes, including for RW.
            (FLEX_FILES, READ, u64::MAX, 4196, file.state),
            (FLEX_FILES, RW, u64::MAX, 4196, file.state),
        ] {
            let seq = Xdr(&state).word()?;
            let label =
                format!("LAYOUTGET type={kind} iomode={mode} len={length} min={min} seq={seq}");
            let mut args = Call::default();
            args.words(&[0, kind, mode]);
            args.quad(0);
            args.quad(length);
            args.quad(min);
            args.0.extend_from_slice(&state);
            args.words(&[0xffff]);
            probe(&label, Some(&file.handle), 50, &args, LAYOUTUNAVAILABLE)?;
        }

        // LAYOUTRET2 and LAYOUTRET3 bulk scopes carry no layout stateid.
        let mut fsid = Call::default();
        fsid.words(&[0, BLOCK_VOLUME, 3, 2]);
        probe(
            "LAYOUTRETURN block FSID",
            Some(dir),
            51,
            &fsid,
            LAYOUTUNAVAILABLE,
        )?;
        let mut all = Call::default();
        all.words(&[0, BLOCK_VOLUME, 3, 3]);
        probe("LAYOUTRETURN block ALL", None, 51, &all, NOFILEHANDLE)?;

        self.test_ids(&file.state, &[0, 0, 10025, 10025])?;
        self.read(file, 0, BLOCK, None)?;
        self.read(file, FILE - BLOCK, BLOCK, None)?;
        ensure(
            self.object_change(&file.handle)? == before,
            "layout probes changed the file",
        )?;
        writeln!(
            log,
            "Layout refusals preserved OPEN state, first and last blocks, EOF and change"
        )
        .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_must_end_at_the_expected_operation() -> Result<()> {
        let check = |words: &[u32]| {
            let mut reply = Call::default();
            reply.words(words);
            refusal(Xdr(&reply.0), 50, NOTSUPP)
        };
        check(&[50, NOTSUPP])?;
        for words in [
            &[50][..],
            &[50, 0],
            &[51, NOTSUPP],
            &[50, LAYOUTUNAVAILABLE],
            &[50, NOTSUPP, 24, 0],
        ] {
            assert!(check(words).is_err());
        }
        Ok(())
    }
}
