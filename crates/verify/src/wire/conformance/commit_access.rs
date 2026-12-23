//! COMMIT authorization and replay across permission changes on disposable ext4.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Setattr,
    Chmod,
    NonOwner,
}

impl Trace<'_> {
    // Keep the original slot occupied while the other session or the guest
    // changes permissions. A fresh request afterwards must check access again.
    fn commit_across(
        &mut self,
        handle: &[u8],
        status: u32,
        change: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut req = self.sequence("COMMIT across chmod", 4, true)?;
        req.args.putfh(handle)?;
        req.args.words(&[5, 0, 0, 0, 10]);
        let ops = if status == 0 { 4 } else { 3 };
        let reply = self.exchange(&mut req, false)?;
        let body = self.response(&reply, &req, status, ops)?;
        if status == 0 {
            self.commit_success(body, handle, self.verifier.ok_or("missing verifier")?)?;
        } else {
            let mut res = Xdr(body);
            res.op(22)?;
            res.expect("COMMIT", 5)?;
            res.expect("ACCESS", 13)?;
            res.end()?;
        }
        change()?;
        let replay = self.exchange(&mut req, true)?;
        ensure(
            self.response(&replay, &req, status, ops)? == body,
            "cached COMMIT changed after chmod",
        )
    }
}

pub(crate) fn check(
    mut clients: [(TcpStream, std::fs::File); 2],
    nonce: u64,
    peer: Peer,
    log: &mut impl Write,
    mut observe: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    // Both servers now answer alike: the manifest says whose run it was, so
    // one peer's record can never stand for the other's.
    writeln!(log, "peer {peer:?}").map_err(|e| e.to_string())?;
    let [mut other, mut writer] = Trace::directory_clients(&mut clients, nonce);
    let (a, _, dir) = other.setup()?;
    let (b, owner, same) = writer.setup()?;
    ensure(
        a != b && other.session != writer.session && dir == same,
        "client separation",
    )?;
    let item = other.resolve(Some(&dir), "item")?;
    let data = other.resolve(Some(&dir), "data")?;
    let first = other.commit_inode(&item, "1000", "1000", 0o644)?;
    let second = other.commit_inode(&data, "1000", "1000", 0o644)?;
    ensure(first != second, "aliased backing inodes")?;
    let mut step = 0;
    let mut change = |trace: &mut Trace<'_>, fh: &[u8], mode: u32, case: Change| {
        if case == Change::Setattr {
            trace.set_regular_mode(fh, mode)?;
        }
        let (uid, gid) = if case != Change::NonOwner {
            ("1000", "1000")
        } else {
            ("1111", "37")
        };
        let ino = if fh == item { first } else { second };
        step += 1;
        observe(&format!(
            "OBSERVED COMMIT {peer:?} {step} {ino} {uid}:{gid} {mode:o} 1"
        ))?;
        ensure(
            trace.commit_inode(fh, uid, gid, mode)? == ino,
            "wrong inode after change",
        )
    };
    // The owner may commit what it wrote whatever the mode now says, as with
    // Linux nfsd; anyone else needs write permission.
    let owner_status = 0;
    for (case, byte) in [
        (Change::Setattr, 0x49),
        (Change::Chmod, 0x51),
        (Change::NonOwner, 0x61),
    ] {
        let restore = if case != Change::NonOwner {
            0o644
        } else {
            0o666
        };
        if case == Change::NonOwner {
            change(&mut other, &data, restore, case)?;
        }
        let file = writer.open(&dir, b, &owner, "data", false, Some(&data))?;
        let block = [byte; BLOCK];
        ensure(
            writer.write_payload(&file, 0, 1, &block)? == 0,
            "expected UNSTABLE4",
        )?;
        writer.update(0, &block)?;
        let verifier = writer.verifier.ok_or("missing verifier")?;
        if case == Change::Setattr {
            // Clean, unopened owner file. Replay OK after revocation and
            // replay the restricted result after restoring permissions.
            writer.commit_across(&item, 0, || change(&mut other, &item, 0o400, case))?;
            writer.commit_across(&item, owner_status, || {
                change(&mut other, &item, 0o644, case)
            })?;
            writer.commit_range(&item, 0, 0, verifier)?;
        }
        change(&mut other, &data, 0o400, case)?;
        let status = if case != Change::NonOwner {
            owner_status
        } else {
            13
        };
        writer.commit_across(&data, status, || Ok(()))?;
        writer.commit_across(&data, status, || change(&mut other, &data, restore, case))?;
        writer.commit_range(&data, 0, 0, verifier)?;
        writer.read(&file, 0, BLOCK, None)?;
        writer.close(&file, false)?;
        let label = match case {
            Change::Setattr => "setattr",
            Change::Chmod => "chmod",
            Change::NonOwner => "nonowner",
        };
        writeln!(log, "COMMIT {label} restricted={status} restored=0")
            .map_err(|e| e.to_string())?;
    }
    change(&mut other, &data, 0o644, Change::Chmod)?;
    other.destroy(a)?;
    writer.destroy(b)
}
