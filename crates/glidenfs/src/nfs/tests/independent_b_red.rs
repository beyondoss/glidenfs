//! Independent RFC 8881 tests (tests-lin2b lane); see
//! `~/.cache/tmp/gnfs-v/red-lin.md`.
use super::independent_b::{Reply, Request, Wire};
use super::*;

const ATTR_MODE: u32 = 33;
const MODE4_DEFINED: u32 = 0xfff;

// RFC 8881 §18.30.3: "On either success or failure of the operation, the
// server will return the attrsset bitmask to represent what (if any)
// attributes were successfully set. The attrsset in the response is a subset
// of the attrmask field of the obj_attributes field in the argument." So if a
// SETATTR of mode 06755 reports mode as set, a GETATTR of mode afterwards
// must read the value that was set; a server that cannot honour the set-id
// bits must not claim to have set the attribute (it may refuse or leave mode
// out of attrsset). Every mode bit it reports is a defined one (§6.2.4).
#[test]
fn na_13_attrsset_agrees_with_the_mode_a_later_getattr_returns() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), b"x")?;
    let mut w = Wire::new(&f)?;
    let v: &[u8] = b"v000";
    for want in [0o6755u32, 0o2755, 0o4755, 0o1755, 0o0640] {
        let mut set = Request::default();
        set.at(&[v, b"f"])?.setattr_mode(want)?;
        let reply = w.send(&set)?;
        let mut applied = false;
        if reply.status == 0 {
            let mut x = reply.results();
            Reply::skip_path(&mut x, 2)?;
            Reply::ok(&mut x, 34)?;
            let words = x.word()?;
            for i in 0..words {
                let word = x.word()?;
                if i == ATTR_MODE / 32 {
                    applied = word & (1 << (ATTR_MODE % 32)) != 0;
                }
            }
        }
        let mut get = Request::default();
        get.at(&[v, b"f"])?.getattr(ATTR_MODE)?;
        let reply = w.send(&get)?;
        let mut x = reply.results();
        Reply::skip_path(&mut x, 2)?;
        let got = Input(&Reply::getattr(&mut x)?).word()?;
        if applied {
            assert_eq!(
                got, want,
                "attrsset claims mode {want:#o} was set; GETATTR says {got:#o}"
            );
        }
        assert_eq!(
            got & !MODE4_DEFINED,
            0,
            "GETATTR returned undefined mode bits"
        );
    }
    Ok(())
}

// RFC 8881 §18.30.3: attrsset represents "what (if any) attributes were
// successfully set", and §6.2.4 defines MODE4_SGID. The host kernel drops
// setgid when the caller is not a member of the file's group, so the requested
// mode cannot be honoured: SETATTR answers NFS4ERR_PERM (listed for SETATTR in
// §15.2), the old mode is restored (atomic) and mode is not listed as set.
// The file's group is made root's, of which the test process is no member.
#[test]
fn na_13_a_setgid_the_host_drops_is_refused_with_perm_and_changes_nothing() -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    assert!(
        !rustix::process::geteuid().is_root(),
        "needs an unprivileged server uid"
    );
    let f = Fixture::new()?;
    let path = f.root.join("g");
    fs::write(&path, b"x")?;
    fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    let chgrp = std::process::Command::new("sudo")
        .args(["-n", "chgrp", "0"])
        .arg(&path)
        .status()?;
    assert!(chgrp.success(), "sudo chgrp 0 failed");
    let mut w = Wire::new(&f)?;
    let mut set = Request::default();
    set.at(&[b"v000", b"g"])?.setattr_mode(0o2755)?;
    let reply = w.send(&set)?;
    assert_eq!(reply.status, 1, "SETATTR of a dropped setgid");
    assert_eq!(fs::metadata(&path)?.mode() & 0o7777, 0o644);
    Ok(())
}
