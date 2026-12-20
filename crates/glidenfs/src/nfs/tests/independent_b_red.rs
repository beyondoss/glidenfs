//! RED independent RFC 8881 tests (tests-lin2b lane); see
//! `~/.cache/tmp/gnfs-v/red-lin.md`. Not on main.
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
