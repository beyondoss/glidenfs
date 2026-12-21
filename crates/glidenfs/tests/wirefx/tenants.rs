//! Tenant isolation rows that need several exports in one process, over the
//! wire: TI-09, TI-10, TI-19 and TI-26. (TI-27 is
//! `properties/tenants.rs::an_export_out_of_lock_owners_leaves_the_other_export_its_locks`.)
//! Each export has a listener of its own, and each client is a client of one.
use crate::{
    ops::exec,
    rfc,
    server::{Server, Turn, fresh_root},
    wire::{Client, Dec, Enc, How, Open, Res, StateId, fail, nfs},
};

const BOTH: u32 = 3;
const DENY_NONE: u32 = 0;
const WRITE_ACCESS: u32 = 2;
const STYLE_CURRENT_FH: u32 = 0;
const RPCSEC_GSS: u32 = 6;
const UNSTABLE: u32 = 0;
const FILE_SYNC: u32 = 2;
const ANONYMOUS: StateId = StateId {
    seq: 0,
    other: [0; 12],
};

/// One process serving `exports` exports, each on a listener of its own.
fn exports(name: &str, exports: usize) -> Res<Server> {
    let roots = (0..exports)
        .map(|i| fresh_root(&format!("{name}-{i}"), false))
        .collect::<Res<Vec<_>>>()?;
    Server::start(&roots, false)
}

fn name_arg(name: &[u8]) -> Enc {
    let mut a = Enc::default();
    a.opaque(name);
    a
}

/// The `secinfo4` array a SECINFO or SECINFO_NO_NAME reply carries (§18.29.2):
/// its flavors, with the three words of each RPCSEC_GSS entry skipped.
fn flavors(d: &mut Dec<'_>) -> Res<Vec<u32>> {
    let mut out = Vec::new();
    for _ in 0..d.word()? {
        let flavor = d.word()?;
        if flavor == RPCSEC_GSS {
            d.opaque(usize::MAX)?;
            d.word()?;
            d.word()?;
        }
        out.push(flavor);
    }
    Ok(out)
}

/// The status of `op` with `args` sent after PUTROOTFH.
fn at_root(c: &mut Client, op: u32, args: &Enc) -> Res<u32> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTROOTFH).word(op).append(args);
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTROOTFH)?;
    d.op(op)
}

/// A file handle taken after PUTROOTFH and `via`: the pseudo-root's
/// (`via` empty) or the export root's (`via` LOOKUP v000).
fn root_handle(c: &mut Client, lookup: Option<&[u8]>) -> Res<Vec<u8>> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTROOTFH);
    if let Some(name) = lookup {
        ops.word(nfs::LOOKUP).opaque(name);
    }
    ops.word(nfs::GETFH);
    let done = c.run(&ops, if lookup.is_some() { 3 } else { 2 })?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTROOTFH)?;
    if lookup.is_some() {
        d.ok(nfs::LOOKUP)?;
    }
    d.ok(nfs::GETFH)?;
    Ok(d.opaque(128)?.to_vec())
}

// RFC 8881 §18.45.3: "Everything else about SECINFO_NO_NAME is the same as
// SECINFO", and §18.29.3: "The result will contain an array that represents
// the security mechanisms available, with an order corresponding to the
// server's preferences". SECINFO of a name and SECINFO_NO_NAME of the object
// it names ask the same question of the same object, so an export answers
// both with one ordered array, whichever object it is asked about. §18.29.3
// also: "On success, the current filehandle is consumed (see Section
// 2.6.3.1.1.8), and if the next operation after SECINFO tries to use the
// current filehandle, that operation will fail with the status
// NFS4ERR_NOFILEHANDLE."
#[test]
fn ti_09_secinfo_and_secinfo_no_name_give_one_ordered_array_and_consume_the_filehandle() -> Res<()>
{
    let _turn = Turn::real_lease();
    let server = exports("wirefx-ti09", 1)?;
    let mut c = server.client(0, b"ti09")?;
    let dir = c.dir.clone();
    let mut arrays = Vec::new();
    for object in [b"f".as_slice(), b"g"] {
        let file = c.open(BOTH, DENY_NONE, object, How::Create(object))?;
        let (status, body) = exec(&mut c, &dir, rfc::SECINFO, &name_arg(object))?;
        assert_eq!(status, nfs::OK, "SECINFO {object:?}");
        let mut style = Enc::default();
        style.word(STYLE_CURRENT_FH);
        let (status, direct) = exec(&mut c, &file.fh, rfc::SECINFO_NO_NAME, &style)?;
        assert_eq!(status, nfs::OK, "SECINFO_NO_NAME {object:?}");
        assert_eq!(body, direct, "{object:?}: one array for both operations");
        arrays.push(direct);
    }
    assert!(
        arrays.windows(2).all(|w| w[0] == w[1]),
        "policy differs inside one export"
    );
    let first = arrays.first().ok_or("no array")?;
    assert!(
        !flavors(&mut Dec(first))?.is_empty(),
        "the export offers a flavor"
    );
    // The current filehandle is consumed on success.
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH).opaque(&dir);
    ops.word(rfc::SECINFO).opaque(b"f");
    ops.word(nfs::GETFH);
    let done = c.run(&ops, 3)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    d.ok(rfc::SECINFO)?;
    flavors(&mut d)?;
    assert_eq!(d.op(nfs::GETFH)?, rfc::NOFILEHANDLE, "GETFH after SECINFO");
    Ok(())
}

// RFC 8881 §18.29.3: SECINFO "should apply the same access methodology used
// for LOOKUP when evaluating the name", so on the pseudo-root it succeeds for
// exactly the names LOOKUP finds, and a name that is not found is
// NFS4ERR_NOENT or refused as a bad name (§15.1.7: NFS4ERR_BADNAME,
// NFS4ERR_INVAL). The pseudo-root of each of two exports exposes that export
// and nothing else, so no other tenant's name resolves there.
#[test]
fn ti_10_secinfo_in_the_pseudo_root_finds_only_this_exports_name() -> Res<()> {
    let _turn = Turn::real_lease();
    let server = exports("wirefx-ti10", 2)?;
    for export in 0..2 {
        let mut c = server.client(export, b"ti10")?;
        for (name, found) in [
            (b"v000".as_slice(), true),
            (b"v001", false),
            (b"v999", false),
            (b"other", false),
            (b"..", false),
            (b".", false),
            (b"v000/f", false),
        ] {
            let looked = at_root(&mut c, nfs::LOOKUP, &name_arg(name))?;
            let secinfo = at_root(&mut c, rfc::SECINFO, &name_arg(name))?;
            assert_eq!(
                looked == nfs::OK,
                found,
                "export {export}: LOOKUP {name:?} answered {looked}"
            );
            assert_eq!(
                secinfo == nfs::OK,
                found,
                "export {export}: SECINFO {name:?} answered {secinfo}"
            );
            if !found {
                assert!(
                    [rfc::NOENT, rfc::BADNAME, nfs::INVAL].contains(&secinfo),
                    "export {export}: SECINFO {name:?} answered {secinfo}"
                );
            }
        }
    }
    Ok(())
}

/// An unstable WRITE of one byte through `open`: the `committed` the server
/// answered and the write verifier it stamped the data with (§18.32.3).
fn write_one(c: &mut Client, fh: &[u8], id: StateId) -> Res<(u32, [u8; 8])> {
    let mut a = Enc::default();
    a.stateid(id).quad(0).word(UNSTABLE).opaque(b"x");
    let (status, body) = exec(c, fh, nfs::WRITE, &a)?;
    if status != nfs::OK {
        return fail(format!("WRITE answered {status}"));
    }
    let mut d = Dec(&body);
    d.word()?;
    let committed = d.word()?;
    Ok((committed, d.fixed::<8>()?))
}

// RFC 8881 §4.2.2 (unique_handles / persistent filehandles) and §5.8.1.10:
// "two distinct filehandles are guaranteed to refer to two different file
// system objects", so two exports, which hold different objects, share no
// handle: not for the pseudo-root, not for the export root, not for a file of
// the same name. §18.32.3: a WRITE verifier is how a client "determine[s] if
// the server has restarted"; two exports are two instances of the server's
// stable storage, and the isolation design (verify/isolation-design.md, "no
// secret or identity shared between tenants") gives each its own, so a
// verifier means one export's data.
#[test]
fn ti_19_two_exports_share_no_filehandle_and_no_write_verifier() -> Res<()> {
    let _turn = Turn::real_lease();
    let server = exports("wirefx-ti19", 2)?;
    let mut a = server.client(0, b"ti19-a")?;
    let mut b = server.client(1, b"ti19-b")?;
    let (pseudo_a, pseudo_b) = (root_handle(&mut a, None)?, root_handle(&mut b, None)?);
    assert_ne!(pseudo_a, pseudo_b, "pseudo-roots share a handle");
    let (root_a, root_b) = (
        root_handle(&mut a, Some(b"v000"))?,
        root_handle(&mut b, Some(b"v000"))?,
    );
    assert_ne!(root_a, root_b, "export roots share a handle");
    let file_a = a.open(WRITE_ACCESS, DENY_NONE, b"o", How::Create(b"f"))?;
    let file_b = b.open(WRITE_ACCESS, DENY_NONE, b"o", How::Create(b"f"))?;
    assert_ne!(file_a.fh, file_b.fh, "files of one name share a handle");
    let (_, verifier_a) = write_one(&mut a, &file_a.fh, file_a.id)?;
    let (_, verifier_b) = write_one(&mut b, &file_b.fh, file_b.id)?;
    assert_ne!(verifier_a, verifier_b, "exports share a write verifier");
    Ok(())
}

/// The file cache of an export holds at most `RLIMIT_NOFILE / 4 / exports`
/// files (the design's "Descriptors" row), and a file with unstable data
/// stays cached. At the default soft limit that is 28 files with nine
/// exports, fewer than the 113 permits under test, so this test raises the
/// soft limit to the hard limit (at most 64 Ki) before the server starts.
fn raise_descriptor_limit() -> Res<()> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let now = getrlimit(Resource::Nofile);
    let want = now.maximum.map_or(65_536, |m| m.min(65_536));
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(want),
            maximum: now.maximum,
        },
    )
    .map_err(|e| format!("raise RLIMIT_NOFILE to {want}: {e}"))
}

/// A file `index` of `c` that has been created and closed, so the client
/// holds no OPEN on it.
fn closed_file(c: &mut Client, index: usize) -> Res<Open> {
    let name = format!("w{index}");
    let file = c.open(
        WRITE_ACCESS,
        DENY_NONE,
        name.as_bytes(),
        How::Create(name.as_bytes()),
    )?;
    assert_eq!(c.close(&file)?, nfs::OK);
    Ok(file)
}

/// Unstable writes to up to `tries` fresh files of `c` with the anonymous
/// stateid. A file whose WRITE came back UNSTABLE holds one writeback permit
/// until it is committed (§18.32.3 `committed`); one that came back FILE_SYNC
/// was written through because the export had no permit left. Returns the
/// files that hold a permit.
fn take_permits(c: &mut Client, tries: usize) -> Res<Vec<Vec<u8>>> {
    let mut held = Vec::new();
    for index in 0..tries {
        let file = closed_file(c, index)
            .map_err(|e| format!("file {index} after {} permits: {e}", held.len()))?;
        let mut a = Enc::default();
        a.stateid(ANONYMOUS).quad(0).word(UNSTABLE).opaque(b"x");
        let (status, body) = exec(c, &file.fh, nfs::WRITE, &a)?;
        assert_eq!(status, nfs::OK, "WRITE {index}");
        let mut d = Dec(&body);
        d.word()?;
        match d.word()? {
            UNSTABLE => held.push(file.fh),
            FILE_SYNC => {}
            other => return fail(format!("WRITE {index} committed {other}")),
        }
    }
    Ok(held)
}

/// COMMIT of the whole file `fh` (§18.3): its witness descriptor, and so its
/// permit, is released.
fn commit_all(c: &mut Client, fh: &[u8]) -> Res<()> {
    let mut a = Enc::default();
    a.quad(0).word(0);
    let (status, _) = exec(c, fh, nfs::COMMIT, &a)?;
    if status != nfs::OK {
        return fail(format!("COMMIT answered {status}"));
    }
    Ok(())
}

// verify/isolation-design.md, resource table "Writeback permits": "128 per
// export, 1024 per process, a floor per export of 1024/exports, the rest
// first-come" and "a permit above the floor is revocable at next release,
// never mid-write". RFC 8881 §18.32.3 makes the permit visible: an UNSTABLE
// WRITE answered "committed = UNSTABLE4" holds server resources until a
// COMMIT, and a server that cannot hold them writes through (FILE_SYNC4).
// Nine exports share the process. Eight hammer it with unstable writes; the
// ninth still gets its floor of 1024/9 = 113 and never more than the
// per-export 128; once the eight commit, the ninth reaches exactly what is
// not reserved for the eight idle floors, 1024 - 8 * 113 = 120. (The numbers
// are the design's, not read from the code.)
#[test]
fn ti_26_eight_exports_hammering_writeback_leave_the_ninth_its_floor() -> Res<()> {
    const PROCESS: usize = 1024;
    const CEILING: usize = 128;
    const EXPORTS: usize = 9;
    const FLOOR: usize = PROCESS / EXPORTS;
    let _turn = Turn::real_lease();
    raise_descriptor_limit()?;
    let server = exports("wirefx-ti26", EXPORTS)?;
    let mut clients = (0..EXPORTS)
        .map(|i| server.client(i, b"ti26"))
        .collect::<Res<Vec<_>>>()?;
    let mut last = clients.pop().ok_or("no client")?;
    let mut held = Vec::new();
    for hammerer in &mut clients {
        let mine = take_permits(hammerer, CEILING + 8)?;
        assert!(
            mine.len() <= CEILING,
            "an export exceeded its ceiling: {}",
            mine.len()
        );
        held.push(mine);
    }
    let total: usize = held.iter().map(Vec::len).sum();
    assert!(total <= PROCESS, "the process pool was exceeded: {total}");
    let own = take_permits(&mut last, CEILING + 8)?;
    assert!(own.len() >= FLOOR, "floor lost: {}", own.len());
    assert!(own.len() <= CEILING, "ceiling exceeded: {}", own.len());
    for (hammerer, files) in clients.iter_mut().zip(&held) {
        for fh in files {
            commit_all(hammerer, fh)?;
        }
    }
    for fh in &own {
        commit_all(&mut last, fh)?;
    }
    let after = take_permits(&mut last, CEILING + 8)?;
    assert_eq!(
        after.len(),
        PROCESS - (EXPORTS - 1) * FLOOR,
        "capacity above the idle exports' floors (floor phase {}, others held {total})",
        own.len()
    );
    Ok(())
}

/// `serve_until` over `roots`, one listener each, already told to stop: a
/// server that starts returns `Ok` at once, one that refuses its roots `Err`.
fn start_refused(roots: &[std::path::PathBuf]) -> Res<std::io::Result<()>> {
    let mut args: Vec<std::ffi::OsString> = Vec::new();
    for root in roots {
        let port = std::net::TcpListener::bind(("127.0.0.1", 0))
            .and_then(|l| l.local_addr())
            .map_err(|e| e.to_string())?
            .port();
        args.extend([
            "127.0.0.1".into(),
            port.to_string().into(),
            root.clone().into_os_string(),
            "127.0.0.1".into(),
        ]);
    }
    let stop = std::sync::atomic::AtomicBool::new(true);
    Ok(glidenfs::serve_until(&args, &stop))
}

// TI-20 is a platform invariant, not an RFC rule (ARCHITECTURE: "A connection
// inherits its listener's export"; each export is one tenant's storage).
// Two exports over the same storage would share files across the tenant
// boundary, so the server must refuse, at startup, a root equal to, inside,
// containing, or a symlink to another served root; disjoint roots must start.
#[test]
fn ti_20_overlapping_or_aliased_export_roots_are_refused_at_startup() -> Res<()> {
    let _turn = Turn::real_lease();
    let outer = fresh_root("wirefx-ti20-outer", false)?;
    let inner = outer.join("v000").join("inner");
    std::fs::create_dir_all(inner.join("v000")).map_err(|e| e.to_string())?;
    let alias = outer.with_file_name("wirefx-ti20-alias");
    let _ = std::fs::remove_file(&alias);
    std::os::unix::fs::symlink(&outer, &alias).map_err(|e| e.to_string())?;
    let other = fresh_root("wirefx-ti20-other", false)?;
    let cases = [
        ("duplicate", vec![outer.clone(), outer.clone()]),
        ("nested", vec![outer.clone(), inner.clone()]),
        ("containing", vec![inner.clone(), outer.clone()]),
        ("symlink alias", vec![outer.clone(), alias.clone()]),
    ];
    for (label, roots) in cases {
        let result = start_refused(&roots)?;
        assert!(
            result.is_err(),
            "{label}: the server started with {roots:?}"
        );
    }
    // Liveness: disjoint roots start.
    let ok = start_refused(&[outer.clone(), other])?;
    assert!(ok.is_ok(), "disjoint roots refused: {ok:?}");
    let _ = std::fs::remove_file(&alias);
    Ok(())
}

/// RFC 8881 §2.10.8.3 (session hijacking): with SP4_NONE state protection,
/// BIND_CONN_TO_SESSION and DESTROY_SESSION name a session by its ID alone
/// and need no principal, so the only protection is that an ID the server did
/// not issue is NFS4ERR_BADSESSION (§15.1.9.2: "the specified session ID is
/// unknown to the server"; the sentence is §15.1.9.2's, not §2.10.8.3's). So
/// tenant A's session ID, offered to tenant B's listener in
/// BIND_CONN_TO_SESSION and DESTROY_SESSION, is BADSESSION and A's session
/// survives; the neighbours of
/// A's ID (every byte flipped in turn, ID plus one, all zeros) are BADSESSION
/// on A's own export; and ten sessions of one export share no 8-byte prefix,
/// which a counter or a clock would. Closes SS19. (Kept out of `properties`: a fourth
/// two-export test there made the shared server fail to start.)
#[test]
fn a_session_id_is_not_guessable_and_means_nothing_on_another_export() -> Res<()> {
    const BIND_CONN_TO_SESSION: u32 = 41;
    {
        let _turn = Turn::real_lease();
        let server = exports("sessionids", 2)?;
        let mut a = server.client(0, b"sid-a")?;
        let mut b = server.client(1, b"sid-b")?;
        let status = |c: &mut Client, op: u32, id: &[u8; 16]| -> Res<u32> {
            let mut ops = Enc::default();
            ops.word(op).fixed(id);
            if op == BIND_CONN_TO_SESSION {
                ops.words(&[3, 0]);
            }
            let conn = c.conns.first_mut().ok_or("no connection")?;
            let reply = conn.compound(&ops, 1)?;
            Dec(&reply.results).op(op)
        };
        for op in [BIND_CONN_TO_SESSION, nfs::DESTROY_SESSION] {
            let got = status(&mut b, op, &a.session)?;
            if got != nfs::BADSESSION {
                return Err(format!("op {op} with A's session on B gave {got}"));
            }
        }
        let mut guesses: Vec<[u8; 16]> = vec![[0; 16]];
        for i in 0..16 {
            let mut flipped = a.session;
            if let Some(byte) = flipped.get_mut(i) {
                *byte ^= 1;
            }
            guesses.push(flipped);
        }
        let mut next = u128::from_be_bytes(a.session).wrapping_add(1).to_be_bytes();
        guesses.push(next);
        next = u128::from_be_bytes(a.session).wrapping_sub(1).to_be_bytes();
        guesses.push(next);
        for guess in &guesses {
            for op in [BIND_CONN_TO_SESSION, nfs::DESTROY_SESSION] {
                let got = status(&mut a, op, guess)?;
                if got != nfs::BADSESSION {
                    return Err(format!("op {op} with guessed id {guess:02x?} gave {got}"));
                }
            }
        }
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&a.dir);
        if a.run(&ops, 1)?.sequence != nfs::OK {
            return Err("A's session did not survive the guesses".to_string());
        }
        let mut prefixes = std::collections::HashSet::new();
        let mut keep = Vec::new();
        for i in 0..10 {
            let c = server.client(0, format!("sid-many-{i}").as_bytes())?;
            let prefix: [u8; 8] = c.session.first_chunk().copied().ok_or("short id")?;
            if !prefixes.insert(prefix) {
                return Err("two sessions share an 8-byte ID prefix".to_string());
            }
            keep.push(c);
        }
        Ok(())
    }
}
