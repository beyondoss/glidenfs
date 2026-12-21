//! The status rows of RFC 8881 §15.2 for the namespace and delegation
//! operations, through COMPOUND: every operation answers only errors of its own
//! row, in every filehandle state and for well-formed, malformed and hostile
//! arguments. The table rows are copied from the RFC, not from the server.
use super::namespace::{named, raw, typed_tree};
use super::*;
use crate::status::{BAD_STATE, DIRDELEG_UNAVAIL, NOTSUPP};

const OP_ACCESS: u32 = 3;
const OP_GETATTR_ROW: u32 = 9;
const OP_LINK: u32 = 11;
const OP_LOOKUP: u32 = 15;
const OP_READDIR: u32 = 26;
const OP_REMOVE: u32 = 28;
const OP_SAVEFH: u32 = 32;
const OP_SECINFO: u32 = 33;
const OP_NVERIFY: u32 = 17;
const OP_VERIFY: u32 = 37;
const OP_PUTROOTFH: u32 = 24;
/// RFC 8881 §15.1.2.4: NFS4ERR_MOVED, which a server with no migration never sends.
const MOVED: u32 = 10019;

// RFC 8881 §15.2: the operations of every area answer only errors in their own
// row of the table, in every filehandle state and for well-formed, malformed
// and hostile arguments. The table rows are copied from the RFC.
const VALID_ERRORS: [(&str, u32, &[u32]); 14] = [
    (
        "ACCESS",
        3,
        &[
            5, 13, 22, 70, 10006, 10008, 10014, 10019, 10020, 10036, 10065, 10066, 10067, 10068,
            10070, 10071, 10078,
        ],
    ),
    (
        "GETATTR",
        9,
        &[
            5, 13, 22, 70, 10006, 10008, 10013, 10014, 10019, 10020, 10036, 10065, 10066, 10067,
            10068, 10070, 10071, 10078, 10083,
        ],
    ),
    ("GETFH", 10, &[70, 10014, 10019, 10020, 10071]),
    (
        "LINK",
        11,
        &[
            5, 13, 17, 18, 20, 21, 22, 28, 30, 31, 63, 69, 70, 10004, 10006, 10008, 10013, 10014,
            10016, 10019, 10020, 10029, 10036, 10040, 10041, 10046, 10065, 10066, 10067, 10068,
            10070, 10071, 10078, 10083,
        ],
    ),
    (
        "LOOKUP",
        15,
        &[
            2, 5, 13, 20, 22, 63, 70, 10006, 10008, 10014, 10016, 10019, 10020, 10029, 10036,
            10040, 10041, 10065, 10066, 10067, 10068, 10070, 10071, 10078,
        ],
    ),
    (
        "LOOKUPP",
        16,
        &[
            2, 5, 13, 20, 70, 10006, 10008, 10014, 10016, 10019, 10020, 10029, 10065, 10066, 10067,
            10068, 10070, 10071, 10078,
        ],
    ),
    (
        "NVERIFY",
        17,
        &[
            5, 13, 22, 70, 10006, 10008, 10009, 10013, 10014, 10019, 10020, 10032, 10036, 10040,
            10062, 10065, 10066, 10067, 10068, 10070, 10071, 10078, 10083,
        ],
    ),
    (
        "READDIR",
        26,
        &[
            5, 13, 20, 22, 70, 10003, 10005, 10006, 10008, 10014, 10019, 10020, 10027, 10036,
            10065, 10066, 10067, 10068, 10070, 10071, 10078,
        ],
    ),
    (
        "READLINK",
        27,
        &[
            5, 13, 22, 70, 10006, 10008, 10014, 10019, 10020, 10065, 10066, 10067, 10068, 10070,
            10071, 10078, 10083,
        ],
    ),
    (
        "REMOVE",
        28,
        &[
            2, 5, 13, 20, 22, 30, 63, 66, 70, 10006, 10008, 10013, 10014, 10019, 10020, 10036,
            10040, 10041, 10046, 10065, 10066, 10067, 10068, 10070, 10071, 10078,
        ],
    ),
    (
        "RESTOREFH",
        31,
        &[
            70, 10006, 10014, 10016, 10019, 10020, 10065, 10066, 10067, 10068, 10070, 10071, 10078,
        ],
    ),
    (
        "SAVEFH",
        32,
        &[
            70, 10006, 10014, 10019, 10020, 10065, 10066, 10067, 10068, 10070, 10071, 10078,
        ],
    ),
    (
        "SECINFO",
        33,
        &[
            2, 13, 20, 22, 63, 70, 10006, 10008, 10014, 10019, 10020, 10036, 10040, 10041, 10065,
            10066, 10067, 10068, 10070, 10071, 10078,
        ],
    ),
    (
        "VERIFY",
        37,
        &[
            5, 13, 22, 70, 10006, 10008, 10013, 10014, 10019, 10020, 10027, 10032, 10036, 10040,
            10062, 10065, 10066, 10067, 10068, 10070, 10071, 10078, 10083,
        ],
    ),
];

const WELL_FORMED_NAMES: [&[u8]; 9] = [
    b"f",
    b"d",
    b"l",
    b"nope",
    b"",
    b".",
    b"..",
    b"a/b",
    &[0xff, 0xfe],
];

// RFC 8881 §15.2 rows of the delegation and layout operations. This server
// grants neither, so each of them refuses, with a status its own row lists.
const DELEGATION_AND_LAYOUT_ERRORS: [(&str, u32, &[u32]); 8] = [
    (
        "DELEGPURGE",
        7,
        &[
            10004, 10006, 10008, 10036, 10065, 10066, 10067, 10068, 10070, 10071, 10078, 10082,
        ],
    ),
    (
        "DELEGRETURN",
        8,
        &[
            22, 70, 10004, 10006, 10008, 10011, 10014, 10019, 10020, 10024, 10025, 10036, 10047,
            10065, 10066, 10067, 10068, 10070, 10071, 10078, 10082, 10087,
        ],
    ),
    (
        "GETDEVICEINFO",
        47,
        &[
            2, 22, 10004, 10005, 10006, 10008, 10036, 10062, 10065, 10066, 10067, 10068, 10070,
            10071, 10078,
        ],
    ),
    (
        "GET_DIR_DELEGATION",
        46,
        &[
            5, 13, 20, 22, 70, 10004, 10006, 10008, 10013, 10014, 10019, 10020, 10036, 10065,
            10066, 10067, 10068, 10070, 10071, 10078, 10084,
        ],
    ),
    (
        "LAYOUTCOMMIT",
        49,
        &[
            5, 13, 21, 22, 27, 70, 10004, 10006, 10008, 10011, 10013, 10014, 10019, 10020, 10029,
            10032, 10033, 10034, 10035, 10036, 10047, 10049, 10050, 10062, 10065, 10066, 10067,
            10068, 10070, 10071, 10078, 10082, 10087,
        ],
    ),
    (
        "LAYOUTGET",
        50,
        &[
            5, 13, 22, 28, 69, 70, 10004, 10005, 10006, 10008, 10012, 10013, 10014, 10019, 10020,
            10024, 10025, 10036, 10038, 10047, 10049, 10050, 10058, 10059, 10061, 10062, 10065,
            10066, 10067, 10068, 10070, 10071, 10078, 10083, 10087,
        ],
    ),
    (
        "LAYOUTRETURN",
        51,
        &[
            21, 22, 70, 10004, 10006, 10008, 10011, 10013, 10014, 10019, 10020, 10024, 10025,
            10033, 10036, 10047, 10062, 10065, 10066, 10067, 10068, 10070, 10071, 10078, 10082,
            10083, 10087,
        ],
    ),
    (
        "WANT_DELEGATION",
        56,
        &[
            5, 22, 70, 10004, 10006, 10008, 10013, 10014, 10019, 10020, 10033, 10034, 10035, 10036,
            10056, 10061, 10065, 10066, 10067, 10068, 10070, 10071, 10078, 10083,
        ],
    ),
];

/// bitmap4 words with only attribute `n` set.
fn bitmap_words(n: u32) -> Vec<u32> {
    let mut words = vec![0; usize::try_from(n / 32 + 1).unwrap_or(1)];
    if let Some(word) = words.get_mut(usize::try_from(n / 32).unwrap_or(0)) {
        *word = 1 << (n % 32);
    }
    words
}

/// The arguments of VERIFY and NVERIFY: attribute `n` and `value`.
fn mask_args(n: u32, value: &[u8]) -> Result<Vec<u8>> {
    let words = bitmap_words(n);
    let mut a = Output::default();
    a.word(u32::try_from(words.len()).map_err(|_| BAD_XDR)?);
    a.words(&words);
    a.opaque(value)?;
    Ok(a.0)
}

fn arguments_for(code: u32) -> Result<Vec<Vec<u8>>> {
    let name = |n: &[u8]| -> Result<Vec<u8>> {
        let mut w = Output::default();
        w.opaque(n)?;
        Ok(w.0)
    };
    let mut args = vec![Vec::new()];
    match code {
        OP_ACCESS => args.extend([63_u32, 0, 0xff].map(|m| m.to_be_bytes().to_vec())),
        OP_GETATTR_ROW => args.extend(
            [vec![1, 1 << 1], vec![2, 0, 1 << 31], vec![1, u32::MAX]].map(|w| {
                let mut a = Output::default();
                a.words(&w);
                a.0
            }),
        ),
        OP_LOOKUP | OP_REMOVE | OP_SECINFO | OP_LINK => {
            for n in WELL_FORMED_NAMES {
                args.push(name(n)?);
            }
            args.push(name(&[b'x'; 300])?);
        }
        OP_READDIR => {
            for max in [0, 15, 16, 4096] {
                let mut a = Output::default();
                a.quad(0);
                a.quad(0);
                a.words(&[max, max, 0]);
                args.push(a.0);
            }
            let mut a = Output::default();
            a.quad(7);
            a.quad(0);
            a.words(&[4096, 4096, 0]);
            args.push(a.0);
        }
        OP_NVERIFY | OP_VERIFY => {
            args.push(mask_args(1, &1_u32.to_be_bytes())?);
            args.push(mask_args(4, &[0; 8])?);
            args.push(mask_args(63, &[0; 4])?);
        }
        _ => {}
    }
    Ok(args)
}

/// The objects a current filehandle is set to: none, the pseudo-root, the
/// export, then the file, directory, symlink and FIFO of `typed_tree`.
const STATES: [Option<&[u8]>; 7] = [
    None,
    Some(b"pseudo"),
    Some(b""),
    Some(b"f"),
    Some(b"d"),
    Some(b"l"),
    Some(b"p"),
];

/// The status of one operation `code` with `args`, in a fresh export, the
/// current filehandle at `state` and, when `saved`, the file saved: `None`
/// when it succeeded. The COMPOUND runs the setup operations first, which all
/// succeed, so a failure is the operation's own.
fn status_in(code: u32, state: usize, args: &[u8], saved: bool) -> Result<Option<u32>> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    let mut setup = Vec::new();
    let place = STATES.get(state).copied().flatten();
    if saved && place.is_some() {
        setup.extend([
            raw(OP_PUTROOTFH, &[]),
            named(OP_LOOKUP, b"v000")?,
            named(OP_LOOKUP, b"f")?,
            raw(OP_SAVEFH, &[]),
        ]);
    }
    if let Some(name) = place {
        setup.push(raw(OP_PUTROOTFH, &[]));
        if name != b"pseudo" {
            setup.push(named(OP_LOOKUP, b"v000")?);
        }
        if !name.is_empty() && name != b"pseudo" {
            setup.push(named(OP_LOOKUP, name)?);
        }
    }
    setup.push(raw(code, args));
    let ops: Vec<&Output> = setup.iter().collect();
    let reply = f.at_all(&mut p, Place::Nothing, &ops)?;
    Ok((reply.status != 0).then_some(reply.status))
}

/// Every (operation, opcode, status) a fresh export answers across filehandle
/// states and arguments, errors only.
fn every_namespace_status_seen() -> Result<Vec<(&'static str, u32, u32)>> {
    let mut seen = Vec::new();
    for (label, code, _) in VALID_ERRORS {
        for state in 0..STATES.len() {
            for args in arguments_for(code)? {
                for saved in [false, true] {
                    if let Some(status) = status_in(code, state, &args, saved)? {
                        seen.push((label, code, status));
                    }
                }
            }
        }
    }
    Ok(seen)
}

// RFC 8881 §15.2: the operations of every area answer only errors in their own
// row of the table, in every filehandle state and for well-formed, malformed
// and hostile arguments. (A handle removed after it was set cannot be held
// across the COMPOUND's own PUTFH, which answers STALE itself.)
#[test]
fn rows_every_status_a_namespace_operation_returns_is_in_its_15_2_row() -> Result<()> {
    let seen = every_namespace_status_seen()?;
    assert!(seen.len() > 200, "{} errors probed", seen.len());
    for (label, code, status) in seen {
        let allowed = VALID_ERRORS
            .iter()
            .find(|row| row.1 == code)
            .map(|row| row.2);
        assert!(
            allowed.is_some_and(|list| list.contains(&status)),
            "{label} answered {status}, which RFC 8881 §15.2 does not list"
        );
    }
    Ok(())
}

/// The bits GETATTR of `n` returned and their attribute data.
fn getattr_bits_and_data(
    f: &Fixture,
    p: &mut Peer,
    object: &[u8],
    n: u32,
) -> Result<(Vec<u32>, Vec<u8>)> {
    let bitmap = bitmap_words(n);
    let mut a = Output::default();
    a.words(&[
        OP_GETATTR_ROW,
        u32::try_from(bitmap.len()).map_err(|_| BAD_XDR)?,
    ]);
    a.words(&bitmap);
    let reply = f.at(p, Place::Child(object), &a)?;
    assert_eq!(reply.status, 0, "GETATTR {n}");
    let mut x = Input(&reply.body);
    let mut bits = Vec::new();
    for w in 0..x.word()? {
        let word = x.word()?;
        bits.extend((0..32).filter(|b| word & (1 << b) != 0).map(|b| w * 32 + b));
    }
    Ok((bits, x.opaque(usize::MAX)?.to_vec()))
}

// RFC 8881 §11.2 and §5.8.2: fs_locations (24), fs_locations_info (67),
// fs_status (61) and change_policy (60) describe migration and replication.
// A server with neither does not advertise them, answers a GETATTR for them
// with no value, and never returns NFS4ERR_MOVED.
#[test]
fn rows_migration_attributes_are_absent_and_moved_is_never_returned() -> Result<()> {
    const MIGRATION: [u32; 4] = [24, 60, 61, 67];
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    for object in [&b"f"[..], b"d"] {
        let (_, supported) = getattr_bits_and_data(&f, &mut p, object, 0)?;
        let mut x = Input(&supported);
        let mut advertised = Vec::new();
        for w in 0..x.word()? {
            let word = x.word()?;
            advertised.extend((0..32).filter(|b| word & (1 << b) != 0).map(|b| w * 32 + b));
        }
        for n in MIGRATION {
            assert!(!advertised.contains(&n), "{n} advertised");
            let (bits, data) = getattr_bits_and_data(&f, &mut p, object, n)?;
            assert!(
                bits.is_empty() && data.is_empty(),
                "GETATTR of {n} returned a value"
            );
        }
    }
    for (_, _, status) in every_namespace_status_seen()? {
        assert_ne!(status, MOVED);
    }
    Ok(())
}

// RFC 8881 §8.1.4 and §18.6.3: a delegation operation on a client that holds
// no delegation, and a layout operation on a server that grants no layout,
// cannot succeed. The server answers with a status in the operation's own row
// (never NFS4ERR_OP_ILLEGAL, which §15.2 lists for none of them) and
// no state results. Arguments are well-formed zeros of each operation's XDR
// size so the refusal cannot come from decoding.
#[test]
fn rows_delegation_and_layout_operations_without_state_refuse_with_listed_statuses() -> Result<()> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    for (label, code, listed) in DELEGATION_AND_LAYOUT_ERRORS {
        for args in [vec![0; 128], Vec::new()] {
            let status = f.at(&mut p, Place::Child(b"f"), &raw(code, &args))?.status;
            assert!(
                listed.contains(&status),
                "{label} answered {status}, which its RFC 8881 §15.2 row does not list"
            );
        }
    }
    // DG-04, DG-06, DG-08. §2.10.6.4: "NFS4ERR_NOTSUPP returned for an
    // operation that is legal but not REQUIRED in the current minor version"
    // is the status for an unsupported optional operation; §18.39.3: a
    // refused directory delegation is NFS4ERR_DIRDELEG_UNAVAIL; §18.6 and
    // §18.5: DELEGPURGE and DELEGRETURN of a server that never granted a
    // delegation answer NOTSUPP or (stateid never issued) BAD_STATEID.
    // Nothing else is licensed, narrower than the full rows above.
    for (code, allowed) in [
        (7_u32, &[NOTSUPP][..]),
        (8, &[NOTSUPP, BAD_STATE]),
        (46, &[NOTSUPP, DIRDELEG_UNAVAIL]),
    ] {
        let got = f
            .at(&mut p, Place::Child(b"f"), &raw(code, &[0; 128]))?
            .status;
        assert!(allowed.iter().any(|s| s.0 == got), "op {code}: {got}");
    }
    Ok(())
}
