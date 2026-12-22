//! Area 1: the XDR and RPC codec.
//!
//! Each property sends bytes over TCP and reads the reply with a decoder
//! that shares nothing with the server. The values that cross the codec are
//! compared on the way out, never inspected inside the server.

use crate::generators as g;
use crate::wire::{
    Client, Conn, Dec, Enc, Header, Res, call_record, call_record_with, fail, nfs, parse_compound,
    parse_reply,
};
use crate::{check, settings};
use hegel::TestCase;
use hegel::generators as gs;
use std::collections::BTreeMap;

/// COMPOUND args with the given tag bytes, minor version and zero operations.
fn empty_compound(tag: &[u8], minor: u32) -> Enc {
    let mut args = Enc::default();
    args.opaque(tag).word(minor).word(0);
    args
}

/// RFC 4506 §4.10 and RFC 8881 §16.2.3: the tag of a COMPOUND is an
/// opaque the server echoes unchanged, whatever its length and padding, and
/// whatever the minor version. Only minor version 1 is served (§16.2.4).
#[hegel::test(settings())]
fn compound_tag_round_trips(tc: TestCase) {
    let tag = tc.draw(g::tag());
    let minor = tc.draw(g::minor_version());
    check(|| {
        let mut conn = Conn::open()?;
        let reply = conn.rpc_raw(1, &empty_compound(tag.as_bytes(), minor).0)?;
        let rpc = parse_reply(&reply)?;
        let res = parse_compound(&rpc.body)?;
        let status = if minor == 1 {
            nfs::OK
        } else {
            nfs::MINOR_VERS_MISMATCH
        };
        match (rpc.accept, res.status, res.count, res.tag == tag.as_bytes()) {
            (0, s, 0, true) if s == status => Ok(()),
            got => fail(format!(
                "accept/status/count/tag {got:?}, wanted status {status}"
            )),
        }
    });
}

/// RFC 8881 §16.2.4 (Table 15): a tag that is not UTF-8 is NFS4ERR_INVAL and
/// no operation runs. The tag is still echoed.
#[hegel::test(settings())]
fn non_utf8_tag_is_rejected_as_inval(tc: TestCase) {
    let tag = tc.draw(g::bad_utf8());
    check(|| {
        let mut conn = Conn::open()?;
        let reply = conn.rpc_raw(1, &empty_compound(&tag, 1).0)?;
        let res = parse_compound(&parse_reply(&reply)?.body)?;
        if (res.status, res.count, &res.tag) == (nfs::INVAL, 0, &tag) {
            Ok(())
        } else {
            fail(format!(
                "status {} count {} tag {:?}",
                res.status, res.count, res.tag
            ))
        }
    });
}

fn encode_item(e: &mut Enc, item: &g::Item) {
    match item {
        g::Item::Word(x) => e.word(*x),
        g::Item::Quad(x) => e.quad(*x),
        g::Item::Boolean(b) => e.word(u32::from(*b)),
        g::Item::Opaque(b) => e.opaque(b),
        g::Item::Bitmap(w) => e.bitmap(w),
    };
}

fn decode_item(d: &mut Dec<'_>, like: &g::Item) -> Res<g::Item> {
    Ok(match like {
        g::Item::Word(_) => g::Item::Word(d.word()?),
        g::Item::Quad(_) => g::Item::Quad(d.quad()?),
        g::Item::Boolean(_) => g::Item::Boolean(d.boolean()?),
        g::Item::Opaque(_) => g::Item::Opaque(d.opaque(usize::MAX)?.to_vec()),
        g::Item::Bitmap(_) => g::Item::Bitmap(d.bitmap()?),
    })
}

/// RFC 4506 §3, §4.1 to §4.4 and §4.10, RFC 8881 §3.2 (bitmap4): the codec the
/// other properties read replies with. Decoding what was encoded gives the
/// original items; the encoding is a multiple of four bytes with zero
/// padding; and any strict prefix of it is a typed error, never a panic or a
/// short read taken for a value.
#[hegel::test(settings())]
fn xdr_items_round_trip(tc: TestCase) {
    let items = tc.draw(g::items());
    check(|| {
        let mut e = Enc::default();
        for item in &items {
            encode_item(&mut e, item);
        }
        if e.0.len() % 4 != 0 {
            return fail(format!("{} bytes is not a multiple of four", e.0.len()));
        }
        let mut d = Dec(&e.0);
        for item in &items {
            let back = decode_item(&mut d, item)?;
            if &back != item {
                return fail(format!("{item:?} came back as {back:?}"));
            }
        }
        d.end()?;
        for cut in 0..e.0.len() {
            let prefix = e.0.get(..cut).ok_or("cut")?;
            let mut d = Dec(prefix);
            let whole = items
                .iter()
                .try_for_each(|i| decode_item(&mut d, i).map(drop));
            if whole.is_ok() && d.end().is_ok() {
                return fail(format!("a {cut}-byte prefix decoded as the whole"));
            }
        }
        Ok(())
    });
}

/// RFC 5531 §11: a record split into any number of fragments, including empty
/// ones, is the same message as the record sent whole.
#[hegel::test(settings())]
fn fragmented_record_equals_whole_record(tc: TestCase) {
    let tag = tc.draw(g::tag());
    let call = call_record(7, 1, &empty_compound(tag.as_bytes(), 1).0);
    let cuts = tc.draw(g::cuts(call.len()));
    check(|| {
        let (mut whole, mut split) = (Conn::open()?, Conn::open()?);
        whole.send(&call)?;
        split.send_fragments(&call, &cuts)?;
        let (a, b) = (whole.recv()?, split.recv()?);
        if a.is_some() && a == b {
            Ok(())
        } else {
            fail(format!("whole {a:?}, fragmented at {cuts:?} gave {b:?}"))
        }
    });
}

/// What RFC 5531 §9 says a server answers to a call header.
#[derive(Debug, PartialEq)]
enum Answer {
    /// MSG_DENIED, RPC_MISMATCH with the supported range.
    RpcMismatch(u32, u32),
    ProgUnavail,
    ProgMismatch(u32, u32),
    ProcUnavail,
    Success,
}

fn answer(reply: &[u8]) -> Res<Answer> {
    let mut d = Dec(reply);
    d.word()?;
    d.word()?;
    if d.word()? == 1 {
        return match (d.word()?, d.word()?, d.word()?) {
            (0, low, high) => Ok(Answer::RpcMismatch(low, high)),
            got => fail(format!("denied with {got:?}")),
        };
    }
    d.word()?;
    d.opaque(400)?;
    match d.word()? {
        0 => Ok(Answer::Success),
        1 => Ok(Answer::ProgUnavail),
        2 => Ok(Answer::ProgMismatch(d.word()?, d.word()?)),
        3 => Ok(Answer::ProcUnavail),
        stat => fail(format!("accept status {stat}")),
    }
}

/// RFC 5531 §9: an unsupported RPC version is a MSG_DENIED RPC_MISMATCH that
/// names the supported range; an unknown program is PROG_UNAVAIL; an unknown
/// version is PROG_MISMATCH with the range served; an unknown procedure is
/// PROC_UNAVAIL. NFS version 4 serves procedures 0 (NULL) and 1 (COMPOUND).
#[hegel::test(settings())]
fn call_header_gets_the_rfc_5531_answer(tc: TestCase) {
    let header = Header {
        rpcvers: tc.draw(g::near(2)),
        prog: tc.draw(g::near(100003)),
        vers: tc.draw(g::near(4)),
        proc_: tc.draw(g::near(1)),
    };
    let wanted = if header.rpcvers != 2 {
        Answer::RpcMismatch(2, 2)
    } else if header.prog != 100003 {
        Answer::ProgUnavail
    } else if header.vers != 4 {
        Answer::ProgMismatch(4, 4)
    } else if header.proc_ > 1 {
        Answer::ProcUnavail
    } else {
        Answer::Success
    };
    check(|| {
        let mut conn = Conn::open()?;
        let args = if header.proc_ == 1 {
            empty_compound(b"", 1).0
        } else {
            Vec::new()
        };
        conn.send(&call_record_with(9, header, &args))?;
        let reply = conn.recv()?.ok_or("the server closed the connection")?;
        let got = answer(&reply)?;
        if got == wanted {
            Ok(())
        } else {
            fail(format!("{header:?} got {got:?}, wanted {wanted:?}"))
        }
    });
}

/// RFC 5531 §9 (GARBAGE_ARGS) and RFC 8881 §16.2.4 (NFS4ERR_BADXDR): arguments
/// that do not decode get an RPC reply, never a dropped connection, a hang or
/// a dead server, and the connection stays usable afterwards.
#[hegel::test(settings())]
fn undecodable_arguments_get_a_typed_reply(tc: TestCase) {
    let args = tc.draw(g::garbage());
    let proc_ = tc.draw(gs::integers::<u32>().max_value(1));
    check(|| {
        let mut conn = Conn::open()?;
        conn.send(&call_record(3, proc_, &args))?;
        let reply = conn.recv()?.ok_or("the server closed the connection")?;
        let rpc = parse_reply(&reply)?;
        if !matches!(rpc.accept, 0 | 4) {
            return fail(format!("accept status {}", rpc.accept));
        }
        if rpc.accept == 0 && proc_ == 1 {
            parse_compound(&rpc.body)?;
        }
        let again = conn.rpc_raw(0, &[])?;
        match answer(&again)? {
            Answer::Success => Ok(()),
            other => fail(format!("NULL after garbage: {other:?}")),
        }
    });
}

/// RFC 5531 §11 leaves the size of a record open, so this is server policy
/// (1 MiB + 8 KiB per record, 256 fragments per record): a fragment that claims
/// more, or a record of more fragments, closes the connection without a reply
/// and without the server reading or allocating what was claimed. A server
/// that fails this does not close; the connection's 60 s read timeout then
/// ends the test with an error.
#[hegel::test(settings())]
fn oversized_records_close_the_connection(tc: TestCase) {
    let claimed = tc.draw(
        gs::integers::<u32>()
            .min_value((1 << 20) + 8192 + 1)
            .max_value((1 << 31) - 1),
    );
    let fragments = tc.draw(gs::integers::<usize>().min_value(257).max_value(300));
    let by_count = tc.draw(gs::booleans());
    check(|| {
        let mut conn = Conn::open()?;
        if by_count {
            conn.send_empty_fragments(fragments)?;
        } else {
            conn.send_mark(claimed)?;
        }
        match conn.recv() {
            Ok(None) => Ok(()),
            Ok(Some(reply)) => fail(format!("a reply of {} bytes", reply.len())),
            Err(e) => fail(e),
        }
    });
}

// ----------------------------------------------------------- attributes

/// The bytes one attribute value occupies (RFC 8881 §5.8 and RFC 4506).
fn attr_value<'a>(d: &mut Dec<'a>, attr: u32) -> Res<&'a [u8]> {
    let before = d.0;
    match attr {
        0 | 75 => drop(d.bitmap()?),
        1 | 2 | 10 | 11 | 28 | 29 | 33 | 35 | 41 | 76 => {
            d.take(4 * if attr == 41 { 2 } else { 1 })?;
        }
        5..=7 | 9 | 15 | 26 | 34 => drop(d.boolean()?),
        3 | 4 | 20..=23 | 27 | 30 | 31 | 42..=45 | 55 => drop(d.quad()?),
        8 => {
            d.take(16)?;
        }
        19 => drop(d.opaque(128)?),
        36 | 37 => drop(d.opaque(1024)?),
        47 | 51..=53 => drop(d.take(12)?),
        _ => return fail(format!("attribute {attr} has no known encoding")),
    }
    let used = before.len() - d.0.len();
    before.get(..used).ok_or_else(|| "consumed".to_string())
}

/// The numbers of the attributes in a bitmap, ascending.
fn attrs_of(words: &[u32]) -> Vec<u32> {
    (0..32 * u32::try_from(words.len()).unwrap_or(0))
        .filter(|n| {
            words
                .get(usize::try_from(n / 32).unwrap_or(usize::MAX))
                .is_some_and(|w| w >> (n % 32) & 1 == 1)
        })
        .collect()
}

/// A bitmap without trailing zero words, so equal sets compare equal.
fn trim(mut words: Vec<u32>) -> Vec<u32> {
    while words.last() == Some(&0) {
        words.pop();
    }
    words
}

/// One GETATTR of `fh`: the reply bitmap and each returned value.
/// The attributes a GETATTR returned: number to encoded value.
type Values = BTreeMap<u32, Vec<u8>>;

fn getattr(c: &mut Client, fh: &[u8], request: &[u32]) -> Res<(Vec<u32>, Values)> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(fh)
        .word(nfs::GETATTR)
        .bitmap(request)
        .word(nfs::GETFH);
    let done = c.run(&ops, 3)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    d.ok(nfs::GETATTR)?;
    let got = trim(d.bitmap()?);
    let mut vals = Dec(d.opaque(1 << 16)?);
    // The operation after GETATTR must still parse: GETATTR consumed exactly
    // its bitmap, however many words it had.
    d.ok(nfs::GETFH)?;
    let mut values = BTreeMap::new();
    for attr in attrs_of(&got) {
        values.insert(attr, attr_value(&mut vals, attr)?.to_vec());
    }
    vals.end()?;
    Ok((got, values))
}

/// RFC 8881 §5.5 (a MUST): an attribute that is set-only cannot be read, so a
/// GETATTR that names one, with any other attributes beside it and any number
/// of bitmap words, is NFS4ERR_INVAL and returns nothing.
#[hegel::test(settings())]
fn getattr_of_a_set_only_attribute_is_inval(tc: TestCase) {
    let attr = tc.draw(gs::sampled_from(g::SET_ONLY.to_vec()));
    let mut request = tc.draw(g::bitmap(12));
    request.resize(request.len().max(attr / 32 + 1), 0);
    if let Some(w) = request.get_mut(attr / 32) {
        *w |= 1 << (attr % 32);
    }
    check(|| {
        let mut c = Client::new(2)?;
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH)
            .opaque(&c.dir)
            .word(nfs::GETATTR)
            .bitmap(&request);
        let done = c.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        let got = d.op(nfs::GETATTR)?;
        if got == nfs::INVAL && d.0.is_empty() {
            Ok(())
        } else {
            fail(format!("asked {request:x?} (attribute {attr}): {got}"))
        }
    });
}

/// Attributes whose value changes with the filesystem, not the object.
const VOLATILE: [u32; 6] = [21, 22, 23, 42, 43, 44];

/// RFC 8881 §5.8 and §18.7.3: GETATTR returns exactly the requested
/// attributes the server supports, in a bitmap of its own, and the values
/// decode to exactly the length of `attr_vals`. Bits for unknown attributes,
/// in any word, are left out of the reply, not an error. Set-only attributes
/// are not requested (§5.5, §5.7).
#[hegel::test(settings())]
fn getattr_returns_the_requested_supported_attributes(tc: TestCase) {
    let request = tc.draw(g::gettable_bitmap(12));
    check(|| {
        let mut c = Client::new(2)?;
        let dir = c.dir.clone();
        let (_, supported) = getattr(&mut c, &dir, &[1])?;
        let supported = Dec(supported.get(&0).ok_or("no supported_attrs")?).bitmap()?;
        let want: Vec<u32> = request
            .iter()
            .enumerate()
            .map(|(i, w)| w & supported.get(i).copied().unwrap_or(0))
            .collect();
        let (got, _) = getattr(&mut c, &dir, &request)?;
        if got == trim(want.clone()) {
            Ok(())
        } else {
            fail(format!(
                "asked {request:x?}, supported {supported:x?}, got {got:x?}"
            ))
        }
    });
}

/// RFC 8881 §5.8: an attribute's value does not depend on which other
/// attributes the same GETATTR asked for. Two requests whose bitmaps split a
/// third return, between them, the third's values.
#[hegel::test(settings())]
fn getattr_values_do_not_depend_on_the_bitmap(tc: TestCase) {
    let request = tc.draw(g::gettable_bitmap(12));
    let mask = tc.draw(g::bitmap(4));
    check(|| {
        let mut c = Client::new(2)?;
        let dir = c.dir.clone();
        let split = |keep: bool| -> Vec<u32> {
            request
                .iter()
                .enumerate()
                .map(|(i, w)| {
                    let m = mask.get(i).copied().unwrap_or(0);
                    w & if keep { m } else { !m }
                })
                .collect()
        };
        let (_, mut whole) = getattr(&mut c, &dir, &request)?;
        let (_, a) = getattr(&mut c, &dir, &split(true))?;
        let (_, b) = getattr(&mut c, &dir, &split(false))?;
        let mut joined = a;
        joined.extend(b);
        whole.retain(|attr, _| !VOLATILE.contains(attr));
        joined.retain(|attr, _| !VOLATILE.contains(attr));
        if whole == joined {
            Ok(())
        } else {
            fail(format!("whole {whole:x?} versus parts {joined:x?}"))
        }
    });
}

/// RFC 8881 §18.30 and §5.8.1.5, §6.2.4: SETATTR of size and mode reports
/// exactly the attributes it set, in `attrsset`, and GETATTR then returns the
/// values written. The fattr4 may carry trailing zero bitmap words.
#[hegel::test(settings())]
fn setattr_values_round_trip(tc: TestCase) {
    let size = tc.draw(gs::optional(gs::integers::<u64>().max_value(1 << 40)));
    let mode = tc.draw(gs::optional(gs::integers::<u32>().max_value(0o777)));
    let padding = tc.draw(gs::integers::<usize>().max_value(2));
    check(|| {
        let mut c = Client::new(2)?;
        let file = c.open(3, 0, b"owner", crate::wire::How::Create(b"f"))?;
        let mut words = vec![
            if size.is_some() { 1 << 4 } else { 0 },
            if mode.is_some() { 1 << 1 } else { 0 },
        ];
        words.extend(vec![0; padding]);
        let mut vals = Enc::default();
        if let Some(size) = size {
            vals.quad(size);
        }
        if let Some(mode) = mode {
            vals.word(mode);
        }
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&file.fh);
        ops.word(nfs::SETATTR)
            .stateid(file.id)
            .bitmap(&words)
            .opaque(&vals.0);
        ops.word(nfs::GETATTR).bitmap(&[1 << 4, 1 << 1]);
        let done = c.run(&ops, 3)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        d.ok(nfs::SETATTR)?;
        let set = trim(d.bitmap()?);
        d.ok(nfs::GETATTR)?;
        let _ = d.bitmap()?;
        let mut got = Dec(d.opaque(64)?);
        let (now_size, now_mode) = (got.quad()?, got.word()?);
        let wanted = trim(words);
        let (want_size, want_mode) = (size.unwrap_or(0), mode.unwrap_or(0o600));
        if set == wanted && (now_size, now_mode) == (want_size, want_mode) {
            Ok(())
        } else {
            fail(format!(
                "set {set:x?} wanted {wanted:x?}; size {now_size} mode {now_mode:o}, wanted {want_size} {want_mode:o}"
            ))
        }
    });
}

// ----------------------------------------------------------- identities

/// RFC 8881 §18.35.4: the client owner string is an opaque the server
/// compares byte for byte. Presenting the same owner and verifier again finds
/// the same, now confirmed, client; a different owner is a different client
/// and leaves the first client's session working.
#[hegel::test(settings())]
fn client_owner_round_trips(tc: TestCase) {
    let owner = tc.draw(g::opaque(1, OWNER_LIMIT));
    let flip = tc.draw(gs::integers::<usize>().max_value(owner.len()));
    check(|| owner_round_trip(&owner, flip));
}

/// co_ownerid is `opaque<NFS4_OPAQUE_LIMIT>` (RFC 8881 §3.2, §18.35.1) and
/// NFS4_OPAQUE_LIMIT is 1024: an owner of 1025 bytes is BADXDR (10036), so
/// the "different owner" must stay inside the domain. Hegel found that case
/// at 2000 cases: a 1024-byte owner with `flip == len` appended a byte.
const OWNER_LIMIT: usize = 1024;

/// A different owner of the same domain: one byte flipped, or one byte
/// appended when that still fits in `OWNER_LIMIT` (else the last byte flips).
fn other_owner(owner: &[u8], flip: usize) -> Vec<u8> {
    let mut other = owner.to_vec();
    if flip == other.len() && other.len() < OWNER_LIMIT {
        other.push(0);
    } else if let Some(byte) = other.get_mut(flip.min(owner.len().saturating_sub(1))) {
        *byte ^= 1;
    }
    other
}

/// Every case of this property names owners drawn from the whole domain, and
/// the limit-case test names `[0; OWNER_LIMIT]`, which the generator can draw
/// too. The server is shared and an owner is one client (RFC 8881 §18.35.4
/// case 5: the same owner with a new verifier replaces the first client when
/// the second confirms), so two cases holding one owner at once make each
/// other fail. One case at a time holds an owner.
static OWNERS: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn owner_round_trip(owner: &[u8], flip: usize) -> Res<()> {
    let _alone = OWNERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut c = Client::with_owner(1, owner)?;
    let mut ops = Enc::default();
    ops.word(nfs::EXCHANGE_ID)
        .quad(c.exchange_verifier)
        .opaque(owner)
        .words(&[0, 0, 0]);
    let conn = c.conns.first_mut().ok_or("no connection")?;
    let again = conn.compound(&ops, 1)?;
    let mut d = Dec(&again.results);
    d.ok(nfs::EXCHANGE_ID)?;
    let (id, _, flags) = (d.quad()?, d.word()?, d.word()?);
    if id != c.clientid || flags & 0x8000_0000 == 0 {
        return fail(format!(
            "same owner gave client {id:x}/{flags:x}, was {:x}",
            c.clientid
        ));
    }
    let other = other_owner(owner, flip);
    let second = Client::with_owner(1, &other)?;
    if second.clientid == c.clientid {
        return fail("two owners share a client id");
    }
    // The first client is untouched by the second one's arrival.
    c.list().map(drop)
}

/// The case Hegel shrank to at 2000 cases: a maximal owner with the flip
/// index one past its end.
// Kept: a property test of the codec limits, not a protocol row.
#[test]
fn client_owner_at_the_limit_round_trips() {
    check(|| owner_round_trip(&[0; OWNER_LIMIT], OWNER_LIMIT));
}

/// RFC 8881 §14.4, §18.23 and §18.13: a component name is an opaque that
/// reaches the filesystem exactly as sent. After OPEN creates files under
/// generated names, the names on disk, in READDIR and in LOOKUP are the names
/// sent, and LOOKUP finds the file OPEN returned.
#[hegel::test(settings())]
fn names_round_trip_through_open_lookup_and_readdir(tc: TestCase) {
    let names = tc.draw(gs::vecs(g::name()).min_size(1).max_size(5).unique(true));
    check(|| {
        let mut c = Client::new(2)?;
        let mut made = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let owner = format!("o{i}");
            let open = c.open(1, 0, owner.as_bytes(), crate::wire::How::Create(name))?;
            made.push((name.clone(), open.fh.clone()));
            c.close(&open)?;
        }
        let dir = c.dir.clone();
        let (listed, eof) = c.list()?;
        let mut on_disk: Vec<Vec<u8>> = std::fs::read_dir(c.host_dir())
            .map_err(|e| e.to_string())?
            .map(|e| e.map(|e| std::os::unix::ffi::OsStringExt::into_vec(e.file_name())))
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?;
        let (mut listed, mut sent) = (listed, names.clone());
        listed.sort();
        sent.sort();
        on_disk.sort();
        if !(eof && listed == sent && on_disk == sent) {
            return fail(format!(
                "sent {sent:?}, listed {listed:?}, on disk {on_disk:?}"
            ));
        }
        for (name, fh) in made {
            let mut ops = Enc::default();
            ops.word(nfs::PUTFH).opaque(&dir);
            ops.word(nfs::LOOKUP).opaque(&name).word(nfs::GETFH);
            let done = c.run(&ops, 3)?;
            let mut d = Dec(&done.rest);
            d.ok(nfs::PUTFH)?;
            d.ok(nfs::LOOKUP)?;
            d.ok(nfs::GETFH)?;
            if d.opaque(128)? != fh {
                return fail(format!("LOOKUP of {name:?} found another file"));
            }
        }
        Ok(())
    });
}

/// Two cases that hold one owner at the same time must not fail each other:
/// the shared server has one client per owner.
// Kept: a property test of the codec limits, not a protocol row.
#[test]
fn concurrent_cases_with_one_owner_do_not_collide() {
    let case = || {
        std::thread::spawn(|| {
            for _ in 0..25 {
                check(|| owner_round_trip(&[0; OWNER_LIMIT], OWNER_LIMIT));
            }
        })
    };
    let (a, b) = (case(), case());
    assert!(a.join().is_ok() && b.join().is_ok());
}
