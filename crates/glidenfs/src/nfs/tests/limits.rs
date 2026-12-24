//! What a full export answers, through the COMPOUND dispatcher. A limit is met
//! by an error at the operation that asks for the place, never by a wait that
//! does not end (RFC 8881 §§8.4.3, 18.36, 18.51).
use super::*;
use crate::{
    report::{reported, reports_since},
    status::{DELAY, NO_SPACE, SERVERFAULT},
};

/// Client records an export keeps across a restart (ARCHITECTURE.md).
const BOOK: usize = 1024;
const RECLAIM_COMPLETE: &[u32] = &[58, 0];
const DESTROY_CLIENTID: u32 = 57;

/// An export with recovery records, its clock frozen at second `AT`.
struct Server {
    root: PathBuf,
    export: Export,
}

/// State's second at which the clients below are made.
const AT: u64 = 3600;

impl Drop for Server {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct Client {
    id: u64,
    session: [u8; 16],
    /// Fore slots granted.
    slots: u32,
    serial: u32,
    bindings: Bindings,
}

impl Server {
    fn under() -> Result<PathBuf> {
        let root = std::env::temp_dir().join(format!(
            "glidenfs-limits-{:x}",
            u64::from_be_bytes(random()?)
        ));
        fs::create_dir(&root)?;
        fs::create_dir(root.join("records"))?;
        fs::create_dir(root.join("volume"))?;
        Ok(root)
    }

    fn recovering() -> Result<Self> {
        let root = Self::under()?;
        let mut export = crate::testing::export(Volume::new(&root.join("volume"))?)?;
        export.recover_from(&root.join("records"))?;
        export.core.freeze_for_test();
        export.core.run_to_for_test(AT);
        Ok(Self { root, export })
    }

    /// The server started again on the same records: grace runs.
    fn restart(&mut self) -> Result<()> {
        self.export.recover_from(&self.root.join("records"))?;
        self.export.core.freeze_for_test();
        Ok(())
    }

    fn exchange(&self, owner: &[u8]) -> Result<u64> {
        let mut arg = Output::default();
        arg.quad(1);
        arg.opaque(owner)?;
        arg.words(&[0, 0, 0]);
        let mut reply = Output::default();
        self.export.exchange(&arg.0, &mut reply)?;
        Ok(Input(&reply.0).quad()?)
    }

    /// CREATE_SESSION number `sequence` of `id`, asking for `slots`.
    fn create(&self, id: u64, sequence: u32, slots: u32) -> Result<Client> {
        let mut arg = Output::default();
        arg.quad(id);
        arg.words(&[sequence, 0]);
        for _ in 0..2 {
            arg.words(&[0, 8192, 8192, 2048, 16, slots, 0]);
        }
        arg.words(&[0, 0]);
        let mut reply = Output::default();
        let mut bindings = Bindings::default();
        self.export
            .create_session(&arg.0, &mut reply, &mut bindings)?;
        let mut grant = Input(&reply.0);
        let session = grant.fixed()?;
        // Sequence, flags, header padding, three sizes and ca_maxoperations.
        grant.take(28)?;
        Ok(Client {
            id,
            session,
            slots: grant.word()?,
            serial: 0,
            bindings,
        })
    }

    /// A mount up to the point it would open a file: the client it made.
    fn mount(&self, owner: &[u8]) -> Result<Client> {
        let mut client = self.create(self.exchange(owner)?, 1, 1)?;
        assert_eq!(
            self.run(&mut client, &[RECLAIM_COMPLETE])?.0,
            0,
            "RECLAIM_COMPLETE of an admitted client"
        );
        Ok(client)
    }

    fn fill(&self, count: usize) -> Result<Vec<Client>> {
        (0..count)
            .map(|n| self.mount(format!("client {n}").as_bytes()))
            .collect()
    }

    /// One COMPOUND after SEQUENCE: its status and the words of the results.
    fn run(&self, client: &mut Client, ops: &[&[u32]]) -> Result<(u32, Vec<u32>)> {
        client.serial += 1;
        let mut call = Output::default();
        let count = 1 + u32::try_from(ops.len()).map_err(|_| BAD_XDR)?;
        call.words(&[0, 1, count, 53]);
        call.0.extend_from_slice(&client.session);
        call.words(&[client.serial, 0, 0, 0]);
        for op in ops {
            call.words(op);
        }
        let mut reply = Output::default();
        reply.words(&[0; 7]);
        compound(
            &mut Input(&call.0),
            &mut reply,
            &self.export,
            &mut Call::new(call.0.len() + 64, &mut client.bindings),
        )?;
        let mut r = Input(&reply.0);
        r.take(28)?;
        let status = r.word()?;
        r.opaque(1024)?;
        // Result count, then SEQUENCE's operation, status and 36 bytes.
        r.take(4 + 8 + 36)?;
        let words =
            r.0.chunks_exact(4)
                .filter_map(|c| c.try_into().ok().map(u32::from_be_bytes))
                .collect();
        Ok((status, words))
    }

    /// DESTROY_SESSION and DESTROY_CLIENTID: a clean unmount.
    fn unmount(&self, mut client: Client) -> Result<()> {
        self.export
            .destroy_session(client.session, &mut client.bindings)?;
        let mut arg = Output::default();
        arg.quad(client.id);
        self.export.lone(
            &mut client.bindings,
            DESTROY_CLIENTID,
            &arg.0,
            &mut Output::default(),
        )
    }
}

fn counted(from: usize, name: &str) -> bool {
    reports_since(from)
        .iter()
        .any(|said| said.starts_with(name))
}

// RFC 8881 §8.4.3: the server records, on stable storage, the clients that may
// reclaim. §18.36.3 lists NFS4ERR_NOSPC among CREATE_SESSION's errors; §15.2
// lists no such error for RECLAIM_COMPLETE (§18.51), which writes the record.
// So the place is taken when the client is confirmed, and a client the book
// has no place for is refused there.
#[test]
fn a_client_the_book_has_no_place_for_is_refused_at_create_session() -> Result<()> {
    let server = Server::recovering()?;
    let mut mounted = server.fill(BOOK)?;
    let late = server.exchange(b"one too many")?;
    let before = reported();
    assert_eq!(server.create(late, 1, 1).err(), Some(NO_SPACE));
    assert!(counted(before, "client_places_refused"));
    // A clean unmount gives its place up at once.
    server.unmount(mounted.pop().ok_or(BAD_XDR)?)?;
    let mut admitted = server.create(late, 2, 1)?;
    assert_eq!(server.run(&mut admitted, &[RECLAIM_COMPLETE])?.0, 0);
    // A client whose lease lapsed holds its place only until one is asked for.
    let dead = mounted.first().ok_or(BAD_XDR)?;
    server.export.set_renewed(dead.session, AT - 100)?;
    server.mount(b"after a death")?;
    Ok(())
}

// §8.4.2.1: after a restart the records' owners may reclaim until grace ends.
// Their places are theirs: a returning client is admitted, and another is told
// NFS4ERR_DELAY, which ends with grace (§15.1.1.3: "not able to process the
// request in a reasonable time").
#[test]
fn a_restarted_server_keeps_the_places_of_the_clients_it_recorded() -> Result<()> {
    let mut server = Server::recovering()?;
    server.fill(BOOK)?;
    server.restart()?;
    let new = server.exchange(b"new")?;
    assert_eq!(server.create(new, 1, 1).err(), Some(DELAY));
    server.create(server.exchange(b"client 7")?, 1, 1)?;
    // Each scan past the deadline gives up one record that did not come back.
    for _ in 0..BOOK {
        server.export.core.run_to_for_test(AT);
    }
    // Its unconfirmed client ID lapsed with the clock, so it asks again.
    server.create(server.exchange(b"new")?, 1, 1)?;
    Ok(())
}

// §18.36.3: the server "MAY" grant fewer slots than ca_maxrequests asks. It
// grants 64 while every client the book holds could still be given 16, so no
// client is refused a session for the slots another was granted.
#[test]
fn a_thousand_clients_asking_for_64_slots_all_get_a_session() -> Result<()> {
    let server = Server::recovering()?;
    let mut granted = Vec::new();
    for n in 0..BOOK {
        let id = server.exchange(format!("client {n}").as_bytes())?;
        granted.push(server.create(id, 1, 64)?.slots);
    }
    assert_eq!(granted.first(), Some(&64));
    assert_eq!(granted.last(), Some(&16));
    assert!(granted.is_sorted_by(|a, b| a >= b));
    Ok(())
}

const PUTROOTFH: &[u32] = &[24];
const V000: &[u32] = &[15, 4, 0x7630_3030];
const ITEM: &[u32] = &[15, 4, 0x6974_656d];

/// OPEN "item" for read and write: its stateid.
fn open_item(server: &Server, client: &mut Client) -> Result<[u32; 4]> {
    let mut open = Output::default();
    open.words(&[18, 0, 3, 0]);
    open.quad(client.id);
    open.opaque(b"opener")?;
    // OPEN4_CREATE, UNCHECKED4, no attributes, CLAIM_NULL.
    open.words(&[1, 0, 0, 0, 0]);
    open.opaque(b"item")?;
    let open: Vec<u32> = open
        .0
        .chunks_exact(4)
        .filter_map(|c| c.try_into().ok().map(u32::from_be_bytes))
        .collect();
    let (status, words) = server.run(client, &[PUTROOTFH, V000, &open])?;
    assert_eq!(status, 0, "OPEN");
    words
        .get(6..10)
        .and_then(|s| s.try_into().ok())
        .ok_or(BAD_XDR)
}

/// LOCK byte `at` of "item" for the new lock owner `at`.
fn lock_byte(server: &Server, client: &mut Client, open: [u32; 4], at: u32) -> Result<u32> {
    let id = client.id;
    let [high, low] = [id >> 32, id & u64::from(u32::MAX)].map(|w| u32::try_from(w).unwrap_or(0));
    let [a, b, c, d] = open;
    // WRITE_LT, not a reclaim, offset, length 1, new_lock_owner.
    let lock = [12, 2, 0, 0, at, 0, 1, 1, 0, a, b, c, d, 0, high, low, 4, at];
    Ok(server.run(client, &[PUTROOTFH, V000, ITEM, &lock])?.0)
}

// RFC 8881 §15.1.1.6: NFS4ERR_SERVERFAULT is for an error "that does not map
// to any of the specific legal NFSv4.1 protocol error values"; LOCK's list
// (§15.2) has none for a full table. At a table of one, the operator is told.
#[test]
fn a_full_lock_table_is_counted() -> Result<()> {
    let root = Server::under()?;
    let volume = Volume::new(&root.join("volume"))?;
    let export = crate::testing::export_with_limits(volume, |l| l.lock_states = 1)?;
    let server = Server { root, export };
    let mut client = server.mount(b"locker")?;
    let open = open_item(&server, &mut client)?;
    assert_eq!(lock_byte(&server, &mut client, open, 0)?, 0);
    let before = reported();
    assert_eq!(lock_byte(&server, &mut client, open, 1)?, SERVERFAULT.0);
    assert!(counted(before, "lock_table_refused"));
    Ok(())
}
