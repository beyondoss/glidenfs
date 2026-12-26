//! The creates told apart are bounded over every log, not only in each.
use super::*;
use glidenfs_kernels::ownership::{Most, TOLD};

const SECOND: u128 = 8 << 64 | 8;

/// APPLY of the CREATE `name` under `grant` in `folder`, as change and id `seq`:
/// the status, OK if it ran.
fn create(
    fixture: &Fixture,
    client: &mut Client,
    (grant, folder): (wire::GrantId, &[u8]),
    seq: u64,
    name: &str,
) -> Result<Status> {
    let args = wire::ApplyArgs {
        session: wire::SessionId(client.session),
        grant,
        at: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(seq),
        },
        time: glidenfs_wire::attr::Time::default(),
        change: wire::Change::Create {
            parent: wire::Object::Held {
                handle: Bytes(folder),
            },
            name: Bytes(name.as_bytes()),
            id: wire::Made(seq),
            new: wire::New::File {},
            mode: 0o644,
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        },
    };
    let mut results = Output::default();
    let answer: Answer<wire::Apply> =
        fixture.call(client, procedure::APPLY, &encoded(&args)?, &mut results)?;
    match answer {
        Answer::Done(wire::Apply::Taken(a)) if a.upto.seq.0 == seq => Ok(OK),
        Answer::Refused(status) | Answer::Failed { status, .. } => Ok(status),
        _ => Err(SERVERFAULT),
    }
}

/// SYNC up to `seq`, saying the handles up to there are written down.
pub(super) fn sync_known(fixture: &Fixture, client: &mut Client, seq: u64) -> Result<()> {
    let args = wire::SyncArgs {
        session: wire::SessionId(client.session),
        upto: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(seq),
        },
        known: wire::Seq(seq),
    };
    let mut results = Output::default();
    let answer: Answer<wire::Synced> =
        fixture.call(client, procedure::SYNC, &encoded(&args)?, &mut results)?;
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    Ok(())
}

/// Audit 12 L12-1: a holder that never says `known` keeps every create it made
/// told apart, and a sandbox has many logs. Past the budget of its sandbox, or
/// of the export, a create is told to wait and nothing grows, until a SYNC
/// frees some. A log with fewer than its sure share is never refused.
#[test]
fn creates_never_named_known_are_bounded_over_all_logs() -> Result<()> {
    let cases = [
        (
            "one sandbox",
            1,
            Most {
                sure: 1,
                sandbox: 3,
                export: 100,
            },
        ),
        (
            "the export",
            2,
            Most {
                sure: 1,
                sandbox: 100,
                export: 3,
            },
        ),
    ];
    for (case, peer, most) in cases {
        let disk = crate::volume::ext4::Ext4::sized(96 << 30)?;
        let mut fixture = Fixture::within(&disk.export(), None)?;
        fixture._disk = Some(disk);
        let calls = Arc::new(Calls::default());
        let mut first = owner(&fixture, &calls)?;
        let mut second = fixture.client(peer, b"second")?;
        second.bindings.pusher = Some(Arc::new(Calls::default()));
        fixture.hello(&mut second, SECOND, 1)?;
        let volume = &fixture.export.volume;
        let root = volume.folder_chain(&fixture.export.core, &fixture.lent_handle()?)?;
        let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
        // The export root stays unlent, so each folder is a grant of its own.
        owners.contend_for_test(root);
        owners.told.most_for_test(most)?;
        let folder = |name: &str| -> Result<Vec<u8>> {
            let path = fixture.root.join(name);
            fs::create_dir(&path)?;
            let file = fs::File::open(&path)?;
            Ok(crate::volume::handle_for_test(volume, &file)?)
        };
        let (mine, other) = (folder("mine")?, folder("other")?);
        let granted = fixture.grant_handle(&mut first, &mine)?.ok_or(ACCESS)?;
        let beside = fixture.grant_handle(&mut second, &other)?.ok_or(ACCESS)?;
        let (mine, other) = ((granted.grant, &mine[..]), (beside.grant, &other[..]));
        for seq in 1..=3 {
            let ran = create(&fixture, &mut first, mine, seq, &format!("f{seq}"))?;
            assert_eq!(ran, OK, "{case}: {seq}");
        }
        let sure = create(&fixture, &mut second, other, 1, "a")?;
        assert_eq!(sure, OK, "{case}: the sure share");
        for _ in 0..2 {
            let past = create(&fixture, &mut second, other, 2, "b")?;
            assert_eq!(past, DELAY, "{case}");
        }
        assert_eq!(owners.told.told_for_test()?, 4, "{case}");
        assert!(!fixture.root.join("other/b").exists(), "{case}");

        sync_known(&fixture, &mut first, 3)?;
        assert_eq!(owners.told.told_for_test()?, 1, "{case}");
        let ran = create(&fixture, &mut second, other, 2, "b")?;
        assert_eq!(ran, OK, "{case}: room again");
        owners.told.most_for_test(TOLD)?;
    }
    Ok(())
}
