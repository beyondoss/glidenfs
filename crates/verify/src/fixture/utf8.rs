//! Compare raw byte components on fresh Linux and candidate guests.
use super::*;

fn trial(base: &Path, name: &str, bin: Option<&Path>, nonce: u64, model: &Path) -> Result<usize> {
    let mut guest = paired::launch(base, name, bin, None, None)?;
    let dir = base.join(name);
    let mut log = File::create_new(dir.join("manifest"))?;
    witness(&mut guest, None, model, &mut log, None)?;
    let mismatches = wire::utf8::exercise(
        &mut paired::link(&guest)?,
        &mut File::create_new(dir.join("client.wire"))?,
        nonce,
        &mut log,
        if bin.is_some() {
            wire::utf8::Profile::Candidate
        } else {
            wire::utf8::Profile::Linux
        },
        |name| {
            use std::fmt::Write;
            let mut line = String::from("OBSERVED DIRECTORY ");
            for byte in name {
                write!(&mut line, "{byte:02x}").map_err(|e| e.to_string())?;
            }
            let offset = fs::metadata(&guest.log).map_err(|e| e.to_string())?.len();
            guest
                .signal("-USR2")
                .and_then(|()| guest.wait_for(&line, offset))
                .map_err(|e| e.to_string())
        },
    )?;
    witness(&mut guest, None, model, &mut log, None)?;
    Ok(mismatches)
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_utf8_vectors() -> Result<()> {
    let candidate = fs::canonicalize(std::env::var_os("CANDIDATE").ok_or("missing CANDIDATE")?)?;
    let root = workspace().join("target/verification");
    fs::create_dir_all(&root)?;
    let base = root.canonicalize()?.join(format!("{:016x}", random()?));
    fs::DirBuilder::new().mode(0o700).create(&base)?;
    eprintln!("Private artifacts: {}", base.display());
    let bin = base.join("server");
    fs::copy(candidate, &bin)?;
    let hash = digest(&bin)?;
    let nonce = random()?;
    let mut verdict = File::create_new(base.join("verdict"))?;
    writeln!(verdict, "candidate_sha256={hash} nonce={nonce}")?;
    let model = base.join("model");
    seed(&model)?;
    let linux = trial(&base, "linux", None, nonce, &model);
    let candidate = trial(&base, "candidate", Some(&bin), nonce, &model);
    for (side, result) in [("linux", &linux), ("candidate", &candidate)] {
        match result {
            Ok(mismatches) => writeln!(verdict, "{side} vectors=24 mismatches={mismatches}")?,
            Err(error) => writeln!(verdict, "{side} FAIL {error}")?,
        }
    }
    let (linux, candidate) = (linux?, candidate?);
    if linux != 0 || candidate != 0 {
        writeln!(verdict, "FAIL inspect both manifests and wire captures")?;
        return Err(format!("vector mismatches linux={linux} candidate={candidate}").into());
    }
    assert_eq!(digest(&bin)?, hash);
    writeln!(
        verdict,
        "PASS tag profiles, missing sources, file and directory renames, READDIR and backing inodes"
    )?;
    Ok(())
}
