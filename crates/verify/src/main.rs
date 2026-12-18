//! Local NFSv4.1 comparison against a disposable Linux reference.

mod compare;
mod coverage;
mod fixture;
mod suite;
mod wire;

use std::process::ExitCode;

const USAGE: &str = "glidenfs-verify control [iterations]
glidenfs-verify check <candidate-executable> [iterations]
glidenfs-verify shared <candidate-executable> <glidefs-executable>
glidenfs-verify load <candidate-executable> <sessions> <volumes> <cycles-per-second> <cycles-per-session> [volume-zero-multiplier]
glidenfs-verify paired <candidate-executable> [glidefs-executable]
glidenfs-verify recovery <candidate-executable> <glidefs-executable> [pre-drained|after-load|after-mount]
glidenfs-verify isolate <candidate-executable>
glidenfs-verify conformance [candidate-executable]
glidenfs-verify rpc [candidate-executable]
glidenfs-verify mounted [candidate-executable]
glidenfs-verify compare|exact <linux.wire> <candidate.wire> [iterations]
glidenfs-verify suite <replay|compare|cases|pin|inventory|baseline-cases|compare-baseline|expanded-cases|compare-expanded|extended-cases|compare-extended|lease-cases|compare-lease|callback-cases|compare-callbacks|binding-cases|compare-binding> ...
glidenfs-verify coverage

control runs two disposable Linux servers. check additionally launches the
specified trusted fixture executable. Both write private traces under target/.
mounted uses two guest clients with default and forced cache revalidation.
compare validates two saved RPC traces. exact also requires equal reply bytes.
Iterations default to 4. See verify/README.md for scope and preconditions.";

fn iterations(args: &[String]) -> Result<u32, String> {
    match args {
        [] => Ok(4),
        [n] => n
            .parse()
            .ok()
            .filter(|x| (1..=256).contains(x))
            .ok_or_else(|| "expected 1..=256 iterations".to_string()),
        _ => Err(USAGE.to_string()),
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(USAGE.into());
    };
    match (cmd.as_str(), rest) {
        ("load", [bin, sessions, volumes, rate, cycles, extra @ ..]) => {
            let hot = match extra {
                [] => 1,
                [factor] => factor.parse().map_err(|_| USAGE)?,
                _ => return Err(USAGE.into()),
            };
            let sessions = sessions.parse().map_err(|_| USAGE)?;
            let volumes = volumes.parse().map_err(|_| USAGE)?;
            let rate = rate.parse().map_err(|_| USAGE)?;
            let cycles = cycles.parse().map_err(|_| USAGE)?;
            wire::validate_load(sessions, volumes, rate, cycles, hot)?;
            fixture::run(
                Some(bin),
                fixture::Profile::Load {
                    sessions,
                    volumes,
                    rate,
                    cycles,
                    hot,
                },
            )
        }
        ("control", args) => fixture::run(None, fixture::Profile::Wire(iterations(args)?)),
        ("check", [path, args @ ..]) => {
            fixture::run(Some(path), fixture::Profile::Wire(iterations(args)?))
        }
        ("compare" | "exact", [a, b, args @ ..]) => {
            compare::files(a.as_ref(), b.as_ref(), iterations(args)?, cmd == "exact")
        }
        ("shared", [bin, glide]) => fixture::paired(bin, Some(glide), true),
        ("recovery", [bin, glide]) => fixture::recovery(bin, glide, None),
        ("recovery", [bin, glide, profile]) => fixture::recovery(bin, glide, Some(profile)),
        ("paired", [bin, rest @ ..]) if rest.len() <= 1 => {
            fixture::paired(bin, rest.first(), false)
        }
        ("isolate", [bin]) => fixture::run(Some(bin), fixture::Profile::Isolation),
        ("conformance", [] | [_]) => fixture::run(
            rest.first().map(String::as_str),
            fixture::Profile::Conformance,
        ),
        ("rpc", [] | [_]) => fixture::run(rest.first().map(String::as_str), fixture::Profile::Rpc),
        ("mounted", [] | [_]) => {
            fixture::run(rest.first().map(String::as_str), fixture::Profile::Mount)
        }
        ("suite", args) => suite::run(args),
        ("coverage", []) => coverage::show(),
        ("--help" | "-h", []) => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("FAIL {e}");
            ExitCode::FAILURE
        }
    }
}
