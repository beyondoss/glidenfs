//! Seeds, sweeps, replay and shrinking. Run as root, from anywhere:
//!
//! * `sim-run sweep FIRST COUNT`: play that many stories and say which broke a promise.
//! * `sim-run same FIRST COUNT`: play each twice; the two plays must have one fingerprint and one history.
//! * `sim-run play SEED`: one story, its plan, history and verdict.
//! * `sim-run shrink SEED`: the smallest plan found that breaks the same promise the same way.
//! * `sim-run script FILE...`: written stories, each played twice.
//! * `sim-run seeds COUNT FILE...`: each written story under that many schedules.
//!
//! After `mount`, each of these is about stories of programs on the real client.
//!
//! With `SIM_SEEDS=FILE`, a sweep writes there a line for each story, by which two sweeps are compared: the seed, what was asked and
//! answered, the files left on disk, the fingerprint and the rule broken.
//!
//! The world and the server's library lie beside this program.

mod world;

use sim_story::mount::Mount;
use sim_story::plan::{Plan, What};
use sim_story::{Story, Wire, shrink};
use std::collections::BTreeMap;
use std::hash::{Hash as _, Hasher as _};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use world::{Told, World};

/// Play seeds `first..first + count` on every core, and hand each to `each`.
fn all(first: u64, count: u64, each: impl Fn(u64) + Sync) {
    let next = AtomicU64::new(first);
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|s| {
        for _ in 0..cores {
            s.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= first + count {
                        break;
                    }
                    each(seed);
                }
            });
        }
    });
}

/// The situations a sweep reached, so that what never came up is known.
fn marks<E>(told: &Told<E>) -> std::collections::BTreeSet<String> {
    told.stderr.lines().filter(|l| l.starts_with("@@")).map(str::to_string).collect()
}

/// How many steps of each kind the plans had, and how many found nothing to act on.
type Steps = BTreeMap<String, (u64, u64)>;

fn count<S: Story>(steps: &mut Steps, plan: &Plan<S::What>, told: &Told<S::Event>) {
    for what in plan.steps.iter().filter_map(S::act) {
        steps.entry(what.split([' ', '{']).next().unwrap_or_default().to_string()).or_default().0 += 1;
    }
    for act in told.history.iter().filter_map(S::skipped) {
        steps.entry(act.to_string()).or_default().1 += 1;
    }
}

/// What a failed story said, in `failures/` of the working directory: not every failure can be played again. The first of each kind are kept.
fn keep<S: Story>(plan: &Plan<S::What>, told: &Told<S::Event>) {
    let Some(v) = &told.violation else { return };
    let kind = format!("{}-{}", v.rule, v.kind).replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', "_");
    let dir = std::path::Path::new("failures");
    std::fs::create_dir_all(dir).expect("a directory for failures");
    let kept = std::fs::read_dir(dir).expect("just made").flatten().filter(|e| e.file_name().to_string_lossy().starts_with(&kind)).count();
    if kept < 5 {
        let history: String = told.history.iter().map(|e| format!("{e:?}\n")).collect();
        let json = serde_json::to_string(plan).expect("a plan is data");
        std::fs::write(dir.join(format!("{kind}-seed-{}.txt", plan.seed)), format!("{}\n{json}\n{history}\n{}", v.text, told.stderr))
            .expect("a file for the failure");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("mount") => run::<Mount>(&args[1..], &World::beside_this_program(true), |_| ()),
        _ => run::<Wire>(&args, &World::beside_this_program(false), old_server),
    }
}

/// A version from before a server could be told to stop: it is killed instead.
fn old_server(plan: &mut Plan) {
    if std::env::var_os("SIM_NO_STOP").is_some() {
        for s in &mut plan.steps {
            if let What::Stop { down_ms, .. } = s.what {
                s.what = What::Kill { down_ms };
            }
        }
    }
}

fn run<S: Story>(args: &[String], world: &World<S>, fit: impl Fn(&mut Plan<S::What>) + Sync) {
    let number = |n: usize| args.get(n).and_then(|a| a.parse::<u64>().ok()).expect("a number");
    match args.first().map(String::as_str) {
        Some("sweep") => {
            let found: Mutex<BTreeMap<(String, String), Vec<(u64, String)>>> = Mutex::default();
            // By how many stories, and how many of them on a server that does not lend.
            let reached: Mutex<BTreeMap<S::Situation, (u64, u64)>> = Mutex::default();
            let marked: Mutex<BTreeMap<String, Vec<u64>>> = Mutex::default();
            let steps: Mutex<Steps> = Mutex::default();
            let replayed: Mutex<BTreeMap<String, u64>> = Mutex::default();
            let seen: Mutex<BTreeMap<u64, String>> = Mutex::default();
            all(number(1), number(2), |seed| {
                let mut plan = S::plan(seed);
                fit(&mut plan);
                let told = world.play(&plan);
                let rule = told.violation.as_ref().map_or("-".to_string(), |v| format!("{}/{}", v.rule, v.kind).replace(['\t', '\n'], " "));
                let mut observed = std::hash::DefaultHasher::new();
                S::observed(&told.history).hash(&mut observed);
                let line = format!("{seed}\t{:016x}\t{:016x}\t{:?}\t{rule}", observed.finish(), told.disk, told.fingerprint);
                seen.lock().expect("no panic").insert(seed, line);
                for m in marks(&told) {
                    marked.lock().expect("no panic").entry(m).or_default().push(seed);
                }
                for (kind, n) in told.stderr.lines().filter_map(|l| l.strip_prefix("replay-steps ")?.rsplit_once(' ')) {
                    *replayed.lock().expect("no panic").entry(kind.to_string()).or_default() += n.parse::<u64>().expect("a count");
                }
                let mut reached = reached.lock().expect("no panic");
                count::<S>(&mut steps.lock().expect("no panic"), &plan, &told);
                for s in
                    S::reach(&told.history).into_iter().chain(told.stderr.lines().filter_map(S::heard)).collect::<std::collections::BTreeSet<_>>()
                {
                    let of = reached.entry(s).or_default();
                    of.0 += 1;
                    of.1 += u64::from(!S::lends(seed));
                }
                if let Some(v) = &told.violation {
                    keep::<S>(&plan, &told);
                    found.lock().expect("no panic").entry((v.rule.clone(), v.kind.clone())).or_default().push((seed, v.text.clone()));
                }
            });
            if let Some(file) = std::env::var_os("SIM_SEEDS") {
                let lines: String = seen.into_inner().expect("no panic").into_values().map(|l| l + "\n").collect();
                std::fs::write(file, lines).expect("a file for the stories");
            }
            let found = found.into_inner().expect("no panic");
            let broken: usize = found.values().map(Vec::len).sum();
            println!("{} stories, {broken} broke a promise", number(2));
            for ((rule, kind), mut seeds) in found {
                seeds.sort();
                println!("  {rule}/{kind}: {} stories, e.g. seed {}: {}", seeds.len(), seeds[0].0, seeds[0].1);
            }
            for (m, mut seeds) in marked.into_inner().expect("no panic") {
                seeds.sort();
                println!("  MARK {m}: {} stories, {:?}", seeds.len(), &seeds[..seeds.len().min(12)]);
            }
            let reached = reached.into_inner().expect("no panic");
            let steps = steps.into_inner().expect("no panic");
            let (drawn, idle) = steps.values().fold((0, 0), |a, s| (a.0 + s.0, a.1 + s.1));
            println!("  {drawn} steps, {idle} found nothing to act on:");
            for (act, (drawn, idle)) in steps {
                println!("    {act}: {idle} of {drawn}");
            }
            let never: Vec<_> = S::situations().into_iter().filter(|s| !reached.contains_key(s)).collect();
            println!("  NEVER REACHED: [{}]", never.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "));
            for (kind, n) in replayed.into_inner().expect("no panic") {
                println!("  replayed {n:>9}: {kind}");
            }
            for s in S::situations() {
                let (all, unlent) = reached.get(&s).copied().unwrap_or_default();
                println!("  reached in {all:>5}, {unlent:>4} unlent: {s}");
            }
            // A shorter sweep is too small to say what cannot come up.
            if S::FAILS_UNREACHED && number(2) >= 200 {
                let mut missed = false;
                for s in never {
                    match S::excused(s) {
                        Some(why) => println!("  excused: {s}: {why}"),
                        None => {
                            missed = true;
                            println!("FAILED: never reached: {s}");
                        }
                    }
                }
                if missed {
                    std::process::exit(1);
                }
            }
        }
        Some("same") => {
            let differ = Mutex::new(Vec::new());
            all(number(1), number(2), |seed| {
                let plan = S::plan(seed);
                let (a, b) = (world.play(&plan), world.play(&plan));
                if a.fingerprint.is_none() || a.fingerprint != b.fingerprint || a.history != b.history {
                    differ.lock().expect("no panic").push((seed, a.fingerprint, b.fingerprint, a.violation));
                }
            });
            let differ = differ.into_inner().expect("no panic");
            println!("{} stories played twice, {} differ", number(2), differ.len());
            for d in differ.iter().take(10) {
                println!("  {d:?}");
            }
        }
        Some("play") => {
            let plan = S::plan(number(1));
            let told = world.play(&plan);
            println!("lease {} s", plan.lease_s);
            for s in &plan.steps {
                println!("  step {:>7} ms {:?}", s.at_ms, s.what);
            }
            for e in &told.history {
                println!("{e:?}");
            }
            println!("fingerprint {:?}\nverdict {:?}\n{}", told.fingerprint, told.violation, told.stderr);
        }
        Some("script") => {
            for file in &args[1..] {
                let plan: Plan<S::What> = serde_json::from_slice(&std::fs::read(file).expect("a plan's file")).expect("a plan");
                let (told, again) = (world.play(&plan), world.play(&plan));
                println!(
                    "STORY {file}: {}",
                    told.violation.as_ref().map_or("keeps every promise".into(), |v| format!("BREAKS {}/{}: {}", v.rule, v.kind, v.text))
                );
                println!("  replays the same: {}", told.fingerprint.is_some() && told.fingerprint == again.fingerprint);
                for e in &told.history {
                    println!("  {e:?}");
                }
                println!("{}", told.stderr);
            }
        }
        Some("seeds") => {
            for file in &args[2..] {
                let plan: Plan<S::What> = serde_json::from_slice(&std::fs::read(file).expect("a plan's file")).expect("a plan");
                let found: Mutex<BTreeMap<(String, String), Vec<(u64, String)>>> = Mutex::default();
                let marked: Mutex<BTreeMap<String, u64>> = Mutex::default();
                all(1, number(1), |seed| {
                    let told = world.play(&Plan { seed, ..plan.clone() });
                    for m in marks(&told) {
                        *marked.lock().expect("no panic").entry(m).or_default() += 1;
                    }
                    if let Some(v) = told.violation {
                        found.lock().expect("no panic").entry((v.rule, v.kind)).or_default().push((seed, v.text));
                    }
                });
                println!("STORY {}: {} schedules", file.rsplit('/').next().unwrap_or(file), number(1));
                for (m, n) in marked.into_inner().expect("no panic") {
                    println!("  MARK {m}: {n}");
                }
                for ((rule, kind), mut seeds) in found.into_inner().expect("no panic") {
                    seeds.sort();
                    println!("  BREAKS {rule}/{kind} in {}, e.g. {}: {}", seeds.len(), seeds[0].0, seeds[0].1);
                }
            }
        }
        Some("shrink") => {
            let plan = S::plan(number(1));
            let Some(sought) = world.play(&plan).violation else {
                println!("seed {} breaks nothing", number(1));
                return;
            };
            let small = shrink::shrink(&plan, 400, |p| world.play(p).violation.is_some_and(|v| v.rule == sought.rule && v.kind == sought.kind));
            let told = world.play(&small);
            println!("{} of {} steps break {}/{}; lease {} s", small.steps.len(), plan.steps.len(), sought.rule, sought.kind, small.lease_s);
            for s in &small.steps {
                println!("  step {:>7} ms {:?}", s.at_ms, s.what);
            }
            for e in &told.history {
                println!("{e:?}");
            }
            println!("{:?}", told.violation);
        }
        _ => panic!("[mount] sweep|same FIRST COUNT, play|shrink SEED"),
    }
}
