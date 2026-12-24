//! Every interleaving of small scenarios, driving the real `step`.
//!
//! The world is the state, a disk, and the plans in flight. A plan's effect on
//! the disk and the delivery of its result are separate actions, so a crash or
//! another request can fall between them.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
#![allow(clippy::cast_possible_truncation, clippy::panic)]

mod canonical;
mod disk;
mod effects;
mod judge;
mod owners;
mod properties;
mod restart;
mod scenarios;
mod server;
mod sizes;
mod wire;
mod world;

use stateright::{Checker, HasDiscoveries, Model};
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::{println, string::String, vec::Vec};
use world::{Scenario, World};

fn id(world: &World) -> u64 {
    let mut hasher = DefaultHasher::new();
    world.hash(&mut hasher);
    hasher.finish()
}

/// Whether any action sequence returns to an earlier world. Without a cycle
/// every execution ends, and `no orphan` says it ends with every waiter
/// answered.
fn has_cycle(model: &Scenario) -> bool {
    let mut grey: HashMap<u64, bool> = HashMap::new();
    let mut stack: Vec<(World, Vec<World>, u64)> = Vec::new();
    let next = |w: &World| {
        let mut actions = Vec::new();
        model.actions(w, &mut actions);
        actions
            .into_iter()
            .filter_map(|a| model.next_state(w, a))
            .collect::<Vec<_>>()
    };
    for start in model.init_states() {
        let key = id(&start);
        grey.insert(key, true);
        stack.push((start.clone(), next(&start), key));
        while let Some((_, todo, key)) = stack.last_mut() {
            let Some(world) = todo.pop() else {
                grey.insert(*key, false);
                stack.pop();
                continue;
            };
            let key = id(&world);
            match grey.get(&key) {
                Some(true) => return true,
                Some(false) => {}
                None => {
                    grey.insert(key, true);
                    let todo = next(&world);
                    stack.push((world, todo, key));
                }
            }
        }
    }
    false
}

/// Every scenario, exhaustively. With a `mut_*` feature this must fail.
/// `SCENARIO` picks some, by comma-separated names.
#[test]
fn every_scenario() {
    let only = std::env::var("SCENARIO").ok();
    let mut broken: Vec<String> = Vec::new();
    let mut total = 0;
    let first = std::env::var("FIRST").is_ok();
    let mut all = scenarios::all();
    if first {
        // The large ones last: a fault is usually red long before them.
        let large = ["mixed", "expiry", "reclaim", "grace-bounded"];
        all.sort_by_key(|s| large.contains(&s.name));
    }
    for scenario in all {
        if only
            .as_deref()
            .is_some_and(|o| o.split(',').all(|n| n != scenario.name))
        {
            continue;
        }
        let name = scenario.name;
        let witnesses = scenario.witnesses;
        let started = std::time::Instant::now();
        // A deliberate fault needs one red: stop each scenario at its first.
        // `RED` names properties, `;` between them: explore until all are
        // broken, so that a fault's run does not depend on thread order.
        let finish = match std::env::var("RED") {
            Ok(red) => HasDiscoveries::AllOf(
                red.split(';')
                    .map(|p| &*std::string::String::from(p).leak())
                    .collect(),
            ),
            Err(_) if first => HasDiscoveries::AnyFailures,
            Err(_) => HasDiscoveries::All,
        };
        let checker = scenario
            .clone()
            .checker()
            .finish_when(finish)
            .threads(std::thread::available_parallelism().map_or(4, |n| n.get()))
            .target_state_count(24_000_000)
            .spawn_bfs()
            .join();
        let found = checker.discoveries();
        let mut unreached = Vec::new();
        for witness in witnesses {
            if !found.contains_key(witness.name()) {
                unreached.push(witness.name());
            }
        }
        let mut red: Vec<_> = found
            .into_iter()
            .filter(|(name, _)| !witnesses.iter().any(|w| w.name() == *name))
            .collect();
        total += checker.unique_state_count();
        println!(
            "SCENARIO {name}: {} states, depth {}, {:.0?}, red {:?}, unreached {unreached:?}",
            checker.unique_state_count(),
            checker.max_depth(),
            started.elapsed(),
            red.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
        );
        if checker.state_count() >= 24_000_000 {
            broken.push(std::format!("{name}: not exhausted"));
        }
        let failed = !red.is_empty();
        for (property, path) in red.drain(..) {
            println!("  trace for {property}:");
            let end = path.last_state();
            for (call, track) in end.calls.iter().enumerate() {
                println!(
                    "    call {call}: {:?}",
                    track.answered.as_ref().map(|r| &r.results)
                );
            }
            println!("    records {:?}", end.disk.records);
            for action in path.into_actions() {
                println!("    {action:?}");
            }
            broken.push(std::format!("{name}: {property}"));
        }
        if !failed && !unreached.is_empty() {
            broken.push(std::format!("{name}: unreached {unreached:?}"));
        }
        if !failed && std::env::var("CYCLES").is_ok() && has_cycle(&scenario) {
            broken.push(std::format!("{name}: cycle"));
        }
        if first && !broken.is_empty() {
            break;
        }
    }
    println!("TOTAL {total} states");
    assert!(broken.is_empty(), "{broken:#?}");
}
