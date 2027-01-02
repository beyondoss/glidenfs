//! What the programs of a story saw, for comparing two plays of it: each program's questions and answers in its own order, without times.
//! A call is named by whose it was and which of theirs, and a node by when its program first met it: neither number means anything to a
//! program, and both depend on who asked first.

use super::{Event, Op, Outcome};
use std::collections::{BTreeMap, HashMap};

#[derive(Default)]
struct Program {
    said: String,
    calls: u64,
    nodes: Vec<u64>,
}

impl Program {
    fn node(&mut self, node: u64) -> u64 {
        let at = self
            .nodes
            .iter()
            .position(|n| *n == node)
            .unwrap_or_else(|| {
                self.nodes.push(node);
                self.nodes.len() - 1
            });
        at as u64
    }
}

pub fn observed(history: &[Event]) -> String {
    let mut programs: BTreeMap<u8, Program> = BTreeMap::new();
    let mut calls: HashMap<u64, (u8, u64)> = HashMap::new();
    let name =
        |calls: &HashMap<u64, (u8, u64)>, id: u64| calls.get(&id).map_or((u8::MAX, id), |c| *c);
    for event in history {
        match event {
            Event::Asked {
                program, id, op, ..
            } => {
                let of = programs.entry(*program).or_default();
                calls.insert(*id, (*program, of.calls));
                of.calls += 1;
                let mut op = *op;
                // The call that opened, and the tag a write writes, are the ids of calls.
                let named = match &mut op {
                    Op::Close { open }
                    | Op::Flush { open }
                    | Op::Read { open, .. }
                    | Op::Fsync { open }
                    | Op::Resize { open, .. }
                    | Op::Lock { open, .. }
                    | Op::Unlock { open, .. }
                    | Op::TestLock { open, .. }
                    | Op::Write { open, .. } => Some(std::mem::take(open)),
                    Op::ByHandle { node, got, .. } => {
                        *node = of.node(*node);
                        Some(std::mem::take(got))
                    }
                    Op::Size { open, node } => {
                        *node = of.node(*node);
                        open.take()
                    }
                    Op::Open { node, .. } | Op::Link { node, .. } | Op::SetAttr { node, .. } | Op::Readlink { node } => {
                        *node = of.node(*node);
                        None
                    }
                    _ => None,
                };
                if let Op::Write { tag, .. } = &mut op {
                    *tag = 0;
                }
                of.said += &format!("{op:?} of {:?}\n", named.map(|id| name(&calls, id)));
            }
            Event::Answered {
                program,
                id,
                outcome,
                ..
            } => {
                let of = programs.entry(*program).or_default();
                let told = match *outcome {
                    Outcome::Node(n) => format!("node {}", of.node(n)),
                    Outcome::Value(tag) => format!("wrote by {:?}", name(&calls, tag)),
                    // The sectors a file takes are not one answer in two plays.
                    Outcome::Attr { blocks, links, mode, uid, gid, .. } => format!("{blocks} blocks, {links} names, {mode:o} {uid}:{gid}"),
                    other => format!("{other:?}"),
                };
                of.said += &format!("{:?}: {told}\n", name(&calls, *id));
            }
            Event::Unanswered { program, id, .. } => {
                let call = name(&calls, *id);
                programs.entry(*program).or_default().said +=
                    &format!("{call:?}: never answered\n");
            }
            Event::Signalled { program, .. } => programs.entry(*program).or_default().said += "signalled\n",
            Event::Skipped { program, act } => {
                programs.entry(*program).or_default().said += &format!("skipped {act}\n")
            }
            _ => {}
        }
    }
    programs
        .into_iter()
        .map(|(n, p)| format!("program {n}\n{}", p.said))
        .collect()
}
