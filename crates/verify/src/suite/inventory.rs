//! Reviewed case selection for the pinned pynfs driver.

use std::collections::{BTreeMap, BTreeSet};

use super::{BINDING, CALLBACKS, CASES, TREE};

const LEDGER: &str = include_str!("../../../../verify/pynfs.tsv");

pub(super) struct Inventory<'a> {
    pub(super) baseline: Vec<(&'a str, &'a str)>,
    pub(super) expanded: Vec<(&'a str, &'a str)>,
    pub(super) extended: Vec<(&'a str, &'a str)>,
    pub(super) lease: Vec<(&'a str, &'a str)>,
    pub(super) registry: String,
    groups: BTreeMap<&'a str, usize>,
}

// Moving a group into the runnable profile requires a deliberate review.
const GROUPS: &[(&str, usize)] = &[
    ("smoke", 15),
    ("normal", 86),
    ("v4.2", 18),
    ("pNFS", 37),
    ("callbacks", 3),
    ("negative", 22),
    ("lease", 5),
    ("courtesy", 1),
    ("stress", 4),
    ("cross-principal", 11),
    ("GSS", 3),
    ("delegation", 14),
    ("binding", 1),
    ("stub", 1),
    ("seeded", 6),
    ("extended", 6),
    ("tree", 16),
    ("cross-fs", 1),
    ("recovery", 11),
    ("special-node", 5),
];

pub(super) fn load() -> Result<Inventory<'static>, String> {
    parse(LEDGER)
}

impl Inventory<'_> {
    pub(super) fn show(&self) {
        println!(
            "{} registered, {} extended (including {} expanded and {} smoke), {} tree, {} lease, {} callback probe and {} binding cases. No tests executed.",
            self.registry.lines().count(),
            self.extended.len(),
            self.expanded.len(),
            CASES.len(),
            TREE.len(),
            self.lease.len(),
            CALLBACKS.len(),
            BINDING.len()
        );
        for (name, count) in &self.groups {
            println!("{name}\t{count}");
        }
    }
}

fn parse(ledger: &str) -> Result<Inventory<'_>, String> {
    let mut rows = ledger.lines();
    if rows.next() != Some("code\ttest\tgroup\tdepends\tflags") {
        return Err("invalid pynfs case inventory header".into());
    }
    let mut groups = BTreeMap::new();
    let mut functions = BTreeSet::new();
    let mut baseline = Vec::new();
    let mut seeded = Vec::new();
    let mut additional = Vec::new();
    let mut lease = Vec::new();
    let mut probes = Vec::new();
    let mut binding = Vec::new();
    let mut tree = Vec::new();
    let mut dependencies = BTreeMap::new();
    let mut registry = String::new();
    let mut codes = BTreeSet::new();
    for line in rows {
        let mut fields = line.split('\t');
        let (Some(code), Some(test), Some(group), Some(dep), Some(flags), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(format!("bad pynfs inventory row {line}"));
        };
        if codes.last().is_some_and(|previous| *previous >= code)
            || !code.bytes().all(|b| b.is_ascii_alphanumeric())
            || !test.starts_with("st_")
            || !test.contains(".test")
            || !functions.insert(test)
        {
            return Err(format!(
                "duplicate, unordered or invalid pynfs entry {code} {test}"
            ));
        }
        codes.insert(code);
        *groups.entry(group).or_insert(0) += 1;
        if dep != "-" {
            dependencies.insert(code, dep);
        }
        if group == "smoke" && !CASES.contains(&(code, test)) {
            return Err(format!("unexpected smoke case {code}"));
        }
        match (group, code, dep, flags) {
            ("callbacks", "CALLBACK1", "-", "callback") => {}
            ("callbacks", _, "-", "ganesha") => probes.push((code, test)),
            ("binding", _, "-", "destroy_session ganesha") => binding.push((code, test)),
            ("tree", _, "-", _) => tree.push((code, test)),
            ("callbacks" | "binding", _, _, _) => {
                return Err(format!("unexpected metadata for {code}"));
            }
            _ => {}
        }
        if matches!(group, "smoke" | "normal" | "seeded" | "extended" | "lease") {
            if dep != "-" {
                return Err(format!(
                    "{code} requires an explicit dependency plan for {dep}"
                ));
            }
            match group {
                "seeded" => seeded.push((code, test)),
                "extended" => additional.push((code, test)),
                "lease" => lease.push((code, test)),
                _ => baseline.push((code, test)),
            }
        }
        // Reconstruct --showcodesflags for comparison with the unmodified driver.
        registry.push_str(code);
        registry.push_str(" FLAGS: ");
        if flags != "-" {
            registry.push_str(&flags.replace(' ', ", "));
            registry.push_str(", ");
        }
        registry.push_str("everything\n");
    }
    if tree != TREE {
        return Err("unexpected special file tree cases".into());
    }
    if probes != CALLBACKS || binding != BINDING {
        return Err("unexpected callback probe or binding cases".into());
    }
    if groups != GROUPS.iter().copied().collect() || functions.len() != 266 {
        return Err("pynfs case inventory no longer matches the reviewed groups".into());
    }
    if dependencies
        != BTreeMap::from([
            ("CSESS6", "CSESS9"),
            ("GETDINFO1", "GETDLIST1"),
            ("LAYOUTRET1", "GETLAYOUT1"),
            ("LAYOUTRET2", "GETLAYOUT1"),
            ("LAYOUTRET3", "GETLAYOUT1"),
        ])
        || dependencies.values().any(|id| !codes.contains(id))
    {
        return Err("pynfs dependencies no longer match the reviewed registry".into());
    }
    let expanded: Vec<_> = baseline.iter().copied().chain(seeded).collect();
    let extended = expanded.iter().copied().chain(additional).collect();
    Ok(Inventory {
        baseline,
        expanded,
        extended,
        lease,
        registry,
        groups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cover_registry_and_preserve_smoke() -> Result<(), String> {
        let inventory = parse(LEDGER)?;
        assert_eq!(inventory.registry.lines().count(), 266);
        assert_eq!(inventory.expanded.len(), 107);
        assert_eq!(inventory.extended.len(), 113);
        assert_eq!(TREE.len(), 16);
        assert!(TREE.iter().all(|p| !inventory.extended.contains(p)));
        assert!(inventory.extended.starts_with(&inventory.expanded));
        assert!(
            inventory
                .extended
                .iter()
                .skip(107)
                .map(|p| p.0)
                .eq(["COUR4", "LKPP1a", "PUTFH1a", "RNM2a", "RNM3a", "SEQ4"])
        );
        assert!(
            inventory
                .lease
                .iter()
                .map(|p| p.0)
                .eq(["COUR2", "COUR3", "COUR5", "COUR6", "EID9"])
        );
        assert!(
            inventory
                .lease
                .iter()
                .all(|p| !inventory.extended.contains(p))
        );
        assert_eq!(inventory.baseline.len(), 101);
        assert!(inventory.expanded.starts_with(&inventory.baseline));
        assert!(CASES.iter().all(|pair| inventory.expanded.contains(pair)));
        for (old, new) in [
            ("COMP2\t", "COMP1\t"),
            ("testGoodTag", "testZeroOps"),
            ("testCallbackVersion", "testCallbackOther"),
            ("LKPP1b", "LKPP1bb"),
            ("testSfhSocket", "testSfhOther"),
            ("DSESS9001", "DSESS9000"),
            ("destroy_session ganesha", "destroy_session"),
            ("\tnegative\t", "\tunknown\t"),
            ("\tsmoke\t", "\tnormal\t"),
            ("\tCSESS9\t", "\tMISSING\t"),
            ("\tv4.2\t", "\tnormal\t"),
            ("\tcross-principal\tCSESS9", "\tnormal\tCSESS9"),
        ] {
            assert!(
                parse(&LEDGER.replacen(old, new, 1)).is_err(),
                "accepted {old}"
            );
        }
        assert!(parse(&LEDGER.lines().take(266).collect::<Vec<_>>().join("\n")).is_err());
        Ok(())
    }
}
