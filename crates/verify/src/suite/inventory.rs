//! Reviewed case selection for the pinned pynfs driver.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    BINDING, CALLBACK_PARAMETERS, CALLBACKS, CASES, COURTESY, CROSS_FS, ERRORS, IDENTITY,
    PROTECTION, REBOOT, SESSION_ERRORS, SESSION_LIMITS, SPECIAL, SPECIAL_NODES, TREE, UTF8, XDR,
};

pub(super) const LEDGER: &str = include_str!("../../../../verify/pynfs.tsv");

pub(super) struct Inventory<'a> {
    pub(super) baseline: Vec<(&'a str, &'a str)>,
    pub(super) expanded: Vec<(&'a str, &'a str)>,
    pub(super) extended: Vec<(&'a str, &'a str)>,
    pub(super) lease: Vec<(&'a str, &'a str)>,
    pub(super) registry: String,
    groups: BTreeMap<&'a str, usize>,
}

// Keep group totals in sync with the pinned registry and runnable profiles.
const GROUPS: &[(&str, usize)] = &[
    ("smoke", 15),
    ("normal", 86),
    ("v4.2", 18),
    ("pNFS", 37),
    ("callbacks", 3),
    ("negative", 3),
    ("xdr", 3),
    ("session-errors", 7),
    ("errors", 9),
    ("lease", 5),
    ("courtesy", 1),
    ("stress", 4),
    ("cross-principal", 11),
    ("GSS", 3),
    ("delegation", 13),
    ("binding", 1),
    ("stub", 1),
    ("seeded", 6),
    ("extended", 7),
    ("tree", 16),
    ("cross-fs", 1),
    ("reboot", 11),
    ("special-node", 2),
    ("special", 3),
];

pub(super) fn load() -> Result<Inventory<'static>, String> {
    parse(LEDGER)
}

impl Inventory<'_> {
    pub(super) fn show(&self) {
        println!(
            "{} registered, {} extended (including {} expanded and {} smoke), {} tree, {} identity, {} protection, {} cross-fs (adapted CLI), {} special, {} special node, {} UTF-8, {} XDR, {} error cases, {} session error cases, {} session limit cases, {} lease, {} courtesy, {} reboot, {} callback probe, {} callback parameter and {} binding cases. No tests executed.",
            self.registry.lines().count(),
            self.extended.len(),
            self.expanded.len(),
            CASES.len(),
            TREE.len(),
            IDENTITY.len(),
            PROTECTION.len(),
            CROSS_FS.len(),
            SPECIAL.len(),
            SPECIAL_NODES.len(),
            UTF8.len(),
            XDR.len(),
            ERRORS.len(),
            SESSION_ERRORS.len(),
            SESSION_LIMITS.len(),
            self.lease.len(),
            COURTESY.len(),
            REBOOT.len(),
            CALLBACKS.len(),
            CALLBACK_PARAMETERS.len(),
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
    let mut parameters = Vec::new();
    let mut binding = Vec::new();
    let mut tree = Vec::new();
    let mut cross_fs = Vec::new();
    let mut identity = Vec::new();
    let mut protection = Vec::new();
    let mut special = Vec::new();
    let mut special_nodes = Vec::new();
    let mut utf8 = Vec::new();
    let mut xdr = Vec::new();
    let mut errors = Vec::new();
    let mut session_errors = Vec::new();
    let mut session_limits = Vec::new();
    let mut courtesy = Vec::new();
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
            ("cross-principal", "CSESS6", "CSESS9", "create_session all")
            | ("cross-principal", "CSESS9" | "CSESS10", "-", "create_session all") => {
                identity.push((code, test))
            }
            ("cross-principal", id, "-", "exchange_id all") if id.starts_with("EID") => {
                identity.push((code, test))
            }
            ("GSS", "EID50", "-", "exchange_id") => protection.push((code, test)),
            // Only these two GSS cases use fixed handles and need no context.
            ("GSS", "CSESS16" | "CSESS16a", "-", "create_session all") => {
                parameters.push((code, test))
            }
            ("callbacks", "CALLBACK1", "-", "callback") => {}
            ("callbacks", _, "-", "ganesha") => probes.push((code, test)),
            ("binding", _, "-", "destroy_session ganesha") => binding.push((code, test)),
            ("negative", "COMP3", "-", "compound utf8 ganesha")
            | ("negative", "RNM8" | "RNM9", "-", "rename utf8 ganesha") => utf8.push((code, test)),
            ("xdr", _, "-", _) => xdr.push((code, test)),
            ("special", _, "-", _) => special.push((code, test)),
            ("special-node", "RNM1b", "-", "rename block all")
            | ("special-node", "RNM1c", "-", "rename char all") => special_nodes.push((code, test)),
            ("tree", _, "-", _) => tree.push((code, test)),
            ("cross-fs", "LKPP4", "-", "special") => cross_fs.push((code, test)),
            ("reboot", _, "-", "reboot") if REBOOT.contains(&(code, test)) => {}
            ("errors", _, "-", _) => errors.push((code, test)),
            // EID1b requests a data server role but needs no pNFS layout.
            ("pNFS", "EID1b", "-", "exchange_id all") | ("session-errors", _, "-", _) => {
                session_errors.push((code, test))
            }
            ("courtesy", "COUR1", "-", "courteous") | ("stress", "COUR7", "-", "courteous") => {
                courtesy.push((code, test))
            }
            ("stress", _, "-", "create_session all") => session_limits.push((code, test)),
            ("callbacks" | "binding" | "reboot", _, _, _) => {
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
    if tree != TREE || special != SPECIAL || special_nodes != SPECIAL_NODES || cross_fs != CROSS_FS
    {
        return Err("unexpected special file tree cases".into());
    }
    if utf8 != UTF8 || xdr != XDR || errors != ERRORS || session_errors != SESSION_ERRORS {
        return Err("unexpected protocol error cases".into());
    }
    if identity != IDENTITY {
        return Err("unexpected identity cases or dependency".into());
    }
    if protection != PROTECTION {
        return Err("unexpected protection test".into());
    }
    if courtesy != COURTESY {
        return Err("unexpected lease courtesy tests".into());
    }
    if session_limits != SESSION_LIMITS {
        return Err("unexpected session limit cases".into());
    }
    if parameters != CALLBACK_PARAMETERS {
        return Err("unexpected callback parameter cases".into());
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
    fn utf8_uses_all_three_pinned_negative_cases() -> Result<(), String> {
        let inventory = parse(LEDGER)?;
        assert_eq!(super::super::cases(UTF8), "COMP3 RNM8 RNM9");
        assert!(UTF8.iter().all(|case| !inventory.extended.contains(case)));
        for old in [
            "testBadutf8Oldname",
            "testBadTags",
            "compound utf8 ganesha",
            "rename utf8 ganesha",
        ] {
            assert!(parse(&LEDGER.replacen(old, "st_other.testOther", 1)).is_err());
        }
        Ok(())
    }

    #[test]
    fn cross_fs_uses_only_lkpp4() -> Result<(), String> {
        let inventory = parse(LEDGER)?;
        assert_eq!(super::super::cases(CROSS_FS), "LKPP4");
        assert!(
            CROSS_FS
                .iter()
                .all(|case| !inventory.extended.contains(case) && !TREE.contains(case))
        );
        for value in ["st_lookupp.testXdev", "cross-fs\t-\tspecial"] {
            assert!(parse(&LEDGER.replacen(value, "st_other.testNew", 1)).is_err());
        }
        Ok(())
    }

    #[test]
    fn special_nodes_keep_both_pinned_rename_cases() -> Result<(), String> {
        let inventory = parse(LEDGER)?;
        assert_eq!(super::super::cases(SPECIAL_NODES), "RNM1b RNM1c");
        assert!(
            SPECIAL_NODES
                .iter()
                .all(|case| !inventory.extended.contains(case)
                    && !SPECIAL.contains(case)
                    && !TREE.contains(case))
        );
        for value in [
            "st_rename.testValidBlock",
            "st_rename.testValidChar",
            "special-node\t-\trename char all",
        ] {
            assert!(parse(&LEDGER.replacen(value, "st_other.testNew", 1)).is_err());
        }
        Ok(())
    }

    #[test]
    fn callback_parameters_use_only_the_mixed_offers() -> Result<(), String> {
        let inventory = parse(LEDGER)?;
        assert_eq!(super::super::cases(CALLBACK_PARAMETERS), "CSESS16 CSESS16a");
        assert!(
            CALLBACK_PARAMETERS
                .iter()
                .all(|case| !inventory.extended.contains(case) && !CALLBACKS.contains(case))
        );
        for field in [
            "testCbSecParms",
            "testCbSecParmsDec",
            "GSS\t-\tcreate_session all",
        ] {
            assert!(parse(&LEDGER.replacen(field, "testOther", 1)).is_err());
        }
        Ok(())
    }

    #[test]
    fn session_limits_keep_only_the_two_create_session_stress_cases() -> Result<(), String> {
        let inventory = parse(LEDGER)?;
        assert_eq!(super::super::cases(SESSION_LIMITS), "CSESS22 CSESS29");
        assert!(
            SESSION_LIMITS
                .iter()
                .all(|case| !inventory.extended.contains(case) && !SESSION_ERRORS.contains(case))
        );
        for (before, after) in [
            ("testMaxreqs", "testOther"),
            ("testDRCMemLeak", "testOther"),
            ("stress\t-\tcreate_session all", "stress\t-\tcreate_session"),
        ] {
            assert!(parse(&LEDGER.replacen(before, after, 1)).is_err());
        }
        Ok(())
    }

    #[test]
    fn session_errors_use_exact_reviewed_cases() -> Result<(), String> {
        let inventory = parse(LEDGER)?;
        assert_eq!(
            super::super::cases(SESSION_ERRORS),
            "CSESS15 CSESS3 EID1b EID4 EID7 PUTFH2 SEQ5 SEQ6"
        );
        assert!(
            SESSION_ERRORS
                .iter()
                .all(|case| !inventory.extended.contains(case) && !ERRORS.contains(case))
        );
        let swapped = LEDGER
            .replace("testLongArray\txdr", "testLongArray\tsession-errors")
            .replace("testBadFlags\tsession-errors", "testBadFlags\txdr");
        assert!(parse(&swapped).is_err());
        Ok(())
    }

    #[test]
    fn error_profile_is_disjoint_and_rejects_case_substitutions() -> Result<(), String> {
        let inventory = parse(LEDGER)?;
        assert_eq!(
            super::super::cases(ERRORS),
            "COMP4a COMP4b RNM10 RNM11 RNM6 RNM7 SEQ9c SEQ9d SEQ9e"
        );
        for case in ERRORS {
            for other in [
                inventory.extended.as_slice(),
                &inventory.lease,
                TREE,
                CALLBACKS,
                BINDING,
            ] {
                assert!(!other.contains(case));
            }
        }
        let swapped = LEDGER
            .replace("testBadTags\tnegative", "testBadTags\terrors")
            .replace("testInvalidMinor\terrors", "testInvalidMinor\tnegative");
        assert!(parse(&swapped).is_err());
        Ok(())
    }

    #[test]
    fn courtesy_cases_are_separate_from_ordinary_expiry() -> Result<(), String> {
        let inventory = parse(LEDGER)?;
        for case in COURTESY {
            assert!(!inventory.lease.contains(case));
            assert!(!inventory.extended.contains(case));
            assert_eq!(super::super::single_case(COURTESY, case.0)?, &[*case]);
        }
        assert!(super::super::single_case(COURTESY, "COUR2").is_err());
        assert!(parse(&LEDGER.replace("testLockSleepLockU", "unknown")).is_err());
        Ok(())
    }

    #[test]
    fn cover_registry_and_preserve_smoke() -> Result<(), String> {
        let inventory = parse(LEDGER)?;
        assert_eq!(inventory.registry.lines().count(), 266);
        assert_eq!(inventory.expanded.len(), 107);
        assert_eq!(inventory.extended.len(), 114);
        assert_eq!(TREE.len(), 16);
        assert!(TREE.iter().all(|p| !inventory.extended.contains(p)));
        assert!(inventory.extended.starts_with(&inventory.expanded));
        assert!(inventory.extended.iter().skip(107).map(|p| p.0).eq([
            "COUR4", "DELEG9", "LKPP1a", "PUTFH1a", "RNM2a", "RNM3a", "SEQ4"
        ]));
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
            ("testSupported2\tpNFS", "testOther\tpNFS"),
            ("pNFS\t-\texchange_id all", "pNFS\t-\texchange_id"),
            ("testCallbackVersion", "testCallbackOther"),
            ("LKPP1b", "LKPP1bb"),
            ("testRebootValid", "testRebootOther"),
            ("testSfhSocket", "testSfhOther"),
            ("testValidFifo", "testValidOther"),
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
