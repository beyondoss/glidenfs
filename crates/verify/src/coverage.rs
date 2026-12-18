//! Operation inventory. Exercising a shape proves no entire operation.
use std::collections::{BTreeMap, BTreeSet};
const OPS: &str = include_str!("../../../verify/operations.tsv");
const SCRIPT: &str = "CLOSE COMMIT CREATE_SESSION DESTROY_CLIENTID DESTROY_SESSION EXCHANGE_ID GETATTR GETFH LOOKUP OPEN PUTFH PUTROOTFH READ RECLAIM_COMPLETE REMOVE SEQUENCE WRITE";

fn inventory(text: &str) -> Result<BTreeMap<&str, &str>, String> {
    let mut ops = BTreeMap::new();
    let mut counts = BTreeMap::new();
    for line in text.lines() {
        let (name, level) = line.split_once('\t').ok_or("bad operation row")?;
        if name.is_empty() || ops.insert(name, level).is_some() {
            return Err(format!("empty or duplicate operation {name}"));
        }
        *counts.entry((name.starts_with("CB_"), level)).or_insert(0) += 1;
    }
    let expected = BTreeMap::from([
        ((false, "REQ"), 38),
        ((false, "REC"), 1),
        ((false, "OPT"), 12),
        ((false, "MNI"), 5),
        ((true, "REQ"), 1),
        ((true, "OPT"), 11),
    ]);
    if counts != expected
        || SCRIPT
            .split_whitespace()
            .any(|op| ops.get(op) != Some(&"REQ"))
    {
        return Err("RFC 8881 section 17 inventory changed".into());
    }
    Ok(ops)
}

pub(crate) fn show() -> Result<(), String> {
    let ops = inventory(OPS)?;
    let covered: BTreeSet<_> = SCRIPT.split_whitespace().collect();
    println!("RFC 8881 section 17 / static inventory / no conformance credit");
    for (name, level) in ops {
        let status = if covered.contains(name) {
            "partial wire scenario"
        } else {
            "outside wire scenario"
        };
        println!("{name}\t{level}\t{status}");
    }
    println!(
        "{} of 38 required forechannel operations appear in the wire scenario. No callback checks.",
        covered.len()
    );
    println!("No complete compatibility verdict. See verify/README.md for other layers and gaps.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inventory_is_complete() {
        assert!(inventory(OPS).is_ok());
        assert!(inventory(&format!("{OPS}READ\tREQ\n")).is_err());
        assert!(inventory(&OPS.replace("READ\tREQ\n", "")).is_err());
    }
}
