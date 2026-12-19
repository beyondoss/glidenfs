# Auditing the NFSv4.1 requirements

[Duvet](https://awslabs.github.io/duvet/specifications.html) finds candidate
requirements and connects quoted text to source. A link makes a claim
that needs [independent behavioral evidence](../methodology.md). Neither
the number of links nor a green report establishes conformance.

Run on Linux or macOS from the repository root with Python 3.11+, curl, Cargo and Mise.
The first run installs Duvet 0.4.3 under `target/duvet/tools` with its
published lockfile and caches RFC Editor inputs. The lockfile includes
yanked transitive versions. This tool stays outside the server workspace.

```sh
mise run verify:requirements -- --refresh
python3 -B verify/duvet/test_audit.py -v
mise run verify:requirements -- --strict
```

* The default audit checks the reviewed inventory, source links and
  [operation inventory](../operations.tsv). Omit `--refresh` for cached inputs.
* The controls run Duvet against disposable copies. They include an
  empty source selection, absent or partial links, an adjacent unrelated
  statement, a wrong rule, a one-character quote error and removed inputs.
  Additional controls change the XDR, headings and feature conditions.
* **Strict mode currently fails.** It requires both kinds of link on
  every extracted row. It does not classify applicability or run the
  server. Keep the actual gaps visible. A client obligation or license
  clause needs classification, never an invented Rust link.

## Automatic worklist

Run `mise run verify:requirements` once per checkout. Each subsequent
`mise run check` refreshes **`target/duvet/worklist.md`** before Rust
checks. The audit uses the cache offline and discards its temporary
directory. A new checkout prints a setup hint and runs the Rust checks.
Missing or changed inputs after setup fail the audit. Run
`mise run verify:requirements -- --refresh` to download the inputs again.

Start with required operations whose definition sections have no
extracted rules. Read their prose and check cross-cutting requirements.
The table counts only the listed sections and their subsections.
Use the source list below it to check applicability, add missing links
and inspect unmatched keywords. Repeated spans keep the distinct Duvet
extraction locations. Compare them to the original text before assigning
a rule to a field. The section numbers are checked against the headings.

The file reflects the last audit. Edits require another run. Audits in
one checkout take a file lock, remove the old worklist and replace it
only after checking the report and source links. Strict mode still
writes the worklist when its only failure is open rows. An explicit
audit also saves the full run described below.

A paired row still needs independent behavioral evidence. The worklist
doesn't adjudicate exclusions, run [pynfs](../suite.md), validate proofs
or update the [build results](../results.md). Keep those verdicts separate.

## Reading a run

Every run prints a fresh directory, so generated requirements from a prior
run cannot satisfy the next one. Open `report.html` for navigation.
`report.json` is Duvet v2. `links.tsv` lists the corrected source name,
starting byte offset, level and exact implementation and test locations.
Duvet can count overlapping references. The audit requires each link to
match the entire range, checks the normalized quote and rejects orphan
annotations. `share-query.log` records the native implementation and test
query for the four reviewed §9.7 rules only.

The audit pins the sorted requirement byte ranges and levels separately
from their citations. The link fingerprint includes the file and next
Rust line. When adding links, compare the affected entries and their
actual behavior before changing the fingerprint. A source position
cannot establish reachability, the truth of an annotation or a passing test.

## Operation inventory

The five tab-separated fields in [operations.tsv](../operations.tsv) are
name, baseline status, decimal opcode, conditional feature status and
definition sections. A dash means the feature cell is blank. Keep the
five prohibited v4.0 operations with their numbers and `N/A` definitions.
The two ILLEGAL sentinels have their own headings outside the tables.

Compare the two operation enums and four argument and result unions in
[RFC 5662](https://www.rfc-editor.org/rfc/rfc5662.html) with the XML in
[RFC 8881 §16](https://www.rfc-editor.org/rfc/rfc8881.html#section-16)
and [§19](https://www.rfc-editor.org/rfc/rfc8881.html#section-19).
Strip XDR line markers and leading rpcgen passthrough markers and compare
whitespace-separated tokens. Numbers must be unique within each channel.
Check the operation headings against those numbers. Resolve each table
reference to its XML anchor, preserving both [§18.45](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.45)
and [§13.12](https://www.rfc-editor.org/rfc/rfc8881.html#section-13.12)
for SECINFO_NO_NAME.

[Section 17](https://www.rfc-editor.org/rfc/rfc8881.html#section-17) is a
summary. Read each operation's prose before deciding applicability. For
example, table 17 lists CB_SEQUENCE as optional with conditional requirements.
[Section 20.9.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-20.9.3)
still requires it exactly once at the start of every CB_COMPOUND. The
[slot recall consumer](../../crates/verify/src/wire/backchannel/recall.rs)
checks that order for a particular callback. Matching declarations cannot
prove what a server sends.

## Where extraction loses information

[The source pins](audit.py) cover [RFC 8881](https://www.rfc-editor.org/rfc/rfc8881.html),
the [XDR](https://www.rfc-editor.org/rfc/rfc5662.html),
[versioning](https://www.rfc-editor.org/rfc/rfc8178.html) and
[layout guidance](https://www.rfc-editor.org/rfc/rfc8434.html).
The audit applies verified [7324](https://www.rfc-editor.org/errata/eid7324)
and [7386](https://www.rfc-editor.org/errata/eid7386) before extraction.
`errata.json` retains the other reports, including the predecessor's
records for [§1.1 review](https://www.rfc-editor.org/rfc/rfc8881.html#section-1.1).
Applying predecessor corrections wholesale would overwrite newer rules.
A refresh checks the pinned documents and errata. New RFCs and updates
still require checking the [RFC Editor record](https://www.rfc-editor.org/info/rfc8881/).

The [supplements](supplements.txt) select text from the original line
numbers. They restore context around repeated sentences and add unkeyed
rules such as share conflicts. Their levels are review judgments. The
original XML in `structure.tsv` exposes paragraphs, definitions, tables,
pseudocode and XDR for separate review. In table 18, for example, the
client's negative recommendation for EXCLUSIVE4 spans two lines mixed
with a different column in the plain text. Check the XML cell.

`unmatched.tsv` lists the file, corrected line, byte offset and keyword
for every occurrence outside the matched ranges. These are review leads.
The current 57 occurrences group as follows.

| Context | Corrected text lines | Occurrences |
| --- | --- | ---: |
| Keyword definitions | 5662 83–84, 8434 305–307, 8881 443–444 | 31 |
| Headings | 8178 1165 and 1224, 8881 1781, 4996, 5007, 5153, 5209, 5412, 5516 and 20961 | 13 |
| Feature status terminology | 8178 199, 220, 231, 236 and 1152 | 7 |
| Layout validation discussion | 8434 605–606, 625 and 631 | 4 |
| ACL guidance and historical EXCHANGE_ID text | 8881 7110 and 31482 | 2 |

A keyword can occur several times in a single requirement. An obligation
can also have no keyword at all. See the [measured gaps](../results.md#duvet-source-audit)
before using any counts.
