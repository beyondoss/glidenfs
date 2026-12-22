"""Recording keeps going past a failed step, and a failed or missing step verifies no row."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import commit_pilot
import evidence as ev
import steps as st

OPERATIONS = ev.LIVE + "operations"
DIRECTORY_CHANGES = ev.LIVE + "directory_changes"
KERNEL_TEST = "glidenfs volume::epoch::tests::reservation_requires_private_state"


def reads_operations():
    return OPERATIONS


def reads_directory_changes():
    return DIRECTORY_CHANGES


def reads_a_rust_test():
    return KERNEL_TEST


class Steps(unittest.TestCase):
    def test_a_failed_step_does_not_stop_the_next_one(self):
        steps, ran = st.Steps(), []

        @steps("first")
        def first():
            ran.append("first")
            raise ValueError("boom")

        @steps("second")
        def second():
            ran.append("second")

        self.assertEqual(ran, ["first", "second"])
        self.assertEqual(steps.record, {"first": {"state": "failed", "error": "boom"},
                                        "second": {"state": "ok"}})
        self.assertEqual(steps.failed, {"first": "boom"})

    def test_a_fatal_step_still_stops_the_recording(self):
        steps = st.Steps()
        with self.assertRaisesRegex(ValueError, "no build"):
            @steps("build", fatal=True)
            def build():
                raise ValueError("no build")
        self.assertEqual(steps.record["build"]["state"], "failed")

    def test_steps_outside_the_plan_do_not_run(self):
        steps, ran = st.Steps({"wanted"}), []
        for name in ("wanted", "other"):
            steps(name)(lambda name=name: ran.append(name))
        steps("off", enabled=False)(lambda: ran.append("off"))
        self.assertEqual(ran, ["wanted"])
        self.assertEqual({n: s["state"] for n, s in steps.record.items()},
                         {"wanted": "ok", "other": "skipped", "off": "skipped"})

    def test_a_selector_names_a_family_or_a_glob_and_pulls_in_what_it_decodes(self):
        needs = {"decode": ("run",)}
        families = {"fam": {"decode"}}
        names = ("build", "run", "decode", "other_a", "other_b", "seal")
        self.assertEqual(st.select("fam", names, families, needs, ("build", "seal")),
                         {"build", "seal", "decode", "run"})
        self.assertEqual(st.select("other_*", names, families, needs, ("build", "seal")),
                         {"build", "seal", "other_a", "other_b"})
        with self.assertRaisesRegex(ValueError, "matches no family or step"):
            st.select("nothing", names, families, needs, ())


class Derivation(unittest.TestCase):
    def test_step_names_come_from_the_names_a_check_mentions(self):
        self.assertEqual(ev.needs_of(reads_operations), {"live_ext4_operations", "build", "seal"})
        self.assertEqual(ev.needs_of(reads_a_rust_test), {"rust", "build", "seal"})
        self.assertEqual(ev.needs_of(ev.proofs), {"verus", "build", "seal"})

    def test_commit_family_is_derived_and_leaves_unrelated_cases_out(self):
        family = ev.FAMILIES["commit"]
        self.assertLessEqual(family, set(ev.STEPS))
        self.assertLessEqual({"live_ext4_operations", "live_ext4_commit_access", "writeback",
                              "restart", "commit", "links", "upstream", "rust", "verus"}, family)
        self.assertFalse({"live_ext4_directory_changes", "live_ext4_shares"} & family)
        self.assertLessEqual(family, ev.steps_module.select("commit", ev.STEPS, ev.FAMILIES, ev.STEP_NEEDS, ev.ALWAYS))

    def test_a_glob_selects_one_case(self):
        plan = ev.steps_module.select("live_ext4_operations", ev.STEPS, ev.FAMILIES, ev.STEP_NEEDS, ev.ALWAYS)
        self.assertEqual(plan, {"live_ext4_operations", "build", "seal"})

    def test_a_writeback_step_brings_what_its_check_reads(self):
        for step, needs in (("ranges", {"upstream"}), ("cache_writeback", {"upstream", "ranges"}),
                            ("writeback", {"upstream"}), ("overlap", {"upstream", "writeback"})):
            with self.subTest(step=step):
                plan = ev.steps_module.select(step, ev.STEPS, ev.FAMILIES, ev.STEP_NEEDS, ev.ALWAYS)
                self.assertLessEqual(needs, plan)


class Readback(unittest.TestCase):
    def record(self, **states):
        base = {"build": {"state": "ok"}, "seal": {"state": "ok"}}
        base.update({name: {"state": state, "error": "it broke"} if state == "failed" else {"state": state}
                     for name, state in states.items()})
        return ev.Readback(base)

    def test_a_row_whose_step_failed_or_never_ran_is_not_verified(self):
        for state in ("failed", "skipped"):
            rb = self.record(live_ext4_operations=state)
            self.assertIsNone(rb.run("row", reads_operations, row=True))
            self.assertIn("live_ext4_operations", rb.failures["row"])
        rb = self.record()
        self.assertIsNone(rb.run("absent", reads_operations, row=True))
        self.assertIn("never ran", rb.failures["absent"])

    def test_an_unrelated_failed_step_leaves_the_other_rows_verified(self):
        rb = self.record(live_ext4_directory_changes="failed", live_ext4_operations="ok")
        self.assertEqual(rb.run("kept", reads_operations, row=True), OPERATIONS)
        self.assertIsNone(rb.run("lost", reads_directory_changes, row=True))
        self.assertEqual(set(rb.failures), {"lost"})

    def test_a_failed_integrity_check_fails_the_steps_it_covers(self):
        rb = self.record(live_ext4_operations="ok", rust="ok")

        def damaged():
            raise ValueError("changed record")

        self.assertIsNone(rb.run("recheck", damaged, covers=("rust",)))
        self.assertIsNone(rb.run("after", reads_a_rust_test, row=True))
        self.assertIn("recheck: changed record", rb.failures["after"])
        self.assertEqual(rb.run("other", reads_operations, row=True), OPERATIONS)


class Track(unittest.TestCase):
    def test_a_failed_step_is_recorded_the_later_steps_run_and_the_recording_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            out = root / "out"
            out.mkdir()
            (root / "Cargo.lock").write_text("lock")
            report = root / "report.json"
            report.write_text("{}")

            def collect(root, out, run, src, data, steps):
                @steps("build", fatal=True)
                def build():
                    data["tests"] = {}

                @steps("rust")
                def rust():
                    raise ValueError("junit differs")

                @steps("verus")
                def verus():
                    data["verus"] = "proved"

            with patch.object(ev, "collect", collect):
                with self.assertRaisesRegex(ValueError, r"rust \(junit differs\)"):
                    ev.track(root, out, "source", report)
            name, _ = (out / "evidence.current").read_text().split()
            data = ev.json.loads((out / name / "results.json").read_text())
            self.assertEqual(data["state"], "partial")
            self.assertEqual(data["steps"]["rust"], {"state": "failed", "error": "junit differs"})
            self.assertEqual(data["steps"]["verus"], {"state": "ok"})
            self.assertEqual(data["recording"], {"selector": None})

    def test_a_selected_recording_runs_only_its_steps_and_says_so(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            out = root / "out"
            out.mkdir()
            (root / "Cargo.lock").write_text("lock")
            report = root / "report.json"
            report.write_text("{}")
            seen = []

            def collect(root, out, run, src, data, steps):
                for name in ("build", "rust", "live_ext4_operations", "live_ext4_directory_changes", "seal"):
                    steps(name)(lambda name=name: seen.append(name))

            with patch.object(ev, "collect", collect):
                self.assertEqual(ev.track(root, out, "source", report, "live_ext4_operations"), "partial")
            self.assertEqual(seen, ["build", "live_ext4_operations", "seal"])
            name, _ = (out / "evidence.current").read_text().split()
            data = ev.json.loads((out / name / "results.json").read_text())
            self.assertEqual(data["recording"], {"selector": "live_ext4_operations"})
            self.assertEqual(data["steps"]["live_ext4_directory_changes"], {"state": "skipped"})
            self.assertIn("only `live_ext4_operations` was recorded", ev.recording_label(data))
            self.assertIn("every other row is unverified", ev.recording_label(data))


class Pilot(unittest.TestCase):
    def test_a_section_that_cannot_be_read_leaves_its_rows_unobserved(self):
        seen = []

        def guard(label, section, steps):
            seen.append(label)
            try:
                return section()
            except (KeyError, ValueError):
                return False

        facts = commit_pilot.observations({"run": "r"}, None, guard)
        self.assertEqual(facts, {})
        self.assertIn("wire", seen)
        self.assertEqual(commit_pilot.witnessed({1: "text", 2: " ", 10078: "context", 3: None}), {1})


if __name__ == "__main__":
    unittest.main()
