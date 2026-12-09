#!/usr/bin/env python3
"""Tests for tools/decision_status.py: the approvals record must stay
append-only, and a decision the log already superseded must never be approved."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import decision_status as ds  # noqa: E402

LOG = """\
### D-0001 — Old idea  ·  *Proposed*

**Decision:** x.

### D-0002 — Replacement  ·  *Accepted*

**Date:** 2026-01-01 · **Supersedes:** D-0001 (rejected: conflicts).

### D-0003 — Live proposal  ·  *Proposed*

**Supersedes / superseded by:** builds on D-0002 and does not supersede D-0001.

### D-0004 — Another live one  ·  *Proposed (founder veto open)*

**Supersedes / superseded by:** supersedes nothing.

### D-0005 — Approval record  ·  *Accepted*

**Supersedes / superseded by:** none.
"""


def write(root: Path, approvals: list[dict] | None) -> None:
    (root / "docs").mkdir(exist_ok=True)
    (root / ds.DECISION_LOG).write_text(LOG, encoding="utf-8")
    if approvals is not None:
        (root / ds.APPROVALS).write_text(
            json.dumps({"schema": 1, "approvals": approvals}), encoding="utf-8"
        )


def approval(did: str, recorded_in: str = "D-0005") -> dict:
    return {
        "id": did,
        "approved_by": "Founder",
        "approved_at": "2026-12-09",
        "recorded_in": recorded_in,
        "basis": "test",
    }


class SupersessionTests(unittest.TestCase):
    def test_plain_supersedes_label_is_detected(self) -> None:
        self.assertEqual(ds.supersessions(LOG).get("D-0001"), 2)

    def test_negation_and_nothing_do_not_supersede(self) -> None:
        found = ds.supersessions(LOG)
        self.assertNotIn("D-0002", found)
        self.assertEqual(found, {"D-0001": 2})


class ApproveTests(unittest.TestCase):
    def test_all_proposed_skips_the_superseded_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, None)
            code = ds.cmd_approve(root, [], True, "D-0005", "t", "2026-12-09")
            self.assertEqual(code, 0)
            ids = {a["id"] for a in ds.load(root)["approvals"]}
            self.assertEqual(ids, {"D-0003", "D-0004"})
            self.assertEqual(ds.validate(root, LOG), [])


class EffectiveAndListTests(unittest.TestCase):
    def test_a_later_supersession_shows_even_for_an_approved_entry(self) -> None:
        later = LOG + "\n### D-0006 — Later change  ·  *Accepted*\n\n**Supersedes:** D-0004.\n"
        record = {"schema": 1, "approvals": [approval("D-0004")]}
        eff = ds.effective(later, record)
        self.assertTrue(eff["D-0004"].startswith("Superseded by D-0006"))
        self.assertIn("approved earlier in D-0005", eff["D-0004"])
        # Its approval is still valid history, not an error.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, [approval("D-0004")])
            self.assertEqual(ds.validate(root, later), [])

    def test_mixed_status_headings_are_listed_as_outstanding(self) -> None:
        mixed = LOG + "\n### D-0007 — Mixed  ·  *Shipped (code); decisions Proposed*\n\nbody\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, None)
            (root / ds.DECISION_LOG).write_text(mixed, encoding="utf-8")
            import io
            from contextlib import redirect_stdout

            buffer = io.StringIO()
            with redirect_stdout(buffer):
                ds.cmd_list(root, True)
            listed = buffer.getvalue()
            self.assertIn("D-0007", listed)
            self.assertIn("D-0003", listed)
            self.assertNotIn("D-0001", listed)  # superseded, not outstanding


class ValidateTests(unittest.TestCase):
    def test_approving_a_superseded_decision_is_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, [approval("D-0001")])
            self.assertTrue(any("already superseded" in e for e in ds.validate(root, LOG)))

    def test_a_later_supersession_does_not_invalidate_an_earlier_approval(self) -> None:
        later = LOG + "\n### D-0006 — Later change  ·  *Accepted*\n\n**Supersedes:** D-0004.\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, [approval("D-0004")])
            (root / ds.DECISION_LOG).write_text(later, encoding="utf-8")
            self.assertEqual(ds.validate(root, later), [])

    def test_removing_or_changing_an_earlier_approval_is_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prior = {"schema": 1, "approvals": [approval("D-0003"), approval("D-0004")]}
            write(root, [approval("D-0003")])
            errors = ds.validate(root, LOG, prior)
            self.assertTrue(any("D-0004" in e and "removed" in e for e in errors))
            changed = approval("D-0003")
            changed["basis"] = "rewritten"
            write(root, [changed, approval("D-0004")])
            errors = ds.validate(root, LOG, prior)
            self.assertTrue(any("D-0003" in e for e in errors))

    def test_unknown_duplicate_and_wrong_actor_are_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = approval("D-0003")
            bad["approved_by"] = "someone"
            write(root, [approval("D-0099"), approval("D-0004"), approval("D-0004"), bad])
            errors = " ".join(ds.validate(root, LOG))
            self.assertIn("not a decision-log entry", errors)
            self.assertIn("approved twice", errors)
            self.assertIn("approved_by", errors)


if __name__ == "__main__":
    unittest.main()
