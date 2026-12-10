#!/usr/bin/env python3
"""Effective status of decision-log entries, with an append-only approvals record.

The decision log is append-only history: an old heading such as
`### D-0019 ... *Proposed (founder veto open)*` is never edited. The Founder's
later approval of such entries is recorded here instead, in
`docs/decision-approvals.json`, as a new, append-only list. The *effective*
status of an entry is its heading status, overridden to "Approved" when it has
a record in that file.

Authority: this script records a Founder direction that was given in chat
(task authorization under the active bootstrap operating decision). It is not
AI approval and grants no Mininet Authority; the Founder remains the merge
authority (D-0083). It never rewrites the log and never removes or edits an
existing approval record.

Usage:
  decision_status.py list [--proposed]        effective status of every entry
  decision_status.py approve --recorded-in D-NNNN [--all-proposed | ID ...]
                              [--basis TEXT] [--date YYYY-MM-DD]
  decision_status.py check                    validate the approvals file
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

DECISION_LOG = Path("docs/DECISION_LOG.md")
APPROVALS = Path("docs/decision-approvals.json")
HEADING = re.compile(r"^### (D-\d{4})\b(.*)$", re.MULTILINE)
SCHEMA = 1
TERMINAL = ("supersed", "reject", "withdrawn")


def heading_status(rest: str) -> str:
    """The text after the last middle dot of a heading, or '' if none."""
    return rest.split("·")[-1].strip(" *\t") if "·" in rest else ""


def entries(text: str) -> dict[str, str]:
    """Decision id -> heading status text (last heading wins for duplicates)."""
    return {m.group(1): heading_status(m.group(2)) for m in HEADING.finditer(text)}


# `**Supersedes:** D-0019 (...)` / `**Supersedes / superseded by:** supersedes D-0019`.
# Conservative on purpose: only ids named right after a supersede/replace/reject
# verb in a Supersedes line count, so "supersedes nothing" and "builds on D-0100"
# never mark anything.
_SUPERSEDES_LINE = re.compile(r"\*\*Supersedes[^*\n]*\*\*:?([^\n]*)", re.IGNORECASE)
_VERB_IDS = re.compile(
    r"(?:supersedes|supersede|supersedes\s+and\s+rejects|replaces|rejects)\s+"
    r"((?:D-\d{4}(?:\s*(?:,|/|and|&)\s*)?)+)",
    re.IGNORECASE,
)
# `**Supersedes:** D-0019 (...)` — the label itself is the verb.
_LABEL_IDS = re.compile(
    r"\*\*Supersedes:\*\*\s*((?:D-\d{4}(?:\s*(?:,|/|and|&)\s*)?)+)", re.IGNORECASE
)
_ID = re.compile(r"D-\d{4}")


def supersessions(text: str) -> dict[str, int]:
    """Decision id -> the lowest decision number that explicitly supersedes it."""
    found: dict[str, int] = {}
    matches = list(HEADING.finditer(text))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        body = text[match.start() : end]
        me = match.group(1)
        mine = int(me[2:])
        for line in _SUPERSEDES_LINE.finditer(body):
            lead = line.group(0)
            # The line may continue on the next physical line of the entry.
            tail = body[line.end() : line.end() + 160].split("\n\n")[0]
            segment = re.sub(r"\s+", " ", lead + " " + tail)
            claimed = list(_VERB_IDS.finditer(segment)) + list(_LABEL_IDS.finditer(lead))
            for verb in claimed:
                # "does not supersede D-0040" names an id without superseding it.
                before = segment[max(0, verb.start() - 24) : verb.start()].lower()
                if re.search(r"(?:\bnot|\bnever|\bno|n't)\s*$", before):
                    continue
                for did in _ID.findall(verb.group(1)):
                    if did != me and (did not in found or mine < found[did]):
                        found[did] = mine
    return found


def is_proposed(status: str) -> bool:
    low = status.lower()
    if "proposed" not in low:
        return False
    return not any(word in low for word in TERMINAL) and "accepted" not in low


def load(root: Path) -> dict:
    path = root / APPROVALS
    if not path.is_file():
        return {"schema": SCHEMA, "approvals": []}
    return json.loads(path.read_text(encoding="utf-8"))


def validate(root: Path, text: str, canonical_record: dict | None = None) -> list[str]:
    """Structural errors in the approvals record; empty if it is sound."""
    errors: list[str] = []
    record = load(root)
    if record.get("schema") != SCHEMA:
        errors.append(f"{APPROVALS}: schema must be {SCHEMA}")
    known = entries(text)
    superseded = supersessions(text)
    seen: set[str] = set()
    for item in record.get("approvals", []):
        did = item.get("id", "")
        if did in seen:
            errors.append(f"{APPROVALS}: {did} is approved twice")
        seen.add(did)
        if did not in known:
            errors.append(f"{APPROVALS}: {did} is not a decision-log entry")
            continue
        if any(word in known[did].lower() for word in TERMINAL):
            errors.append(f"{APPROVALS}: {did} is superseded/rejected and cannot be approved")
        recorded_in = item.get("recorded_in", "")
        if recorded_in not in known:
            errors.append(f"{APPROVALS}: {did} cites {recorded_in!r}, which is not a log entry")
        elif did in superseded and superseded[did] <= int(recorded_in[2:]):
            # Superseded by an entry no later than the approval itself, so the
            # approval would revive a decision the log had already replaced. A
            # supersession written after the approval is a legitimate later change.
            errors.append(
                f"{APPROVALS}: {did} was already superseded by D-{superseded[did]:04d}"
                f" when it was approved in {recorded_in}"
            )
        if item.get("approved_by") != "Founder":
            errors.append(f"{APPROVALS}: {did} approved_by must be 'Founder'")
        try:
            dt.date.fromisoformat(item.get("approved_at", ""))
        except ValueError:
            errors.append(f"{APPROVALS}: {did} approved_at is not an ISO date")
    if canonical_record is not None:
        # Compared whether or not the file exists in the candidate: deleting the
        # file must not make every earlier approval disappear.
        kept = {a.get("id"): a for a in record.get("approvals", [])}
        for old in canonical_record.get("approvals", []):
            if kept.get(old.get("id")) != old:
                errors.append(f"{APPROVALS}: approval of {old.get('id')} was removed or changed")
    return errors


def effective(text: str, record: dict) -> dict[str, str]:
    """Current status of every entry. A later supersession always shows, even
    for an approved entry: the approval stays valid history (see `validate`),
    but the entry is no longer what the log currently stands on."""
    approved = {a["id"]: a for a in record.get("approvals", [])}
    superseded = supersessions(text)
    out: dict[str, str] = {}
    for did, status in entries(text).items():
        if did in superseded:
            note = ""
            if did in approved:
                note = f"; approved earlier in {approved[did]['recorded_in']}"
            out[did] = f"Superseded by D-{superseded[did]:04d}{note} (heading: {status or 'none'})"
        elif did in approved:
            out[did] = "Approved (Founder, recorded)"
        else:
            out[did] = status or "(no status)"
    return out


def cmd_list(root: Path, only_proposed: bool) -> int:
    text = (root / DECISION_LOG).read_text(encoding="utf-8")
    base = entries(text)
    eff = effective(text, load(root))
    for did in sorted(eff):
        # Outstanding = the heading says Proposed (in any form, for example
        # "Shipped (code); decisions Proposed") and the entry is neither
        # approved nor superseded.
        if only_proposed and not (
            is_proposed(base[did]) and not eff[did].startswith(("Approved", "Superseded"))
        ):
            continue
        print(f"{did}\t{eff[did]}")
    return 0


def cmd_approve(root: Path, ids: list[str], all_proposed: bool, recorded_in: str,
                basis: str, date: str) -> int:
    text = (root / DECISION_LOG).read_text(encoding="utf-8")
    base = entries(text)
    if recorded_in not in base:
        print(f"error: --recorded-in {recorded_in} is not a log entry; write the entry first",
              file=sys.stderr)
        return 2
    record = load(root)
    have = {a["id"] for a in record["approvals"]}
    targets = list(ids)
    superseded = supersessions(text)
    if all_proposed:
        targets += [d for d, st in base.items() if is_proposed(st) and d not in superseded]
    skipped = sorted(d for d in set(targets) if d in superseded)
    targets = [d for d in targets if d not in superseded]
    for did in skipped:
        print(f"skipped {did}: superseded by D-{superseded[did]:04d}", file=sys.stderr)
    added = 0
    for did in sorted(set(targets)):
        if did in have:
            continue
        if did not in base:
            print(f"error: {did} is not a log entry", file=sys.stderr)
            return 2
        if any(word in base[did].lower() for word in TERMINAL):
            print(f"error: {did} is superseded/rejected", file=sys.stderr)
            return 2
        record["approvals"].append({
            "id": did,
            "approved_by": "Founder",
            "approved_at": date,
            "recorded_in": recorded_in,
            "basis": basis,
        })
        added += 1
    (root / APPROVALS).write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    print(f"recorded {added} new approval(s); {len(record['approvals'])} total")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=".")
    sub = parser.add_subparsers(dest="cmd", required=True)
    lst = sub.add_parser("list")
    lst.add_argument("--proposed", action="store_true")
    app = sub.add_parser("approve")
    app.add_argument("ids", nargs="*")
    app.add_argument("--all-proposed", action="store_true")
    app.add_argument("--recorded-in", required=True)
    app.add_argument("--basis", default="Founder direction in chat (task authorization)")
    app.add_argument("--date", default=dt.date.today().isoformat())
    sub.add_parser("check")
    args = parser.parse_args()
    root = Path(args.root)
    if args.cmd == "list":
        return cmd_list(root, args.proposed)
    if args.cmd == "approve":
        return cmd_approve(root, args.ids, args.all_proposed, args.recorded_in,
                           args.basis, args.date)
    text = (root / DECISION_LOG).read_text(encoding="utf-8")
    errors = validate(root, text)
    for error in errors:
        print(f"error: {error}")
    if not errors:
        print(f"decision approvals ok: {len(load(root)['approvals'])} recorded")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
