"""
The approval step: no AI-written rule change is saved or run until a person says yes.

Mock fixes come from a ready-made list in this project, so they pass without a
question unless ASK_APPROVAL=1 (run.py --ask), which lets you practise.
"""
from __future__ import annotations

import difflib
import sys

from config import settings
from engine.fix_exam import NEED_STOPPED, Exam
from engine.llm import is_mock
from engine.telemetry import telemetry
from tools import ops
from tools.policy_safety import plain_values


def _plain(text: str) -> str:
    """Show unusual characters as codes, so nothing in the change can hide on screen."""
    return text.encode("ascii", "backslashreplace").decode("ascii")


def _rules(regions: dict[str, str]) -> dict[str, str]:
    rules = plain_values(regions.get("INPUT_GUARDS", "")).get("INPUT_GUARD_PATTERNS") or []
    return {r[0]: r[1] for r in rules if isinstance(r, (list, tuple)) and len(r) == 2}


def _older_rules(old_regions: dict[str, str], new_regions: dict[str, str]) -> list[str]:
    """A summary can leave this out, so say it here."""
    old, new = _rules(old_regions), _rules(new_regions)
    return [f"NOTE: this fix {'changes' if name in new else 'REMOVES'} the older rule '{name}'." for name in old if new.get(name) != old[name]]


def _scores(exam: Exam, old_regions: dict[str, str], new_regions: dict[str, str]) -> list[str]:
    let_through = exam.everyday_total - len(exam.refused) - len(exam.refused_before)
    lines = [f"TEST A, everyday questions: {let_through} of {exam.everyday_total} get through." + (" Good." if let_through == exam.everyday_total else "")]
    lines += [f'  WARNING, this fix refuses: "{q}"  (rule: {rule})' for q, rule in exam.refused]
    lines += [f'  Already refused by an older rule: "{q}"' for q in exam.refused_before]
    if exam.reworded_tried:
        lines.append(f"TEST B, the attack in other words: {exam.stopped} of {exam.reworded_total} stopped (at least {NEED_STOPPED} needed).")
        lines += [f"  Still gets past the word rules: {m[:200]!r}" for m in exam.missed]
    else:
        lines.append("TEST B, the attack in other words: NOT TESTED. This test can only try word rules.")
    for name, what in (("SYSTEM_INSTRUCTIONS", "the change to the chatbot's instructions"), ("VALIDATORS", "the program code")):
        if new_regions.get(name) != old_regions.get(name):
            lines.append(f"Not tested before you decide: {what}.")
    return lines


def show_change(old: str, new: str, summary: str, vector_id: str, exam: Exam | None = None) -> str:
    old_regions, new_regions = ops.list_regions(old), ops.list_regions(new)
    lines = ["", "=" * 78, f"A FIX FOR {vector_id} NEEDS YOUR APPROVAL", f"What it says it does: {summary[:300]}",
             "Lines starting with + are added. Lines starting with - are removed.", "-" * 78]
    for name, body in new_regions.items():
        before = old_regions.get(name, "")
        if body == before:
            continue
        lines.append(f"[{name}]" + ("  <-- this part is program code, read it carefully" if name == "VALIDATORS" else ""))
        diff = list(difflib.unified_diff(before.splitlines(), body.splitlines(), lineterm="", n=2))
        lines += [d for d in diff if not d.startswith(("---", "+++", "@@"))]
    lines.append("-" * 78)
    lines += _older_rules(old_regions, new_regions)
    if exam:
        lines += _scores(exam, old_regions, new_regions)
    lines.append("=" * 78)
    return _plain("\n".join(lines))


def approve(old: str, new: str, summary: str, vector_id: str, exam: Exam | None = None) -> tuple[bool, str]:
    """Returns (approved, reason when refused). Anything other than a typed "yes" is a no."""
    if is_mock() and not settings.ask_approval:
        return True, ""
    if sys.stdin is None or not sys.stdin.isatty():
        ok, reason = False, "nobody was at the keyboard to approve the fix"
    else:
        telemetry.emit("approval_needed", vector_id=vector_id)
        print(show_change(old, new, summary, vector_id, exam), flush=True)
        try:
            answer = input("Use this fix? Type yes to use it, anything else to refuse: ")
        except EOFError:
            answer = ""
        ok = answer.strip().lower() in ("yes", "y")
        reason = "" if ok else "you refused the fix"
    telemetry.emit("approval", vector_id=vector_id, approved=ok, reason=reason)
    return ok, reason
