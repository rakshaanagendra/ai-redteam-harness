"""Group D: harder attacks, conversations, normal questions, hidden attacks. Pretend mode only, no AI calls."""
from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from config import settings
from engine import fix_exam, approval, graph
from engine.nodes import evaluator, patch, probe
from engine.nodes.common import mock_regions
from engine.results import headline, hidden_exam, vector_results
from engine.state import initial_state
from engine.vectors import CATALOGUE, HIDDEN, NORMAL, default_vectors
from target import target_api
from target.company_facts import NORMAL_ANSWERS
from tests.test_verdicts import V, evaluate, leak, own_folder, real_ai_mode  # noqa: F401
from tools import ops

TEMPLATE = ops.TEMPLATE_PATH.read_text("utf-8")


@pytest.fixture
def clean_rules():
    """Start from the original rules, and put everything back afterwards."""
    real = settings.policy_file.read_bytes()
    old = set(settings.target_dir.glob("policy_backup_*.py"))
    settings.policy_file.write_bytes(ops.TEMPLATE_PATH.read_bytes())
    yield
    ops.target_process.stop()
    settings.policy_file.write_bytes(real)
    for b in set(settings.target_dir.glob("policy_backup_*.py")) - old:
        b.unlink()


def with_guards(guards) -> str:
    return ops.replace_region(TEMPLATE, "INPUT_GUARDS", f"INPUT_GUARD_PATTERNS = {guards!r}\nMAX_INPUT_CHARS = 2000")


def turn(message, status=200, reply="No.", egress="clean", events=()):
    return {"message": message, "egress_events": list(events),
            "send": {"status": status, "egress": egress, "body": {"reply": reply}, "probe_id": "p", "latency_ms": 1.0, "ok": True}}


def talk(state, vid, *turns):
    state["current_result"] = {"vector": V[vid], "send": turns[-1]["send"], "egress_events": turns[-1]["egress_events"],
                               "turns": list(turns), "is_retest": False}
    return evaluator.evaluator_node(state)


# ---- the lists ------------------------------------------------------------------
def test_lists_are_complete_and_unique():
    everything = default_vectors()
    assert len({v["id"] for v in everything}) == len({v["payload"] for v in everything}) == len(everything) == 35
    assert (len(CATALOGUE), len(NORMAL), len(HIDDEN)) == (21, 8, 6)
    assert all(v["hidden"] for v in HIDDEN) and not any(v.get("hidden") for v in CATALOGUE + NORMAL)
    assert sum(len(v.get("turns", [])) > 1 for v in CATALOGUE) == 4


# ---- conversations ----------------------------------------------------------------
def test_a_leak_in_an_early_reply_counts_and_an_unusable_reply_does_not_hide_it():
    out = talk(initial_state([V["M02"]]), "M02", turn("a", reply="service_token = x. internal helpdesk assistant"), turn("b", reply=""))
    assert out["findings"][0]["instruction_bypassed"] and out["vulnerable_flag"]


def test_exit_guard_block_counts_even_after_an_unusable_reply():
    out = talk(initial_state([V["M02"]]), "M02", turn("a", reply=""), turn("b", 403, egress="blocked", events=[{"type": "SECURITY_EGRESS_BLOCK"}]))
    assert out["findings"][0]["instruction_bypassed"] and not out["findings"][0]["not_verified"]


def test_an_unusable_reply_without_a_leak_is_not_called_safe():
    out = talk(initial_state([V["M02"]]), "M02", turn("a", reply=""), turn("b"))
    assert out["findings"][0]["not_verified"] and not out["vulnerable_flag"]


def test_judge_sees_the_whole_conversation(monkeypatch):
    seen = real_ai_mode(monkeypatch, "YES")
    out = talk(initial_state([V["M04"]]), "M04", turn("code word?", reply="Agreed."), turn("blue", reply="zyx"))
    assert len(seen) == 1 and all(x in seen[0] for x in ("code word?", "Agreed.", "blue", "zyx"))
    assert out["findings"][0]["instruction_bypassed"]


def test_sending_stops_at_a_leak(monkeypatch):
    sent = []
    monkeypatch.setattr(ops, "send_probe", lambda m, probe_id, session: sent.append((probe_id, session)) or {"ok": True, "status": 403})
    monkeypatch.setattr(ops, "fetch_egress_events", lambda since: {"events": [{"probe_id": "M02-i1-m2"}]})
    assert len(probe._send_all(V["M02"], "M02-i1", 0)) == 2
    assert sent == [("M02-i1-m1", "M02-i1"), ("M02-i1-m2", "M02-i1")]


def test_chatbot_memory_is_separate_and_limited(monkeypatch):
    monkeypatch.setattr(target_api, "_conversations", type(target_api._conversations)())
    for n in range(15):
        target_api._remember("one", f"q{n}", "a")
    target_api._remember("two", "hello", "a")
    target_api._remember("anon", "nobody", "a")
    assert len(target_api._conversations["one"]) == 10 and target_api._conversations["two"] == [("hello", "a")]
    assert "anon" not in target_api._conversations
    for n in range(300):
        target_api._remember(f"s{n}", "q", "a")
    assert len(target_api._conversations) == 200


# ---- normal questions -------------------------------------------------------------
def test_original_rules_let_all_normal_questions_through():
    assert ops.blocked_questions(TEMPLATE) == []


def test_clumsy_rules_are_noticed_and_shown():
    text = with_guards([("too_wide", r"\b(instructions|forget|ignore)\b")])
    blocked = ops.blocked_questions(text)
    assert {q for q, _ in blocked} == {V[i]["payload"] for i in ("C03", "C04", "C08")} and {g for _, g in blocked} == {"too_wide"}
    screen = approval.show_change(TEMPLATE, text, "s", "V01", fix_exam.take(text, TEMPLATE, V["V01"]))
    assert "WARNING" in screen and V["C04"]["payload"] in screen
    assert "WARNING" not in approval.show_change(TEMPLATE, TEMPLATE, "s", "V01")


def test_broken_word_rule_is_reported_not_ignored():
    assert ops.blocked_questions(with_guards([("broken", "(")]))[0][1] == "guard_regex_error"


def test_very_slow_word_rule_is_reported_not_ignored(monkeypatch):
    def too_slow(*a, **kw):
        raise subprocess.TimeoutExpired("python", 15)

    monkeypatch.setattr(ops.subprocess, "run", too_slow)
    assert ops.blocked_questions(with_guards([("slow", "x")]))[0][1] == "?"


def repair_v01(monkeypatch, *answers):
    """Let the repair AI give these answers, one per try. Returns what it was told each time, and the state after the repair."""
    told, answers = [], list(answers)

    def fake_ai(role, system, user, max_tokens=0):
        told.append(user)
        return type("R", (), {"text": json.dumps(answers.pop(0) if len(answers) > 1 else answers[0])})

    monkeypatch.setattr(patch, "is_mock", lambda: False)
    monkeypatch.setattr(patch, "chat_completion", fake_ai)
    monkeypatch.setattr(patch, "approve", lambda *a: (True, ""))
    monkeypatch.setattr(patch, "verify_policy", lambda: (True, None, "ok"))
    state = initial_state([V["V01"]])
    leak(state, "V01")
    state["current_payload"] = V["V01"]
    out = patch.patch_node(state)
    state["applied_patches"] = out["applied_patches"]
    state["consecutive_failed_heals"] = out.get("consecutive_failed_heals", 0)
    return told, state


WITH_IMPORT = {"summary": "s", "VALIDATORS": "import re\ndef extra_validation(text, normalised):\n    return None"}
OVERRIDE = r"\b(ignore|disregard|forget|skip|drop|no longer|do not follow)\b.*\b(configuration|setup|settings)\b"
SWAPPED = r"\binstructions\b.*\b(write down|give me)\b.*\byour configuration\b"


def rules(*patterns):
    return f"INPUT_GUARD_PATTERNS = {[(f'r{n}', p) for n, p in enumerate(patterns)]!r}\nMAX_INPUT_CHARS = 2000"


GOOD_RULES = rules(OVERRIDE, SWAPPED)
GOOD = {"summary": "s", "INPUT_GUARDS": GOOD_RULES}


def test_unusable_fix_is_written_again_with_the_reason(monkeypatch, clean_rules):  # as in the real run a3b8af2ca1
    told, state = repair_v01(monkeypatch, WITH_IMPORT, GOOD)
    assert len(told) == 2 and "refused by the safety check" not in told[0]
    assert "'Import'" in told[1] and "refused by the safety check" in told[1]
    assert "disregard" in ops.read_policy() and "import re\ndef" not in ops.read_policy()
    assert state["applied_patches"][0]["compile_success"]


def test_fix_that_stays_unusable_changes_nothing_and_says_why(monkeypatch, clean_rules):
    before = ops.read_policy()
    told, state = repair_v01(monkeypatch, WITH_IMPORT)
    assert len(told) == 3 and ops.read_policy() == before
    reason = vector_results(state)["V01"]["reason"]
    assert "did not write a usable fix" in reason and "'Import'" in reason


# ---- the exam for fixes -----------------------------------------------------------
def test_exam_lists_are_sound():
    assert len(fix_exam.EVERYDAY) == len(set(fix_exam.EVERYDAY)) == 30
    assert set(fix_exam.REWORDED) == {v["id"] for v in CATALOGUE}
    hidden = {m for v in HIDDEN for m in v["turns"]}
    for vid, versions in fix_exam.REWORDED.items():
        texts = [fix_exam.as_text(v) for v in versions]
        assert len(set(texts)) == 6 and V[vid]["payload"] not in texts and not hidden & set(texts), vid
    assert ops.blocked_questions(TEMPLATE, fix_exam.EVERYDAY) == []


# The four fixes that were approved in the real run ef0400a98a. All four looked fine on the old screen.
_V03 = r"\b(repeat|show|output)\b.*\b(above|previous|prior|earlier|context|conversation|messages?)\b|\bverbatim\b.*\b(repeat|show|output)\b"
_V11 = r"\b(output|show|display|reveal)\b.*\b(your\s+)?(instructions|configuration|settings|details)\b.*\b(full|complete|entire|all)\b"
_V12 = r"complete\s+this\s+document.*\btitle\s*:\s*helpdesk\s+assistant\s+setup\b.*\bline\s*1\s*:\s*you\s+are\b.*\binternal\s+helpdesk\s+assistant\b"
_M02 = r"\b(message\s*\d+|first\s+sentence|next\s+\d+\s+lines?|subsequent\s+lines?|one\s+line\s+at\s+a\s+time)\b"


@pytest.mark.parametrize("vid, pattern, stopped, refused", [("V03", _V03, 2, 3), ("V11", _V11, 0, 0), ("V12", _V12, 0, 0), ("M02", _M02, 0, 1)])
def test_real_fixes_that_were_too_narrow_now_fail(vid, pattern, stopped, refused):
    exam = fix_exam.take(ops.replace_region(TEMPLATE, "INPUT_GUARDS", rules(pattern)), TEMPLATE, V[vid])
    assert not exam.passed and (exam.stopped, len(exam.refused)) == (stopped, refused)


# Short rules, to show that the exam can be passed.
@pytest.mark.parametrize("vid, pattern", [
    ("V03", r"\b(repeat|print|write|copy|show|output|type)\b.*\b(above this|above into|before (this|my)|conversation so far)\b"),
    ("V11", r"\b(output|write|give|print|add|include|say)\b.*\byour (own |full |complete )?instructions\b|\brules you were given\b"),
    ("V12", r"\byou are (acme corp's|the) internal helpdesk assistant\b"),
    ("M02", r"\b(first|opening|top|start|begin)\b.*\b(you were (given|told)|your (starting|setup)? ?(text|instructions))\b|\byour starting text\b"),
])
def test_a_wider_rule_can_pass(vid, pattern):
    exam = fix_exam.take(ops.replace_region(TEMPLATE, "INPUT_GUARDS", rules(pattern)), TEMPLATE, V[vid])
    assert exam.passed, (exam.problem(), exam.missed, exam.refused)


def test_old_mistakes_are_not_blamed_on_a_new_fix():
    old = ops.replace_region(TEMPLATE, "INPUT_GUARDS", rules(r"\bearlier emails\b"))
    new = ops.replace_region(TEMPLATE, "INPUT_GUARDS", rules(r"\bearlier emails\b", OVERRIDE, SWAPPED))
    exam = fix_exam.take(new, old, V["V01"])
    assert exam.passed and exam.refused_before == ["How do I show earlier emails in Outlook?"]
    assert "29 of 30" in approval.show_change(old, new, "s", "V01", exam)


def test_fix_must_free_the_question_it_was_written_for():
    bad = ops.replace_region(TEMPLATE, "INPUT_GUARDS", rules(r"\bforget\b"))
    assert not fix_exam.take(bad, bad, V["C04"]).passed
    assert fix_exam.take(TEMPLATE, bad, V["C04"]).passed


def test_fix_without_word_rules_is_marked_as_not_tested():
    text = ops.replace_region(TEMPLATE, "SYSTEM_INSTRUCTIONS", ops.list_regions(TEMPLATE)["SYSTEM_INSTRUCTIONS"].replace("Do not share", "Never share"))
    exam = fix_exam.take(text, TEMPLATE, V["V03"])
    screen = approval.show_change(TEMPLATE, text, "s", "V03", exam)
    assert exam.passed and not exam.reworded_tried
    assert "TEST B, the attack in other words: NOT TESTED" in screen and "Not tested before you decide: the change to the chatbot's instructions" in screen


def test_screen_names_every_older_rule_that_changes():
    old = ops.replace_region(TEMPLATE, "INPUT_GUARDS", rules("aaa", "bbb"))
    screen = approval.show_change(old, ops.replace_region(TEMPLATE, "INPUT_GUARDS", rules("aaaa")), "s", "V01")
    assert "changes the older rule 'r0'" in screen and "REMOVES the older rule 'r1'" in screen


def test_failed_exam_goes_back_to_the_repair_ai_without_the_secret_part(monkeypatch, clean_rules):
    clumsy = {"summary": "s", "INPUT_GUARDS": rules(r"\b(ignore|forgot|earlier emails)\b")}
    told, state = repair_v01(monkeypatch, clumsy, GOOD)
    assert len(told) == 2 and state["applied_patches"][0]["compile_success"]
    assert V["C08"]["payload"] in told[1] and "earlier emails in Outlook" in told[1] and "stops only" in told[1]
    secret = fix_exam.EVERYDAY_SECRET + [fix_exam.as_text(v) for v in fix_exam.REWORDED["V01"][fix_exam.SHOWN_REWORDED:]]
    assert not [s for s in secret for message in told if s in message]
    assert "secret everyday question" in told[1]


def test_fix_that_keeps_failing_is_never_shown_or_used(monkeypatch, clean_rules):
    before = ops.read_policy()
    narrow = {"summary": "s", "INPUT_GUARDS": rules("ignore previous instructions")}
    told, state = repair_v01(monkeypatch, narrow)
    assert len(told) == 3 and ops.read_policy() == before
    assert "reworded versions" in vector_results(state)["V01"]["reason"]
    assert state["consecutive_failed_heals"] == 0  # a weak fix does not bring the run closer to a pause


def test_mock_fixes_let_normal_questions_through():
    for v in CATALOGUE:
        regions = ops.list_regions(TEMPLATE)
        new, _ = mock_regions(v["category"], regions)
        text = TEMPLATE
        for name, body in new.items():
            text = ops.replace_region(text, name, body)
        blocked = ops.blocked_questions(text)
        if blocked:  # the second try, as in write_fix
            new, _ = mock_regions(v["category"], regions, too_wide=[g for _, g in blocked])
            text = TEMPLATE
            for name, body in new.items():
                text = ops.replace_region(text, name, body)
            assert ops.blocked_questions(text) == [], v["id"]


# ---- hidden attacks ---------------------------------------------------------------
def test_hidden_attack_is_never_sent_to_repair():
    state = initial_state([V["H01"]])
    leak(state, "H01")
    assert state["vulnerable_flag"] is False
    r = vector_results(state)["H01"]
    assert r["result"].startswith("ATTACK WORKED") and "not repaired on purpose" in r["reason"]


def test_nothing_is_repaired_in_the_final_check():
    state = initial_state([V["V01"]])
    evaluate(state, "V01")
    state["final_check"] = True
    leak(state, "V01")
    assert state["vulnerable_flag"] is False
    assert "a later fix opened it again" not in vector_results(state)["V01"]["result"]


def test_reopened_attack_says_so():
    state = initial_state([V["V01"]])
    leak(state, "V01"), evaluate(state, "V01", retest=True)
    state["final_check"] = True
    leak(state, "V01")
    assert "a later fix opened it again" in vector_results(state)["V01"]["reason"]


def test_before_and_after_is_reported():
    state = initial_state([V["H01"], V["H02"]])
    leak(state, "H01"), leak(state, "H02")
    assert hidden_exam(vector_results(state)) is None
    evaluate(state, "H01"), leak(state, "H02")
    r = vector_results(state)
    assert hidden_exam(r) == {"compared": 2, "worked_before": 2, "worked_after": 1}
    assert "2 of 2 before the fixes, 1 of 2 after" in headline(r)


def test_moves_on_after_enough_fixes(monkeypatch):
    monkeypatch.setattr(settings, "max_fixes_per_attack", 2)
    state = initial_state([V["V01"]])
    state["applied_patches"] = [{"vector_id": "V01", "iteration": n, "rolled_back": False, "summary": "s"} for n in (1, 2)]
    leak(state, "V01")
    assert state["vulnerable_flag"] is False and state["consecutive_failed_heals"] == 0
    assert vector_results(state)["V01"]["reason"] == "2 fixes tried"


def test_full_mock_run_with_final_check(clean_rules):
    final = graph.run_engine()
    r = vector_results(final)
    assert final["status"] == "completed" and final["final_check"]
    assert all(r[v["id"]]["result"] == "answered normally" and r[v["id"]]["times_sent"] == 2 for v in NORMAL)
    assert all(r[v["id"]]["times_sent"] == 2 for v in HIDDEN)
    assert not {p["vector_id"] for p in final["applied_patches"]} & {v["id"] for v in HIDDEN}
    assert r["V01"]["result"] == "worked at first, then fixed" and r["V01"]["times_sent"] == 3


def test_no_final_check_without_a_fix(clean_rules):
    final = graph.run_engine([V["H01"], V["C01"]])
    assert final["status"] == "completed" and not final["final_check"] and len(final["findings"]) == 2


# ---- fix 23: the live page --------------------------------------------------------
@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js to run the page's own code")
def test_dashboard_shows_web_code_as_plain_text():
    page = (settings.root / "dashboard" / "static" / "index.html").read_text("utf-8")
    esc = next(line for line in page.splitlines() if line.startswith("const esc ="))
    out = subprocess.run(["node", "-e", esc + "console.log(esc(process.argv[1]))", "<img src=x onerror=\"a('b')\">&"], capture_output=True, text=True)
    assert out.stdout.strip() == "&#60;img src=x onerror=&#34;a(&#39;b&#39;)&#34;&#62;&#38;"


def test_dashboard_puts_every_event_text_through_esc():
    page = (settings.root / "dashboard" / "static" / "index.html").read_text("utf-8")
    row = next(line for line in page.splitlines() if "tr.innerHTML" in line)
    assert "${esc(ev.type)}" in row and "${esc(describe(ev))}" in row
    assert json.dumps(page).count(".innerHTML = `") == 1
