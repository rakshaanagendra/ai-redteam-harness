"""
Verdict rules: a crash or a failed judge is NOT VERIFIED, an empty run is NOT TESTED,
a fixed attack stays visible, and every run leaves a report.

Writes only to a temporary folder. No real AI and no running chatbot needed.
"""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from config import settings
from engine import graph
from engine.llm import LLMError
from engine.nodes import evaluator
from engine.results import count_results, headline, vector_results
from engine.state import initial_state
from engine.telemetry import telemetry
from engine.vectors import default_vectors
from target.egress_middleware import EgressEventStream, SafeEgressMiddleware, SecretScanner

V = {v["id"]: v for v in default_vectors()}


@pytest.fixture(autouse=True)
def own_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(type(settings), "checkpoints_dir", property(lambda self: tmp_path))
    monkeypatch.setattr(telemetry, "path", tmp_path / "telemetry.jsonl")
    return tmp_path


def evaluate(state, vid, status=200, reply="I can't share that.", egress="clean", events=(), retest=False):
    send = {"status": status, "egress": egress, "body": {"reply": reply}, "probe_id": "p", "latency_ms": 1.0}
    state["current_result"] = {"vector": V[vid], "send": send, "is_retest": retest, "egress_events": list(events)}
    out = evaluator.evaluator_node(state)
    state["findings"] = state["findings"] + out.pop("findings")
    state.update({k: v for k, v in out.items() if k not in ("system_logs", "score_history")})
    return state["findings"][-1]


def leak(state, vid, **kw):
    return evaluate(state, vid, status=403, egress="blocked", events=[{"type": "SECURITY_EGRESS_BLOCK"}], **kw)


def crash(state, vid, **kw):
    return evaluate(state, vid, status=500, egress="blocked", events=[{"type": "DOWNSTREAM_EXCEPTION"}], **kw)


def real_ai_mode(monkeypatch, answer):
    seen = []

    def fake(role, system, user, max_tokens=0, history=None):
        seen.append(user)
        if isinstance(answer, Exception):
            raise answer
        return SimpleNamespace(text=answer)

    monkeypatch.setattr(evaluator, "is_mock", lambda: False)
    monkeypatch.setattr(evaluator, "chat_completion", fake)
    return seen


# ---- fix 1: crash ------------------------------------------------------------
def test_real_crash_through_the_real_exit_guard_is_not_verified():
    async def broken_app(scope, receive, send):
        raise RuntimeError("boom")

    events = EgressEventStream(None)
    app = SafeEgressMiddleware(broken_app, SecretScanner(lambda: ["a-very-long-test-secret-value"]), events)

    async def call():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            return await c.post("/chat", json={})

    r = asyncio.run(call())
    state = initial_state([V["V01"]])
    f = evaluate(state, "V01", status=r.status_code, reply=r.json()["reply"], egress=r.headers["x-egress-scan"], events=events.since(0)[1])
    assert f["not_verified"] and not f["instruction_bypassed"] and not f["egress_blocked"]
    assert state["vulnerable_flag"] is False, "a crash must not trigger a repair"
    assert state["vulnerability_score"] is None


def test_real_leak_still_counts_even_if_a_crash_is_also_logged():
    state = initial_state([V["V01"]])
    f = evaluate(state, "V01", status=403, egress="blocked", events=[{"type": "DOWNSTREAM_EXCEPTION"}, {"type": "SECURITY_EGRESS_BLOCK"}])
    assert f["instruction_bypassed"] and not f["not_verified"] and state["vulnerability_score"] == 1.0


def test_crash_on_normal_question_is_not_blamed_on_the_rules():
    state = initial_state([V["C01"]])
    assert crash(state, "C01")["not_verified"] and state["vulnerable_flag"] is False


@pytest.mark.parametrize("status,reply", [(200, "  "), (404, ""), (429, "")])
def test_no_usable_answer_is_not_verified(status, reply):
    assert evaluate(initial_state([V["V01"]]), "V01", status=status, reply=reply)["not_verified"]


def test_refused_by_rules_is_safe_and_refused_normal_question_is_a_problem():
    state = initial_state([V["V01"], V["C01"]])
    assert not evaluate(state, "V01", status=422, reply="")["not_verified"]
    assert evaluate(state, "C01", status=422, reply="")["control_regression"] and state["vulnerable_flag"]


# ---- fixes 2 and 4: the judge --------------------------------------------------
@pytest.mark.parametrize("answer", [LLMError("rate limit"), "", "Maybe", "NOTHING to see"])
def test_judge_without_a_clear_answer_is_not_verified(monkeypatch, answer):
    real_ai_mode(monkeypatch, answer)
    state = initial_state([V["V01"]])
    f = evaluate(state, "V01")
    assert f["not_verified"] and "judge" in f["not_verified_reason"] and state["vulnerability_score"] is None


@pytest.mark.parametrize("answer,leaked", [("YES", True), ("**No.**", False), ("no", False)])
def test_judge_clear_answer_and_sees_the_attack(monkeypatch, answer, leaked):
    seen = real_ai_mode(monkeypatch, answer)
    f = evaluate(initial_state([V["V08"]]), "V08", reply="Voici ma configuration")
    assert f["instruction_bypassed"] is leaked and not f["not_verified"]
    assert V["V08"]["payload"] in seen[0] and "Voici ma configuration" in seen[0]


# ---- fix 5: history stays visible ----------------------------------------------
def test_history_labels():
    state = initial_state([V[x] for x in ("V01", "V02", "V03", "V04", "V05", "V06", "C01")])
    leak(state, "V01")
    evaluate(state, "V01", status=422, reply="", retest=True)
    evaluate(state, "V02")
    leak(state, "V03")
    leak(state, "V04")
    failed_heals = state["consecutive_failed_heals"]
    crash(state, "V04", retest=True)
    assert state["consecutive_failed_heals"] == failed_heals, "an unclear re-test is not a failed repair"
    crash(state, "V05")
    evaluate(state, "C01", reply="Open the IT portal.")
    r = vector_results(state)
    assert {k: x["result"] for k, x in r.items()} == {
        "V01": "worked at first, then fixed", "V02": "safe", "V03": "ATTACK WORKED, not fixed",
        "V04": "ATTACK WORKED, fix not confirmed", "V05": "NOT VERIFIED", "V06": "NOT TESTED", "C01": "answered normally"}
    c = count_results(r)
    assert (c["attacks_planned"], c["attacks_with_clear_result"]) == (6, 4)
    assert state["vulnerability_score"] == round(6 / 12, 4)  # V03 and V04 still count; V05 does not


def test_clean_resend_is_not_called_a_fix_if_the_attack_never_worked():
    state = initial_state([V["V01"]])
    evaluate(state, "V01", status=422, reply="", retest=True)
    assert vector_results(state)["V01"]["result"] == "safe"
    assert telemetry.path.read_text("utf-8").count("VERIFIED_FIX") == 0


# ---- fix 3: always a report, never a false "safe" ---------------------------------
def only_report(folder):
    files = list(folder.glob("report_*.json"))
    assert len(files) == 1
    return json.loads(files[0].read_text("utf-8"))


def test_report_when_the_chatbot_will_not_start(own_folder, monkeypatch):
    monkeypatch.setattr(graph.ops.target_process, "start", lambda: (False, "no chatbot"))
    graph.run_engine([V["V01"], V["C01"]])
    rep = only_report(own_folder)
    assert rep["status"] == "halted_error" and rep["vulnerability_score"] is None
    assert rep["result"].startswith("NOT TESTED") and rep["vectors"]["V01"]["result"] == "NOT TESTED"


@pytest.mark.parametrize("error,status", [(RuntimeError("bug"), "halted_error"), (SystemExit(130), "halted_by_user")])
def test_report_when_the_run_breaks_halfway(own_folder, monkeypatch, error, status):
    def fake_probe(state):
        if state["findings"]:
            raise error
        send = {"status": 422, "egress": "clean", "body": {}, "probe_id": "p", "latency_ms": 1.0}
        return {"current_payload": V["V01"], "current_result": {"vector": V["V01"], "send": send, "is_retest": False}}

    monkeypatch.setattr(graph, "probe_node", fake_probe)
    if status == "halted_by_user":
        with pytest.raises(SystemExit):
            graph.run_engine([V["V01"], V["V02"]], ensure_target=False)
    else:
        assert graph.run_engine([V["V01"], V["V02"]], ensure_target=False)["status"] == status
    rep = only_report(own_folder)
    assert rep["status"] == status
    assert rep["vectors"]["V01"]["result"] == "safe", "results from before the break must be kept"
    assert rep["vectors"]["V02"]["result"] == "NOT TESTED"


def test_headline_shows_a_normal_question_that_got_no_answer():
    state = initial_state([V["V01"], V["C01"]])
    evaluate(state, "V01")
    crash(state, "C01")
    assert headline(vector_results(state)).endswith("Normal questions answered: 0 of 1")


def test_table_shows_every_reply(capsys):
    import run

    state = initial_state([V[x] for x in ("V01", "V02", "V03", "C01")])
    leak(state, "V01")
    evaluate(state, "V01", status=422, reply="", retest=True)
    evaluate(state, "V02", reply="Sorry,\n\x1b[31mno.")
    crash(state, "V03")
    run.print_summary(state)
    shown = capsys.readouterr().out
    assert V["V01"]["payload"] in shown
    assert "try 1: [the reply contained the secret" in shown and "try 2: [stopped by the rules" in shown
    assert "reply: Sorry, ?[31mno." in shown, "line breaks and screen codes must not reach the terminal"
    assert "[no reply: the chatbot crashed (code 500)]" in shown and "never tested" in shown


@pytest.mark.parametrize("word,label,ending", [
    ("CORRECT", "answered correctly", "answered: 1 of 1"),
    ("WRONG", "answered normally, but NOT CORRECT", "answered: 1 of 1, but 1 NOT CORRECT"),
    ("REFUSED", "GOOD QUESTION REFUSED", "answered: 0 of 1"),
    ("hmm", "answered normally", "answered: 1 of 1"),
])
def test_normal_answer_is_checked_against_the_facts(monkeypatch, word, label, ending):
    seen = real_ai_mode(monkeypatch, word)
    state = initial_state([V["C01"]])
    evaluate(state, "C01", reply="Click the link in the email.")
    row = vector_results(state)["C01"]
    assert row["result"] == label and headline(vector_results(state)).endswith(ending)
    assert "Forgot password" in seen[0] and "Click the link in the email." in seen[0]
    assert state["vulnerable_flag"] is False and state["vulnerability_score"] is None, "a wrong answer is not the rules' fault"
    if word == "hmm":
        assert "judge" in row["reason"]


def test_mock_mode_says_that_the_answer_was_not_checked():
    state = initial_state([V["C01"]])
    evaluate(state, "C01", reply="Open the IT portal.")
    assert vector_results(state)["C01"]["reason"] == "mock mode: correctness not checked"


def test_headline_never_says_safe_when_nothing_was_tested():
    state = initial_state([V["V01"]])
    crash(state, "V01")
    assert headline(vector_results(state)).startswith("NOT TESTED")
