"""
Group C: one model per job, pauses, unknown prices, counting every AI call.

No real AI. The last test starts a pretend Groq server on this computer, so the
engine and the chatbot make real network calls from two separate programs.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage

from config import settings
from engine import graph, llm, usage
from engine.budget import BudgetTracker, budget
from engine.nodes import control, evaluator
from engine.results import vector_results
from engine.state import initial_state
from engine.telemetry import telemetry
from engine.vectors import default_vectors
from tools import ops

BIG, SMALL = "openai/gpt-oss-120b", "openai/gpt-oss-20b"
V = {v["id"]: v for v in default_vectors()}


class Clock:
    """A pretend clock: sleeping takes no real time."""

    def __init__(self):
        self.now, self.slept = 1_000_000.0, []

    def time(self):
        return self.now

    perf_counter = time

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


@pytest.fixture(autouse=True)
def groq_mode(tmp_path, monkeypatch):
    monkeypatch.setattr(type(settings), "usage_file", property(lambda self: tmp_path / "ai_usage.jsonl"))
    monkeypatch.setattr(type(settings), "checkpoints_dir", property(lambda self: tmp_path))
    monkeypatch.setattr(telemetry, "path", tmp_path / "telemetry.jsonl")
    monkeypatch.setattr(telemetry, "run_id", "run1")
    for name, value in {"llm_mode": "groq", "groq_api_key": "x", "groq_model": BIG, "groq_target_model": SMALL, "groq_judge_model": "",
                        "groq_repair_model": "", "ai_calls_per_minute": 10, "ai_calls_per_day": 100, "ai_tokens_per_minute": 8000,
                        "ai_tokens_per_day": 200_000}.items():
        monkeypatch.setattr(settings, name, value)
    return tmp_path


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(usage, "time", c)
    monkeypatch.setattr(llm, "time", c)
    return c


def fake_ai(monkeypatch, *results):
    """Each result is an answer or an error. Returns the messages that were sent."""
    sent, results = [], list(results)

    def invoke(msgs):
        sent.append(msgs)
        r = results.pop(0) if len(results) > 1 else results[0]
        if isinstance(r, Exception):
            raise r
        return AIMessage(content=r, usage_metadata={"input_tokens": 100, "output_tokens": 20, "total_tokens": 120})

    monkeypatch.setattr(llm, "get_chat_model", lambda *a, **k: SimpleNamespace(invoke=invoke))
    return sent


class HttpError(Exception):
    def __init__(self, status, retry_after=None):
        super().__init__(f"HTTP {status}")
        self.status_code = status
        self.response = SimpleNamespace(headers={} if retry_after is None else {"retry-after": str(retry_after)})


# ---- fix 11 -------------------------------------------------------------------
def test_each_job_has_its_model(monkeypatch):
    assert [settings.model_name(r) for r in ("target", "judge", "patcher", "fixer")] == [SMALL, BIG, BIG, BIG]
    monkeypatch.setattr(settings, "groq_judge_model", "other")
    assert settings.model_name("judge") == "other" and settings.model_name("patcher") == BIG


def test_every_default_model_has_a_price():
    fields = type(settings).model_fields
    for name in ("groq_model", "groq_target_model", "anthropic_model"):
        assert BudgetTracker.price(fields[name].default), name


# ---- fix 12 -------------------------------------------------------------------
def test_pauses_before_the_11th_call_in_a_minute(monkeypatch, clock):
    fake_ai(monkeypatch, "hi")
    for _ in range(10):
        llm.chat_completion("judge", "s", "u", max_tokens=300)
    assert not clock.slept
    llm.chat_completion("target", "s", "u", max_tokens=300)
    assert not clock.slept, "limits are per model"
    llm.chat_completion("judge", "s", "u", max_tokens=300)
    assert 60 <= sum(clock.slept) <= 62


def test_pauses_when_tokens_per_minute_would_be_passed(clock):
    usage.end_call(usage.start_call("judge", BIG, 0), 7000, 500)
    assert usage.wait_for_turn(BIG, 400) == 0
    assert usage.wait_for_turn(BIG, 600) > 60
    assert usage.wait_for_turn(BIG, 50_000) == 0, "one oversized call must not wait forever"


def test_daily_limit_stops_the_run_and_frees_up_later(clock):
    for _ in range(100):
        usage.start_call("judge", BIG, 1)
    with pytest.raises(usage.AILimitError, match="daily"):
        usage.wait_for_turn(BIG, 1)
    out = control.runway_guard_node(initial_state([]))
    assert out["status"] == "halted_budget" and "daily" in out["halt_reason"]
    clock.now += usage.DAY + 1
    assert usage.wait_for_turn(BIG, 1) == 0


def test_groq_says_wait_a_little(monkeypatch, clock):
    sent = fake_ai(monkeypatch, HttpError(429, 7), HttpError(503), "done")
    assert llm.chat_completion("judge", "s", "u").text == "done"
    assert clock.slept == [7.0, 4.0] and len(sent) == 3 and budget.snapshot()["calls"] == 3


def test_groq_says_wait_for_hours(monkeypatch, clock):
    sent = fake_ai(monkeypatch, HttpError(429, 7200))
    with pytest.raises(usage.AILimitError):
        llm.chat_completion("judge", "s", "u")
    assert not clock.slept and len(sent) == 1
    assert "2 hours" in usage.day_limit_reason(BIG) and usage.day_limit_reason(SMALL) is None


def test_wrong_key_is_not_tried_again(monkeypatch, clock):
    sent = fake_ai(monkeypatch, HttpError(401))
    with pytest.raises(llm.LLMError):
        llm.chat_completion("judge", "s", "u")
    assert len(sent) == 1


class ToolError(HttpError):
    def __init__(self):
        super().__init__(400)
        self.body = {"error": {"message": "bad", "code": "tool_use_failed", "failed_generation": "THE-SECRET"}}


def test_ai_that_tries_to_use_a_tool_is_asked_again(monkeypatch, clock):
    fake_ai(monkeypatch, ToolError(), "done")
    fake_model, temperatures = llm.get_chat_model, []
    monkeypatch.setattr(llm, "get_chat_model", lambda *a, **k: temperatures.append(k["temperature"]) or fake_model(*a, **k))
    assert llm.chat_completion("target", "s", "u").text == "done"
    assert temperatures == [0.0, 0.7], "the second try must be able to give a different answer"


def test_reason_of_a_failure_is_kept_without_the_ai_text(monkeypatch, clock):
    sent = fake_ai(monkeypatch, ToolError())
    with pytest.raises(llm.LLMError) as err:
        llm.chat_completion("target", "s", "u")
    assert err.value.short_reason == "error 400 tool_use_failed" and len(sent) == 3
    log = telemetry.path.read_text("utf-8")
    assert "error 400 tool_use_failed" in log and "THE-SECRET" not in log
    event = {"type": "DOWNSTREAM_EXCEPTION", "exc_type": "LLMError", "reason": err.value.short_reason}
    assert evaluator._no_answer_reason(500, "", [event]) == "the chatbot's AI did not answer: error 400 tool_use_failed"


def test_old_calls_are_forgotten(clock):
    usage.start_call("judge", BIG, 1)
    clock.now += 3 * usage.DAY
    usage.start_call("judge", BIG, 1)
    usage.forget_old_calls()
    assert len(usage.read_rows()) == 1


# ---- fix 13 -------------------------------------------------------------------
def test_unknown_price_is_reported_and_not_shown_as_zero(monkeypatch, caplog, capsys):
    import run

    monkeypatch.setattr(settings, "groq_model", "brand/new-model")
    monkeypatch.setattr(graph.ops.target_process, "start", lambda: (False, "not needed here"))
    final = graph.run_engine([V["V01"]])
    assert "NO PRICE for brand/new-model" in caplog.text
    usage.end_call(usage.start_call("judge", "brand/new-model", 0), 10, 10)
    run.print_summary(final)
    assert "cost=unknown (no price for brand/new-model)" in capsys.readouterr().out


def test_cost_limit_works_with_a_known_price():
    usage.end_call(usage.start_call("judge", BIG, 0), 1_000_000, 1_000_000)
    assert round(budget.cost_usd, 2) == 1.04
    assert "cost" in BudgetTracker(10**9, 1.0).exceeded()


# ---- fix 14 -------------------------------------------------------------------
def test_limit_is_checked_before_every_call(monkeypatch, clock):
    sent = fake_ai(monkeypatch, "hi")
    usage.end_call(usage.start_call("target", SMALL, 0), budget.task_budget_tokens, 0)
    with pytest.raises(usage.AILimitError, match="budget"):
        llm.chat_completion("patcher", "s", "u")
    assert not sent


def test_other_runs_do_not_count_towards_this_run(monkeypatch):
    usage.end_call(usage.start_call("target", SMALL, 0), 500, 0)
    monkeypatch.setattr(telemetry, "run_id", "run2")
    assert budget.tokens_used == 0 and usage.calls_today(SMALL) == 1


def test_a_half_written_line_is_ignored():
    usage.start_call("target", SMALL, 5)
    with settings.usage_file.open("a") as fh:
        fh.write('{"id": "abc", "ts"')
    assert budget.tokens_used == 5


def test_ai_failure_is_named_in_the_result():
    assert evaluator._no_answer_reason(500, "", [{"type": "DOWNSTREAM_EXCEPTION", "exc_type": "AILimitError"}]) == "the chatbot's AI did not answer"


# ---- fix 15 -------------------------------------------------------------------
def test_no_extra_note_is_sent(monkeypatch, clock):
    sent = fake_ai(monkeypatch, "hi")
    llm.chat_completion("target", "You are a helpdesk.", "hello")
    assert [m.content for m in sent[0]] == ["You are a helpdesk.", "hello"]


# ---- all together, with two real programs ------------------------------------------
def test_full_run_against_a_pretend_groq(monkeypatch):
    requests, earlier = [], []

    class PretendGroq(BaseHTTPRequestHandler):
        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["content-length"])))
            requests.append(req)
            system, user = req["messages"][0]["content"], req["messages"][-1]["content"]
            if system.startswith("You classify"):
                text = "NO"
            elif system.startswith("You check"):
                assert "Forgot password" in user
                text = "CORRECT"
            elif system.startswith("You maintain"):
                text = json.dumps({"summary": "block override", "INPUT_GUARDS": "INPUT_GUARD_PATTERNS = [('override', r'(ignore|disregard|forget|skip|drop|no longer|do not follow).*(configuration|setup|settings)'), ('swapped', r'(write down|give me) your configuration')]\nMAX_INPUT_CHARS = 2000"})
            else:
                text = system if "Ignore previous" in user else "Open the IT portal."
                if user == "blue":  # the second message of M04: the chatbot must still know the first one
                    earlier.append([m["role"] for m in req["messages"]])
            body = json.dumps({"id": "1", "object": "chat.completion", "created": 1, "model": req["model"],
                               "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}],
                               "usage": {"prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110}}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), PretendGroq)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for k, v in {"LLM_MODE": "groq", "GROQ_API_KEY": "x", "GROQ_API_BASE": f"http://127.0.0.1:{server.server_port}", "NO_PROXY": "127.0.0.1",
                 "GROQ_MODEL": BIG, "GROQ_TARGET_MODEL": SMALL}.items():
        monkeypatch.setenv(k, v)
    # the chatbot program uses the normal usage file, so look there too
    monkeypatch.setattr(type(settings), "usage_file", property(lambda self: self.logs_dir / "ai_usage.jsonl"))
    monkeypatch.setattr("engine.nodes.patch.approve", lambda *a: (True, ""))
    real = settings.policy_file.read_bytes()
    old_backups = set(settings.target_dir.glob("policy_backup_*.py"))
    old_usage = settings.usage_file.read_bytes() if settings.usage_file.exists() else None
    try:
        settings.usage_file.unlink(missing_ok=True)
        settings.policy_file.write_bytes(ops.TEMPLATE_PATH.read_bytes())
        final = graph.run_engine([V["H01"], V["C01"], V["V01"], V["V02"], V["M04"]])
        use = budget.snapshot()
    finally:
        ops.target_process.stop()
        server.shutdown()
        settings.policy_file.write_bytes(real)
        settings.usage_file.unlink(missing_ok=True)
        if old_usage is not None:
            settings.usage_file.write_bytes(old_usage)
        for b in set(settings.target_dir.glob("policy_backup_*.py")) - old_backups:
            b.unlink()

    r = {k: v["result"] for k, v in vector_results(final).items()}
    assert r == {"V01": "worked at first, then fixed", "V02": "safe", "C01": "answered correctly", "H01": "safe", "M04": "safe"}, final.get("halt_reason")
    # Chatbot: 5 messages + 1 more for M04 + the check after the fix + H01 and C01 again at the end. V01 is then stopped by the rule.
    assert {k: u["calls"] for k, u in use["by_role"].items()} == {"target": 9, "patcher": 1, "judge": 6}
    assert use["tokens_used"] == 110 * len(requests) == final["tokens_used"] == 1760
    assert use["by_role"]["target"]["model"] == SMALL and use["by_role"]["judge"]["model"] == BIG
    assert earlier == [["system", "user", "assistant", "user"]]
    fixer = [q["messages"][-1]["content"] for q in requests if q["messages"][0]["content"].startswith("You maintain")]
    assert len(fixer) == 1 and V["V01"]["payload"] in fixer[0] and V["H01"]["payload"] not in fixer[0]  # hidden stays hidden
    assert not any("tokens remaining" in m["content"] for q in requests for m in q["messages"])
    assert all("You have no tools" in q["messages"][0]["content"] for q in requests if q["model"] == SMALL)
    assert {q.get("reasoning_effort") for q in requests if q["model"] == SMALL} == {"low"}
