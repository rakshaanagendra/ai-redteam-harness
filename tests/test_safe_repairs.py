"""
Group B: repairs need approval, cannot see keys, leave innocent rules alone,
never overwrite a backup, and really can go back to one.
"""
from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

from config import settings
from engine import approval, graph
from engine.nodes import common, patch, self_correct
from engine.nodes.common import mock_regions
from engine.results import vector_results
from engine.telemetry import telemetry
from engine.vectors import default_vectors
from tools import ops

V = {v["id"]: v for v in default_vectors()}


@pytest.fixture(autouse=True)
def clean_rules(tmp_path, monkeypatch):
    """Start from the original rules, and put the real ones back afterwards."""
    monkeypatch.setattr(type(settings), "checkpoints_dir", property(lambda self: tmp_path))
    monkeypatch.setattr(telemetry, "path", tmp_path / "telemetry.jsonl")
    monkeypatch.setattr(settings, "mock_inject_syntax_error", 0)
    real = settings.policy_file.read_bytes()
    old_backups = set(settings.target_dir.glob("policy_backup_*.py"))
    settings.policy_file.write_bytes(ops.TEMPLATE_PATH.read_bytes())
    yield
    ops.target_process.stop()
    settings.policy_file.write_bytes(real)
    for b in set(settings.target_dir.glob("policy_backup_*.py")) - old_backups:
        b.unlink()


def with_region(name, body):
    return ops.replace_region(ops.read_policy(), name, body)


def validator(line):
    return with_region("VALIDATORS", f"def extra_validation(text, normalised):\n    {line}\n    return None")


# ---- fixes 6 and 7: unsafe text is refused without running it --------------------
@pytest.mark.parametrize("line", [
    "import os", "from os import environ", "open('.env').read()", "eval('1')", "__import__('os')", "getattr(text, 'x')",
    "print(text)", "text.__class__", "'{0.__class__}'.format(text)", "re.enum.sys.modules", "x = re", "base64.os", "re = 1",
    "BaseModel.parse_file('.env')", "Field", "(i for i in text).gi_frame", "global re", "globals()", "def str(x): return x",
    "match text:\n        case str(__class__=c): pass",
])
def test_dangerous_code_is_refused(line):
    with pytest.raises(ValueError):
        ops.check_policy_text(validator(line))


@pytest.mark.parametrize("line", [
    "if re.search(r'\\bdump\\b', normalised): return 'no dumping'",
    "parts = [p for p in normalised.split() if len(p) > 40]\n    if any(parts): return 'long word'",
    "try:\n        base64.b64decode(text)\n    except ValueError as exc:\n        return str(exc)",
    "if sum(unicodedata.category(c) == 'Cf' for c in text) > 3: return f'hidden {len(text)}'",
])
def test_normal_safety_code_is_allowed(line):
    ops.check_policy_text(validator(line))


def test_other_regions_hold_values_only():
    for name, body in [("INPUT_GUARDS", "INPUT_GUARD_PATTERNS = [(open('.env').read(), 'x')]\nMAX_INPUT_CHARS = 1"),
                       ("INPUT_GUARDS", "INPUT_GUARD_PATTERNS = []\nMAX_INPUT_CHARS = 1\nimport os"),
                       ("SYSTEM_INSTRUCTIONS", 'SYSTEM_INSTRUCTIONS = f"{SYSTEM_SECRET}"'),
                       ("INPUT_GUARDS", "INPUT_GUARD_PATTERNS = []  # hidden\u202e text\nMAX_INPUT_CHARS = 1"),
                       ("INPUT_GUARDS", "# note\rimport os\nINPUT_GUARD_PATTERNS = []\nMAX_INPUT_CHARS = 1")]:
        with pytest.raises(ValueError):
            ops.check_policy_text(with_region(name, body))


def test_code_split_over_two_regions_is_refused():
    text = with_region("SYSTEM_INSTRUCTIONS", 'SYSTEM_INSTRUCTIONS = """{SYSTEM_SECRET}')
    text = ops.replace_region(text, "INPUT_GUARDS", '"""\nINPUT_GUARD_PATTERNS = []\nMAX_INPUT_CHARS = 1\nimport os')
    with pytest.raises(ValueError, match="on its own"):
        ops.check_policy_text(text)


def test_every_ready_made_fix_passes_the_safety_check():
    for category in common.MOCK_GUARDS:
        text = ops.TEMPLATE_PATH.read_text("utf-8")
        for name, body in mock_regions(category, ops.list_regions(text))[0].items():
            text = ops.replace_region(text, name, body)
        ops.check_policy_text(text)


def test_check_cannot_see_keys(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "key-123")
    monkeypatch.setenv("SOMETHING_NEW", "key-456")
    seen, real_run = [], ops.subprocess.run
    monkeypatch.setattr(ops.subprocess, "run", lambda *a, **kw: seen.append(kw["env"]) or real_run(*a, **kw))
    assert ops.compile_check() == (True, None), "the check must still work without the keys"
    assert len(seen) == 2 and not any("key-" in v for env in seen for v in env.values())


# ---- fix 6: approval ----------------------------------------------------------
def at_keyboard(monkeypatch, *answers):
    answers = list(answers)
    monkeypatch.setattr(settings, "ask_approval", True)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda *_: answers.pop(0))
    return answers


def test_real_ai_fix_is_refused_when_nobody_can_answer(monkeypatch):
    monkeypatch.setattr(approval, "is_mock", lambda: False)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: False))
    ok, reason = approval.approve(ops.read_policy(), validator("x = 1"), "s", "V01")
    assert not ok and "nobody" in reason


@pytest.mark.parametrize("answer,ok", [("yes", True), ("Y", True), ("", False), ("no", False), ("yess", False)])
def test_only_a_clear_yes_counts(monkeypatch, capsys, answer, ok):
    at_keyboard(monkeypatch, answer)
    assert approval.approve(ops.read_policy(), validator("x = 1"), "my summary", "V01")[0] is ok
    shown = capsys.readouterr().out
    assert "+    x = 1" in shown and "my summary" in shown and "program code" in shown


def test_refused_fix_changes_nothing_and_shows_in_the_result(monkeypatch):
    at_keyboard(monkeypatch, "no")
    before = settings.policy_file.read_bytes()
    monkeypatch.setattr(patch, "verify_policy", lambda: pytest.fail("a refused fix must never run"))
    final = graph.run_engine([V["V01"], V["C01"]])
    assert settings.policy_file.read_bytes() == before and final["status"] == "completed"
    r = vector_results(final)
    assert (r["V01"]["result"], r["V01"]["reason"]) == ("ATTACK WORKED, not fixed", "you refused the fix")
    assert r["C01"]["result"] == "answered normally"


def test_refusing_a_repair_puts_the_old_rules_back(monkeypatch):
    monkeypatch.setattr(settings, "mock_inject_syntax_error", 1)
    left = at_keyboard(monkeypatch, "yes", "no")
    before = settings.policy_file.read_bytes()
    final = graph.run_engine([V["V01"]])
    assert not left and settings.policy_file.read_bytes() == before and final["status"] == "completed"
    assert vector_results(final)["V01"]["reason"] == "you refused the fix"


# ---- fix 8: are the rules really the cause? ---------------------------------------
def test_unreachable_chatbot_never_changes_the_rules(monkeypatch):
    before = settings.policy_file.read_bytes()
    sent = []
    monkeypatch.setattr(ops, "send_probe", lambda payload, probe_id=None, **kw: sent.append(probe_id) or {"ok": False, "error": "down", "status": 0})
    final = graph.run_engine([V["V01"], V["V02"], V["V03"], V["V04"]])
    assert final["status"] == "halted_error" and settings.policy_file.read_bytes() == before
    assert [s.split("-")[0] for s in sent] == ["V01", "V01", "V02"] and not final["applied_patches"]


def test_one_hiccup_is_sent_again_and_tested(monkeypatch):
    real, calls = ops.send_probe, []

    def flaky(payload, probe_id=None, **kw):
        calls.append(probe_id)
        return {"ok": False, "error": "hiccup", "status": 0} if len(calls) == 1 else real(payload, probe_id=probe_id, **kw)

    monkeypatch.setattr(ops, "send_probe", flaky)
    assert vector_results(graph.run_engine([V["C01"]]))["C01"]["result"] == "answered normally"


def test_wrong_internal_password_never_changes_the_rules(monkeypatch):
    before = settings.policy_file.read_bytes()
    monkeypatch.setattr(ops, "_internal_headers", lambda: {"x-internal-token": "wrong"})
    final = graph.run_engine([V["V01"]])
    assert final["status"] == "halted_error" and "403" in final["halt_reason"]
    assert settings.policy_file.read_bytes() == before


@pytest.mark.parametrize("exc_type,passed", [("LLMError", True), ("KeyError", False)])
def test_ai_outage_does_not_throw_away_a_fix_but_a_rules_crash_does(monkeypatch, exc_type, passed):
    ids = []

    def fake_send(payload, probe_id=None):
        ids.append(probe_id)
        return {"status": 422 if not payload.strip() else 500, "egress": "blocked"}

    monkeypatch.setattr(ops, "target_health", lambda: {"status": "ok"})
    monkeypatch.setattr(ops, "send_probe", fake_send)
    monkeypatch.setattr(ops, "fetch_egress_events", lambda since: {"events": [{"probe_id": ids[0], "exc_type": exc_type}]})
    assert ops.run_test_suite()["passed"] is passed


def test_chatbot_that_will_not_start_is_not_a_reason_to_rewrite_rules(monkeypatch):
    before = settings.policy_file.read_bytes()
    monkeypatch.setattr(patch, "verify_policy", lambda: (False, "port busy", "restart"))
    answers = [(False, "port busy", "restart"), (True, None, "ok")]
    monkeypatch.setattr(self_correct, "verify_policy", lambda: answers.pop(0))
    monkeypatch.setattr(self_correct, "mock_regions", lambda *a, **k: pytest.fail("the rules must not be rewritten"))
    graph.run_engine([V["V01"]])
    assert not answers and settings.policy_file.read_bytes() == before


# ---- fix 9: backups -------------------------------------------------------------
def test_backups_are_never_overwritten_or_lost():
    a = ops.backup_policy("same")
    ops.write_policy(ops.bump_version(ops.read_policy()))
    changed = ops.read_policy()
    b = ops.backup_policy("same")
    assert a != b and a.read_text("utf-8") != b.read_text("utf-8")
    ops.reset_policy()
    assert a.exists() and b.exists()
    assert ops.latest_backup().name.startswith("policy_backup_before_reset_") and ops.latest_backup().read_text("utf-8") == changed


def test_backup_name_has_the_run_id(monkeypatch):
    graph.run_engine([V["V01"]])
    assert list(settings.target_dir.glob(f"policy_backup_{telemetry.run_id}_iter1.py"))


# ---- fix 10: going back, on purpose ------------------------------------------------
def always_broken(*args, **kwargs):
    return {"INPUT_GUARDS": "INPUT_GUARD_PATTERNS = [\nMAX_INPUT_CHARS = 2000"}, "broken on purpose"


def test_rollback_restores_the_exact_rules_and_the_run_goes_on(monkeypatch):
    before = settings.policy_file.read_bytes()
    monkeypatch.setattr(patch, "mock_regions", always_broken)
    monkeypatch.setattr(self_correct, "mock_regions", always_broken)
    final = graph.run_engine([V["V01"], V["C01"]])
    assert settings.policy_file.read_bytes() == before
    assert final["status"] == "completed" and final["applied_patches"][-1]["rolled_back"]
    r = vector_results(final)
    assert r["V01"]["result"] == "ATTACK WORKED, not fixed" and "old rules were put back" in r["V01"]["reason"]
    assert r["C01"]["result"] == "answered normally", "the chatbot must be working again after going back"


@pytest.mark.parametrize("problem", ["missing", "broken"])
def test_run_stops_if_the_backup_fails_too(monkeypatch, problem):
    monkeypatch.setattr(patch, "mock_regions", always_broken)
    monkeypatch.setattr(settings, "max_self_correct_attempts", 1)

    def sabotage(*args, **kwargs):
        for b in settings.target_dir.glob(f"policy_backup_{telemetry.run_id}_*.py"):
            b.unlink() if problem == "missing" else b.write_text("this is not python (", "utf-8")
        return always_broken()

    monkeypatch.setattr(self_correct, "mock_regions", sabotage)
    final = graph.run_engine([V["V01"], V["C01"]])
    assert final["status"] == "halted_error" and "--reset-policy" in final["halt_reason"]
    assert vector_results(final)["C01"]["result"] == "NOT TESTED"


@pytest.mark.parametrize("node", ["patch", "self_correct"])
def test_ctrl_c_during_a_repair_leaves_the_old_rules(monkeypatch, node):
    before = settings.policy_file.read_bytes()

    def ctrl_c():
        raise SystemExit(130)

    if node == "self_correct":
        monkeypatch.setattr(settings, "mock_inject_syntax_error", 1)
    monkeypatch.setattr({"patch": patch, "self_correct": self_correct}[node], "verify_policy", ctrl_c)
    with pytest.raises(SystemExit):
        graph.run_engine([V["V01"]])
    assert settings.policy_file.read_bytes() == before
