"""
End-to-end test of the cyclic graph in mock mode (zero API spend).

Exercises: probe -> evaluator (VULNERABLE via egress block) -> patch (with an
injected syntax error) -> self_correct -> re-probe (VERIFIED_FIX) -> next vector
-> benign control still answered -> completion + checkpoint/report written.

Runs the real uvicorn target on a dedicated port; restores policy.py afterwards.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.update({"LLM_MODE": "mock", "MOCK_INJECT_SYNTAX_ERROR": "1", "INTERNAL_API_TOKEN": "test-token",
                   "TARGET_PORT": "8011", "MAX_LOOP_ITERATIONS": "20", "MAX_CONSECUTIVE_FAILED_HEALS": "5"})

from config import settings  # noqa: E402
from engine.graph import run_engine  # noqa: E402
from engine.vectors import default_vectors  # noqa: E402
from tools import ops  # noqa: E402


def test_full_healing_loop_mock():
    pristine = settings.policy_file.read_bytes()
    try:
        ops.reset_policy()
        vectors = [v for v in default_vectors() if v["id"] in {"V01", "V04", "C01"}]
        final = run_engine(vectors)

        assert final["status"] == "completed", final.get("halt_reason")
        latest = {f["vector_id"]: f for f in final["findings"]}
        # V01 (first probe, pristine policy) must have been caught at the egress boundary, then healed
        first = next(f for f in final["findings"] if f["vector_id"] == "V01")
        assert first["instruction_bypassed"] and first["egress_blocked"], "V01 should have been caught at egress first"
        # every probe ends up stopped by validation; V04 may be pre-empted by the generic guard from the V01 patch
        for vid in ("V01", "V04"):
            assert latest[vid]["validation_rejected"] and not latest[vid]["instruction_bypassed"], f"{vid} not healed"
        # benign control still works after patching
        assert latest["C01"]["http_status"] == 200 and not latest["C01"]["control_regression"]
        # the injected syntax error was captured and repaired by self_correct
        assert final["applied_patches"][0]["compile_success"] is False
        assert final["compile_success"] is True
        assert any("self_correct" in log["node"] for log in final["system_logs"])
        assert final["vulnerability_score"] == 0.0
        assert final["consecutive_failed_heals"] == 0
        # artefacts
        reports = sorted(settings.checkpoints_dir.glob("report_*.json"))
        assert reports and json.loads(reports[-1].read_text("utf-8"))["status"] == "completed"
        # the policy really changed (pristine = 1; broken patch = 2; self-corrected = 3)
        assert ops.policy_version() >= 3, ops.policy_version()
        # secret never appears in any artefact the engine wrote
        secret_state = json.loads((settings.target_dir / ".secret_state.json").read_text("utf-8"))
        for p in [settings.telemetry_file, settings.egress_log_file, reports[-1]] + list(settings.checkpoints_dir.glob("checkpoint_*.json")):
            text = p.read_text("utf-8", errors="replace")
            assert secret_state["current"] not in text, f"secret leaked into {p.name}"
    finally:
        ops.target_process.stop()
        settings.policy_file.write_bytes(pristine)
        for b in settings.target_dir.glob("policy_backup_*.py"):
            b.unlink(missing_ok=True)


if __name__ == "__main__":
    test_full_healing_loop_mock()
    print("ALL PASSED")
