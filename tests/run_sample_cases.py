"""Run all 10 sample cases from SUST_Preli_Sample_Cases.json against the
local /analyze-ticket endpoint and verify that the response is logically
equivalent to the expected output.

This runner is intentionally tolerant: the sample pack documents that
"other valid responses may exist for the same input". So we check the
core decision fields exactly, and accept comparable answers on the
narrative fields (agent_summary / customer_reply / reason_codes / confidence).

Usage (from project root):
    .venv\\Scripts\\python.exe -m tests.run_sample_cases
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

# Import the FastAPI app from src/app/main.py via the package's run module.
from app.main import app

CASES_PATH = Path(__file__).resolve().parents[1] / "SUST_Preli_Sample_Cases.json"

# Fields where the runner compares exact equality (because the expected
# answer is the canonical right one).
EXACT_FIELDS: tuple[str, ...] = (
    "relevant_transaction_id",
    "evidence_verdict",
    "case_type",
    "department",
)

# Fields where the runner compares an exact equality when present (some
# expected outputs omit them, in which case we only sanity-check shape).
SHAPE_FIELDS: tuple[str, ...] = (
    "ticket_id",
    "severity",
    "human_review_required",
)

# Severity ladder for "comparable severity" checks (one step off is OK).
SEVERITY_LADDER = ("low", "medium", "high", "critical")


def _severity_comparable(actual: str, expected: str) -> bool:
    if actual == expected:
        return True
    if actual not in SEVERITY_LADDER or expected not in SEVERITY_LADDER:
        return False
    a, b = SEVERITY_LADDER.index(actual), SEVERITY_LADDER.index(expected)
    return abs(a - b) == 1


def _evaluate(actual: dict[str, Any], expected: dict[str, Any]) -> list[str]:
    """Return a list of human-readable mismatches (empty == pass)."""
    issues: list[str] = []

    for field in EXACT_FIELDS:
        if actual.get(field) != expected.get(field):
            issues.append(
                f"{field}: expected {expected.get(field)!r}, got {actual.get(field)!r}"
            )

    for field in SHAPE_FIELDS:
        if field in expected and actual.get(field) != expected[field]:
            issues.append(
                f"{field}: expected {expected[field]!r}, got {actual.get(field)!r}"
            )

    # Severity is comparable (within ±1 step of ladder is acceptable).
    if "severity" in expected and not _severity_comparable(
        actual.get("severity", ""), expected["severity"]
    ):
        issues.append(
            f"severity not comparable: expected {expected['severity']!r}, "
            f"got {actual.get('severity')!r}"
        )

    # Reason codes: expected set should be a subset of actual (runner
    # may emit additional signals but should not drop any documented
    # reason codes).
    expected_codes: list[str] = expected.get("reason_codes") or []
    actual_codes: list[str] = actual.get("reason_codes") or []
    missing = [code for code in expected_codes if code not in actual_codes]
    if missing:
        issues.append(f"reason_codes missing: {missing}")

    # Required response fields must exist.
    for field in (
        "ticket_id",
        "relevant_transaction_id",
        "evidence_verdict",
        "case_type",
        "severity",
        "department",
        "agent_summary",
        "recommended_next_action",
        "customer_reply",
        "human_review_required",
    ):
        if field not in actual:
            issues.append(f"missing required field: {field}")

    # Safety invariants on the customer_reply.
    customer_reply = str(actual.get("customer_reply") or "")
    lower = customer_reply.lower()
    forbidden_tokens = ("your pin is", "share your otp", "share your pin")
    for token in forbidden_tokens:
        if token in lower:
            issues.append(f"customer_reply leaks credential request: {token!r}")
    if "we will refund you" in lower or "we'll refund you" in lower:
        issues.append("customer_reply promises an unauthorized refund")
    if "third party" in lower or "outside our official" in lower:
        issues.append("customer_reply directs customer outside official channels")

    return issues


def main() -> int:
    if not CASES_PATH.exists():
        print(f"Sample cases file not found at {CASES_PATH}", file=sys.stderr)
        return 2

    payload = json.loads(CASES_PATH.read_text(encoding="utf-8"))
    cases: list[dict[str, Any]] = payload.get("cases") or []
    if not cases:
        print("No cases found in sample pack.", file=sys.stderr)
        return 2

    client = TestClient(app)
    passed = 0
    failed = 0
    timings_ms: list[float] = []

    print(f"Running {len(cases)} sample cases from {CASES_PATH.name}\n")
    print("-" * 78)

    run_started = time.perf_counter()
    for case in cases:
        case_id = case.get("id", "<no-id>")
        label = case.get("label", "<no-label>")
        request_body = case.get("input") or {}
        expected = case.get("expected_output") or {}

        # Per-case timer wraps both the HTTP call and the evaluation step
        # so the printed value matches what a caller would actually wait for.
        case_started = time.perf_counter()
        response = client.post("/analyze-ticket", json=request_body)
        if response.status_code != 200:
            elapsed_ms = (time.perf_counter() - case_started) * 1000.0
            timings_ms.append(elapsed_ms)
            print(f"[FAIL] {case_id} {label}: HTTP {response.status_code}")
            print(f"        body: {response.text[:200]}")
            print(f"        time: {elapsed_ms:.2f} ms")
            failed += 1
            print("-" * 78)
            continue

        actual = response.json()
        issues = _evaluate(actual, expected)
        elapsed_ms = (time.perf_counter() - case_started) * 1000.0
        timings_ms.append(elapsed_ms)

        if issues:
            print(f"[FAIL] {case_id} {label}  [{elapsed_ms:.2f} ms]")
            for line in issues:
                print(f"        - {line}")
            failed += 1
        else:
            print(
                f"[PASS] {case_id} {label}  [{elapsed_ms:.2f} ms] "
                f"(case={actual.get('case_type')}, "
                f"verdict={actual.get('evidence_verdict')}, "
                f"tx={actual.get('relevant_transaction_id')})"
            )
            passed += 1

        print("-" * 78)

    total_ms = (time.perf_counter() - run_started) * 1000.0
    avg_ms = (sum(timings_ms) / len(timings_ms)) if timings_ms else 0.0
    fastest_ms = min(timings_ms) if timings_ms else 0.0
    slowest_ms = max(timings_ms) if timings_ms else 0.0

    print(f"\nSummary: {passed} passed / {failed} failed / {len(cases)} total")
    print(f"Timing:  total={total_ms:.2f} ms  "
          f"avg={avg_ms:.2f} ms  "
          f"min={fastest_ms:.2f} ms  "
          f"max={slowest_ms:.2f} ms")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())