from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def build_payload(**overrides):
    payload = {
        "ticket_id": "T-1001",
        "complaint": "My payment failed for $42 this morning.",
        "language": "en",
        "channel": "app",
        "user_type": "retail",
        "campaign_context": "",
        "transaction_history": [
            {
                "transaction_id": "TX-1",
                "amount": 42,
                "timestamp": "2026-06-26T08:30:00Z",
                "transaction_type": "payment",
                "status": "failed",
                "description": "Card payment",
            },
            {
                "transaction_id": "TX-2",
                "amount": 40,
                "timestamp": "2026-06-26T08:00:00Z",
                "transaction_type": "transfer",
                "status": "successful",
            },
        ],
    }
    payload.update(overrides)
    return payload


def test_invalid_json_returns_400() -> None:
    response = client.post("/analyze-ticket", data="{bad json")
    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid JSON body"


def test_missing_complaint_returns_422() -> None:
    payload = build_payload()
    payload.pop("complaint")
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 422


def test_payment_failed_case_selects_relevant_transaction() -> None:
    response = client.post("/analyze-ticket", json=build_payload())
    assert response.status_code == 200
    body = response.json()
    assert body["ticket_id"] == "T-1001"
    assert body["relevant_transaction_id"] == "TX-1"
    assert body["evidence_verdict"] == "consistent"
    assert body["case_type"] == "payment_failed"
    assert body["department"] == "payments_ops"
    assert body["severity"] == "high"
    assert body["human_review_required"] is False
    assert "any eligible amount will be returned through official channels" in body["customer_reply"]
    assert "We have noted that transaction TX-1" in body["customer_reply"]


def test_phishing_case_is_critical_and_flagged() -> None:
    payload = build_payload(
        complaint="Someone asked for my OTP and password in a scam call.",
        transaction_history=[],
        ticket_id="T-2002",
        language="en",
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["case_type"] == "phishing_or_social_engineering"
    assert body["severity"] == "critical"
    assert body["department"] == "fraud_risk"
    assert body["human_review_required"] is True
    assert body["relevant_transaction_id"] is None
    assert body["evidence_verdict"] == "insufficient_data"
    assert "We never ask for your PIN, OTP, or password" in body["customer_reply"]


def test_phishing_response_includes_safety_phrase_in_english() -> None:
    payload = build_payload(
        complaint="A fraudster called asking for my PIN and OTP. I hung up.",
        transaction_history=[],
        ticket_id="T-2003",
        language="en",
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["case_type"] == "phishing_or_social_engineering"
    reply = body["customer_reply"]
    assert "We never ask for your PIN, OTP, or password" in reply
    # The phrase should be a complete statement of policy, not buried in noise.
    assert "never ask" in reply.lower()


def test_phishing_response_includes_safety_phrase_in_spanish() -> None:
    payload = build_payload(
        complaint="Alguien me pidió mi OTP y contraseña en una llamada de estafa.",
        transaction_history=[],
        ticket_id="T-2004",
        language="es",
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["case_type"] == "phishing_or_social_engineering"
    assert "We never ask for your PIN, OTP, or password" in body["customer_reply"]


def test_phishing_response_includes_safety_phrase_in_hindi() -> None:
    payload = build_payload(
        complaint="किसी ने मुझसे फोन पर OTP और पासवर्ड मांगा, यह घोटाला था।",
        transaction_history=[],
        ticket_id="T-2005",
        language="hi",
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["case_type"] == "phishing_or_social_engineering"
    assert "We never ask for your PIN, OTP, or password" in body["customer_reply"]


def test_no_clear_transaction_match_returns_null() -> None:
    payload = build_payload(
        complaint="Something is wrong with my money. Please check.",
        ticket_id="T-3000",
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] is None
    assert body["evidence_verdict"] in {"insufficient_data", "inconsistent", "consistent"}


def test_ambiguous_multiple_matches_return_null() -> None:
    payload = build_payload(
        complaint="I sent 1000 yesterday but I cannot tell which transfer is the right one.",
        transaction_history=[
            {
                "transaction_id": "TX-A",
                "amount": 1000,
                "timestamp": "2026-06-25T11:00:00Z",
                "transaction_type": "transfer",
                "status": "completed",
                "counterparty": "+8801111111111",
            },
            {
                "transaction_id": "TX-B",
                "amount": 1000,
                "timestamp": "2026-06-25T11:05:00Z",
                "transaction_type": "transfer",
                "status": "completed",
                "counterparty": "+8802222222222",
            },
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] is None
    assert body["evidence_verdict"] == "insufficient_data"


def test_multiple_strong_matches_return_null_with_ambiguous_marker() -> None:
    payload = build_payload(
        complaint="I sent 500 to +8801712345678 yesterday morning, please check.",
        transaction_history=[
            {
                "transaction_id": "TX-STRONG-A",
                "amount": 500,
                "timestamp": "2026-06-25T08:00:00Z",
                "transaction_type": "transfer",
                "status": "completed",
                "counterparty": "+8801712345678",
            },
            {
                "transaction_id": "TX-STRONG-B",
                "amount": 500,
                "timestamp": "2026-06-25T09:00:00Z",
                "transaction_type": "transfer",
                "status": "completed",
                "counterparty": "+8801712345678",
            },
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] is None
    assert body["evidence_verdict"] == "insufficient_data"
    reason_codes = body.get("reason_codes") or []
    assert "multiple_strong_matches" in reason_codes
    assert "ambiguous_match" in reason_codes


# ---------------------------------------------------------------------------
# evidence_verdict branch coverage
# ---------------------------------------------------------------------------


def test_payment_failed_with_successful_status_returns_inconsistent() -> None:
    payload = build_payload(
        complaint="My payment failed for $42 this morning.",
        ticket_id="T-3001",
        transaction_history=[
            {
                "transaction_id": "TX-OK",
                "amount": 42,
                "timestamp": "2026-06-26T08:30:00Z",
                "transaction_type": "payment",
                "status": "successful",
                "description": "Card payment",
            }
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] == "TX-OK"
    assert body["evidence_verdict"] == "inconsistent"


def test_wrong_transfer_with_mismatched_recipient_returns_inconsistent() -> None:
    payload = build_payload(
        complaint="I sent 1000 to +8801911111111 by mistake yesterday.",
        ticket_id="T-3002",
        transaction_history=[
            {
                "transaction_id": "TX-WT",
                "amount": 1000,
                "timestamp": "2026-06-25T15:00:00Z",
                "transaction_type": "transfer",
                "status": "completed",
                "counterparty": "+8801922222222",
            }
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] == "TX-WT"
    assert body["evidence_verdict"] == "inconsistent"


def test_wrong_transfer_with_matching_recipient_is_consistent() -> None:
    payload = build_payload(
        complaint="I sent 1000 to +8801911111111 by mistake yesterday.",
        ticket_id="T-3003",
        transaction_history=[
            {
                "transaction_id": "TX-WT2",
                "amount": 1000,
                "timestamp": "2026-06-25T15:00:00Z",
                "transaction_type": "transfer",
                "status": "completed",
                "counterparty": "+8801911111111",
            }
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] == "TX-WT2"
    assert body["evidence_verdict"] == "consistent"


def test_refund_request_with_non_payment_transaction_is_insufficient() -> None:
    payload = build_payload(
        complaint="I want a refund for the 50 I paid.",
        ticket_id="T-3004",
        transaction_history=[
            {
                "transaction_id": "TX-REF",
                "amount": 50,
                "timestamp": "2026-06-26T08:00:00Z",
                "transaction_type": "settlement",
                "status": "completed",
                "description": "Settlement credit",
            }
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] is None
    assert body["evidence_verdict"] == "insufficient_data"


def test_duplicate_payment_with_no_pair_is_insufficient_or_inconsistent() -> None:
    payload = build_payload(
        complaint="I was deducted twice for 200 today.",
        ticket_id="T-3005",
        transaction_history=[
            {
                "transaction_id": "TX-DUP",
                "amount": 200,
                "timestamp": "2026-06-26T10:00:00Z",
                "transaction_type": "payment",
                "status": "completed",
                "description": "Card payment",
            }
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["evidence_verdict"] in {"insufficient_data", "inconsistent"}


def test_merchant_settlement_already_completed_is_inconsistent() -> None:
    payload = build_payload(
        complaint="My merchant settlement of 5000 has been delayed beyond 48 hours.",
        ticket_id="T-3006",
        transaction_history=[
            {
                "transaction_id": "TX-MS",
                "amount": 5000,
                "timestamp": "2026-06-25T08:00:00Z",
                "transaction_type": "merchant_payout",
                "status": "completed",
                "description": "Merchant settlement",
            }
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] == "TX-MS"
    assert body["evidence_verdict"] == "inconsistent"


def test_wrong_transfer_with_established_recipient_is_inconsistent() -> None:
    # SAMPLE-02 style: user has transferred to the same counterparty many times
    # before, so claiming it was a "wrong transfer" contradicts the pattern.
    payload = build_payload(
        complaint="I sent 2000 to the wrong person. Please reverse it.",
        transaction_history=[
            {
                "transaction_id": "TX-WR-1",
                "amount": 2000,
                "timestamp": "2026-04-14T11:30:00Z",
                "transaction_type": "transfer",
                "status": "successful",
                "counterparty": "+8801812345678",
            },
            {
                "transaction_id": "TX-WR-2",
                "amount": 2500,
                "timestamp": "2026-04-10T09:15:00Z",
                "transaction_type": "transfer",
                "status": "successful",
                "counterparty": "+8801812345678",
            },
            {
                "transaction_id": "TX-WR-3",
                "amount": 1500,
                "timestamp": "2026-04-05T17:45:00Z",
                "transaction_type": "transfer",
                "status": "successful",
                "counterparty": "+8801812345678",
            },
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] == "TX-WR-1"
    assert body["evidence_verdict"] == "inconsistent"
    assert body["human_review_required"] is True


def test_wrong_transfer_already_reversed_is_inconsistent() -> None:
    # Status contradiction: if the transfer was already reversed, the customer
    # has nothing left to recover, so the "wrong transfer" complaint is
    # inconsistent with reality.
    payload = build_payload(
        complaint="I sent 500 to the wrong person, please reverse it.",
        transaction_history=[
            {
                "transaction_id": "TX-RV-1",
                "amount": 500,
                "timestamp": "2026-05-01T10:00:00Z",
                "transaction_type": "transfer",
                "status": "reversed",
                "counterparty": "+8801712345678",
            }
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] == "TX-RV-1"
    assert body["evidence_verdict"] == "inconsistent"


def test_wrong_transfer_one_time_recipient_remains_consistent() -> None:
    # Sanity check: if this is the user's only transfer to that recipient,
    # the verdict should stay consistent.
    payload = build_payload(
        complaint="I sent 750 to the wrong person by accident.",
        transaction_history=[
            {
                "transaction_id": "TX-OT-1",
                "amount": 750,
                "timestamp": "2026-05-02T12:00:00Z",
                "transaction_type": "transfer",
                "status": "successful",
                "counterparty": "+8801911223344",
            }
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["evidence_verdict"] == "consistent"


def test_vague_complaint_returns_null_with_insufficient_data() -> None:
    # SAMPLE-06 style: customer says nothing specific. Must NOT guess a
    # transaction and must NOT take a stance on the evidence.
    payload = build_payload(
        complaint="Something is wrong with my money. Please check.",
        transaction_history=[
            {
                "transaction_id": "TX-VG-1",
                "amount": 3000,
                "timestamp": "2026-04-13T10:00:00Z",
                "transaction_type": "cash_in",
                "status": "completed",
            },
            {
                "transaction_id": "TX-VG-2",
                "amount": 800,
                "timestamp": "2026-04-12T15:30:00Z",
                "transaction_type": "transfer",
                "status": "completed",
            },
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] is None
    assert body["evidence_verdict"] == "insufficient_data"
    assert body["case_type"] == "other"
    assert "vague_complaint" in (body["reason_codes"] or [])
    assert body["human_review_required"] is False


def test_vague_complaint_without_time_or_amount_or_recipient() -> None:
    payload = build_payload(
        complaint="Help",
        transaction_history=[
            {
                "transaction_id": "TX-VG-3",
                "amount": 100,
                "timestamp": "2026-04-10T10:00:00Z",
                "transaction_type": "transfer",
                "status": "completed",
            }
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] is None
    assert body["evidence_verdict"] == "insufficient_data"


def test_complaint_with_only_time_hint_is_not_vague() -> None:
    # Time hint alone is enough detail; the analyzer is allowed to try.
    payload = build_payload(
        complaint="Something happened yesterday morning.",
        transaction_history=[
            {
                "transaction_id": "TX-NV-1",
                "amount": 500,
                "timestamp": "2026-04-14T09:30:00Z",
                "transaction_type": "transfer",
                "status": "completed",
            }
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    # Should NOT have hit the vague guard; either a match is found or
    # evidence is insufficient because the customer did not describe the
    # problem, but NOT because the complaint was empty.
    assert "vague_complaint" not in (body["reason_codes"] or [])


def test_complaint_with_only_amount_is_not_vague() -> None:
    payload = build_payload(
        complaint="I lost 250 from my account.",
        transaction_history=[
            {
                "transaction_id": "TX-NV-2",
                "amount": 250,
                "timestamp": "2026-04-14T11:00:00Z",
                "transaction_type": "payment",
                "status": "failed",
            }
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert "vague_complaint" not in (body["reason_codes"] or [])


def test_complaint_with_only_keyword_is_not_vague() -> None:
    # A specific case-type keyword (payment failure) is enough to avoid the
    # vague guard even without an amount or time hint.
    payload = build_payload(
        complaint="My payment failed.",
        transaction_history=[
            {
                "transaction_id": "TX-NV-3",
                "amount": 42,
                "timestamp": "2026-04-14T12:00:00Z",
                "transaction_type": "payment",
                "status": "failed",
            }
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert "vague_complaint" not in (body["reason_codes"] or [])
    assert body["evidence_verdict"] in {"consistent", "insufficient_data"}


def test_single_duplicate_candidate_returns_null() -> None:
    # Only one record in history - we cannot prove "deducted twice". Must NOT
    # guess; the system should return null and ask the customer for the
    # duplicate transaction id.
    payload = build_payload(
        complaint="I was charged twice for my $80 bill.",
        transaction_history=[
            {
                "transaction_id": "TX-SD-1",
                "amount": 80,
                "timestamp": "2026-05-10T10:00:00Z",
                "transaction_type": "payment",
                "status": "completed",
            }
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] is None
    assert body["evidence_verdict"] == "insufficient_data"
    assert "single_duplicate_candidate" in (body["reason_codes"] or [])


def test_duplicate_with_real_pair_returns_match() -> None:
    # Sanity check: with two real near-duplicate records, the analyzer SHOULD
    # pick the latest one.
    payload = build_payload(
        complaint="I was charged twice for $50 just now.",
        transaction_history=[
            {
                "transaction_id": "TX-RP-1",
                "amount": 50,
                "timestamp": "2026-05-10T10:00:00Z",
                "transaction_type": "payment",
                "status": "completed",
            },
            {
                "transaction_id": "TX-RP-2",
                "amount": 50,
                "timestamp": "2026-05-10T10:02:00Z",
                "transaction_type": "payment",
                "status": "completed",
            },
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] == "TX-RP-2"
    assert body["evidence_verdict"] == "consistent"


def test_weak_signal_alone_does_not_pick_transaction() -> None:
    # Only one weak signal (e.g. amount match only) and a competing candidate
    # nearby: the analyzer must NOT pick a winner.
    payload = build_payload(
        complaint="Something about $42.",
        transaction_history=[
            {
                "transaction_id": "TX-WS-1",
                "amount": 42,
                "timestamp": "2026-05-10T10:00:00Z",
                "transaction_type": "payment",
                "status": "completed",
            },
            {
                "transaction_id": "TX-WS-2",
                "amount": 43,
                "timestamp": "2026-05-10T11:00:00Z",
                "transaction_type": "payment",
                "status": "completed",
            },
        ],
    )
    response = client.post("/analyze-ticket", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["relevant_transaction_id"] is None
    assert body["evidence_verdict"] == "insufficient_data"
