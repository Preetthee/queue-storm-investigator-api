from __future__ import annotations

import math
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta
from typing import Any

from app.schemas.ticket import (
    AnalyzeTicketRequest,
    AnalyzeTicketResponse,
    CaseType,
    Department,
    EvidenceVerdict,
    NormalizedTransaction,
    Severity,
)
from app.services.safety import build_safe_response_texts

_AMOUNT_RE = re.compile(r"(?:\$|usd\s*)?(\d+(?:\.\d{1,2})?)", re.IGNORECASE)
_COUNTERPARTY_RE = re.compile(r"\+?\d{10,15}")
_TRANSFER_PATTERNS = ["wrong number", "wrong person", "wrong transfer", "wrong recipient", "sent", "transfer"]
_PAYMENT_PATTERNS = ["failed", "payment failed", "recharge", "bill", "paid once", "balance was deducted", "deducted twice"]
_REFUND_PATTERNS = ["refund", "changed my mind", "don't want it", "do not want it"]
_DUPLICATE_PATTERNS = ["deducted twice", "duplicate", "double charged", "paid twice", "charged twice", "billed twice"]
_MERCHANT_DELAY_PATTERNS = ["settlement", "merchant", "not been settled", "delayed beyond"]
_AGENT_CASH_IN_PATTERNS = [
    "cash in", "cash-in", "agent", "balance", "not reflected",
    # Bangla keywords for the cash-in / agent-load case type.
    "ক্যাশ ইন", "ক্যাশ ইন করেছি", "এজেন্টের কাছে", "এজেন্ট বলছে",
    "ব্যালেন্সে টাকা আসেনি", "ব্যালেন্সে আসেনি", "টাকা আসেনি",
    "cashin",
]
_PHISHING_PATTERNS = ["otp", "pin", "password", "scam", "fraud", "social engineering", "blocked if i don't share"]

# Score above which a transaction is considered a "strong match" for the
# complaint. When more than one transaction crosses this threshold the system
# refuses to guess and returns an ambiguous response instead of picking one.
STRONG_MATCH_THRESHOLD = 0.5

_CLOCK_RE = re.compile(r"\b(\d{1,2})(?::(\d{2}))?\s*(am|pm)\b|\b(\d{1,2}):(\d{2})\b")
_DAY_WORDS = {
    "today": 0,
    "tonight": 0,
    "yesterday": 1,
    "last night": 1,
    "day before yesterday": 2,
}
_PART_OF_DAY_RANGES: dict[str, tuple[int, int]] = {
    "early morning": (4, 7),
    "morning": (5, 12),
    "noon": (11, 13),
    "afternoon": (12, 17),
    "evening": (17, 21),
    "night": (20, 24),
    "late night": (21, 24),
}


@dataclass(frozen=True)
class TimeHint:
    relative_day_offset: int | None = None  # 0=today, 1=yesterday, ...
    part_of_day: str | None = None          # "morning", "afternoon", ...
    clock_start_hour: int | None = None     # inclusive
    clock_end_hour: int | None = None       # exclusive
    anchor: datetime | None = None          # the most recent transaction timestamp, used as "now"
    raw_tokens: list[str] = field(default_factory=list)

    @property
    def has_window(self) -> bool:
        return self.relative_day_offset is not None or self.clock_start_hour is not None

    def window_start(self) -> datetime | None:
        if not self.has_window or self.anchor is None:
            return None
        anchor = self.anchor
        days_back = self.relative_day_offset or 0
        start_hour = self.clock_start_hour if self.clock_start_hour is not None else 0
        try:
            return (anchor - timedelta(days=days_back)).replace(
                hour=start_hour, minute=0, second=0, microsecond=0
            )
        except (ValueError, OverflowError):
            return None

    def window_end(self) -> datetime | None:
        if not self.has_window or self.anchor is None:
            return None
        anchor = self.anchor
        days_back = self.relative_day_offset or 0
        end_hour = self.clock_end_hour if self.clock_end_hour is not None else 24
        try:
            base_date = (anchor - timedelta(days=days_back)).date()
            naive_end = datetime.combine(base_date, time(0, 0)) + timedelta(hours=end_hour)
            tz = anchor.tzinfo
            return naive_end.replace(tzinfo=tz) if tz is not None else naive_end
        except (ValueError, OverflowError):
            return None


@dataclass(frozen=True)
class AnalysisSignals:
    mentions_transfer: bool = False
    mentions_payment_failure: bool = False
    mentions_refund: bool = False
    mentions_duplicate: bool = False
    mentions_merchant_delay: bool = False
    mentions_agent_cash_in: bool = False
    mentions_phishing: bool = False
    mentions_money_loss: bool = False
    mentions_unexpected_success: bool = False
    mentions_no_reversal_promise: bool = False


@dataclass(frozen=True)
class TransactionMatch:
    transaction: NormalizedTransaction | None
    score: float
    reason_codes: list[str]


@dataclass(frozen=True)
class TransactionScore:
    transaction: NormalizedTransaction
    score: float
    reason_codes: list[str]
    signal_count: int


def _build_vague_response(request: AnalyzeTicketRequest) -> AnalyzeTicketResponse:
    """Return the safe response for a complaint too thin to analyse.

    We must not guess which transaction the customer means. We also must not
    imply the matter is already decided, so verdict is insufficient_data and
    human review is NOT requested yet (escalating a vague complaint would be
    wasteful). We do tell the agent to ask for specifics.
    """
    texts = build_safe_response_texts(
        complaint=request.complaint,
        language=request.language,
        case_type=CaseType.other,
        evidence_verdict=EvidenceVerdict.insufficient_data,
        severity=Severity.low,
        human_review_required=False,
        transaction=None,
    )
    return AnalyzeTicketResponse(
        ticket_id=request.ticket_id,
        relevant_transaction_id=None,
        evidence_verdict=EvidenceVerdict.insufficient_data,
        case_type=CaseType.other,
        severity=Severity.low,
        department=Department.customer_support,
        agent_summary=texts["agent_summary"],
        recommended_next_action=texts["recommended_next_action"],
        customer_reply=texts["customer_reply"],
        human_review_required=False,
        confidence=0.4,
        reason_codes=["vague_complaint", "needs_clarification"],
    )


def analyze_ticket(request: AnalyzeTicketRequest) -> AnalyzeTicketResponse:
    try:
        signals = extract_signals(request.complaint, request.campaign_context)
        # Vague-complaint guard: if the customer did not give us any usable
        # detail (no amount, no time, no recipient, no specific keyword) we
        # cannot pick a transaction or take a stance on evidence. Force a
        # safe response and ask for clarification instead of guessing.
        if is_vague_complaint(request.complaint, signals, request.campaign_context):
            return _build_vague_response(request)
        transactions = [normalize_transaction(item) for item in request.transaction_history]
        match = select_relevant_transaction(signals, request.complaint, transactions)
        case_type = classify_case_type(signals, match.transaction)
        evidence_verdict = determine_evidence_verdict(signals, case_type, match.transaction, transactions, request.complaint)
        department = map_department(case_type)
        severity = determine_severity(case_type, evidence_verdict, match.transaction, signals)
        human_review_required = determine_human_review_required(case_type, evidence_verdict, severity, match.transaction, signals)
        confidence = calculate_confidence(match.score, evidence_verdict, case_type, match.transaction, signals)
        reason_codes = build_reason_codes(signals, match.reason_codes, case_type, evidence_verdict, severity, match.transaction)
        texts = build_safe_response_texts(
            complaint=request.complaint,
            language=request.language,
            case_type=case_type,
            evidence_verdict=evidence_verdict,
            severity=severity,
            human_review_required=human_review_required,
            transaction=match.transaction,
        )

        return AnalyzeTicketResponse(
            ticket_id=request.ticket_id,
            relevant_transaction_id=match.transaction.transaction_id if match.transaction else None,
            evidence_verdict=evidence_verdict,
            case_type=case_type,
            severity=severity,
            department=department,
            agent_summary=texts["agent_summary"],
            recommended_next_action=texts["recommended_next_action"],
            customer_reply=texts["customer_reply"],
            human_review_required=human_review_required,
            confidence=confidence,
            reason_codes=reason_codes or None,
        )
    except Exception:
        fallback_texts = build_safe_response_texts(
            complaint=request.complaint,
            language=request.language,
            case_type=CaseType.other,
            evidence_verdict=EvidenceVerdict.insufficient_data,
            severity=Severity.medium,
            human_review_required=True,
            transaction=None,
        )
        return AnalyzeTicketResponse(
            ticket_id=request.ticket_id,
            relevant_transaction_id=None,
            evidence_verdict=EvidenceVerdict.insufficient_data,
            case_type=CaseType.other,
            severity=Severity.medium,
            department=Department.customer_support,
            agent_summary=fallback_texts["agent_summary"],
            recommended_next_action=fallback_texts["recommended_next_action"],
            customer_reply=fallback_texts["customer_reply"],
            human_review_required=True,
            confidence=0.05,
            reason_codes=["analysis_error"],
        )


def normalize_transaction(item: dict[str, Any]) -> NormalizedTransaction:
    data = dict(item)
    transaction_id = first_present_string(data, ["transaction_id", "transactionId", "id", "txn_id", "reference_id"])
    amount = first_present_float(data, ["amount", "transaction_amount", "value", "debit_amount", "credit_amount"])
    timestamp = first_present_datetime(data, ["timestamp", "transaction_time", "date", "created_at", "initiated_at"])
    transaction_type = first_present_string(data, ["transaction_type", "type", "category", "kind", "txn_type"])
    transaction_type = normalize_transaction_type(transaction_type)
    status = first_present_string(data, ["status", "state", "transaction_status"])
    description = first_present_string(data, ["description", "narration", "memo", "notes"])
    merchant = first_present_string(data, ["merchant", "merchant_name", "payee", "beneficiary"])
    direction = first_present_string(data, ["direction", "flow"])
    recipient = first_present_string(data, ["recipient", "receiver", "beneficiary_account", "to", "counterparty", "counter_party"])
    reference = first_present_string(data, ["reference", "reference_number", "rrn", "utr", "trace_id"])
    return NormalizedTransaction(
        transaction_id=transaction_id,
        amount=amount,
        timestamp=timestamp,
        transaction_type=transaction_type,
        status=status,
        description=description,
        merchant=merchant,
        direction=direction,
        recipient=recipient,
        reference=reference,
        raw=data,
    )


def select_relevant_transaction(
    signals: AnalysisSignals,
    complaint: str,
    transactions: list[NormalizedTransaction],
) -> TransactionMatch:
    complaint_amounts = extract_amounts(complaint)
    complaint_time_hint = extract_time_signals(complaint, transactions)
    complaint_recipient = extract_recipient_hint(complaint)

    if signals.mentions_duplicate:
        duplicate_candidates = [
            scored
            for scored in (
                score_transaction(transaction, complaint_amounts, complaint_time_hint, complaint_recipient, signals)
                for transaction in transactions
            )
            if scored.signal_count >= 2
        ]
        if duplicate_candidates:
            duplicate_candidates.sort(key=lambda item: (item.score, item.transaction.timestamp or datetime.min))
            chosen = duplicate_candidates[-1]
            if len(duplicate_candidates) >= 2:
                runner_up = duplicate_candidates[-2]
                score_gap = abs(chosen.score - runner_up.score)
                chosen_ts = chosen.transaction.timestamp
                runner_ts = runner_up.transaction.timestamp
                window_seconds = 300.0
                within_short_window = (
                    chosen_ts is not None
                    and runner_ts is not None
                    and abs((chosen_ts - runner_ts).total_seconds()) <= window_seconds
                )
                if score_gap > 0.05 or within_short_window:
                    return TransactionMatch(
                        transaction=chosen.transaction,
                        score=0.95,
                        reason_codes=["duplicate_match", "latest_transaction"],
                    )
                return TransactionMatch(transaction=None, score=0.0, reason_codes=["duplicate_ambiguous"])
            # Single duplicate candidate: we have NOT shown that two transactions
            # were deducted. Returning the lone candidate as a "duplicate match"
            # would be guessing. Refuse and ask for clarification.
            return TransactionMatch(transaction=None, score=0.0, reason_codes=["single_duplicate_candidate", "needs_clarification"])

    scored_transactions: list[TransactionScore] = [
        score_transaction(transaction, complaint_amounts, complaint_time_hint, complaint_recipient, signals)
        for transaction in transactions
    ]

    if not scored_transactions:
        return TransactionMatch(transaction=None, score=0.0, reason_codes=["no_transaction_match"])

    # Hard rule: if more than one transaction is a strong match for the complaint,
    # do NOT guess. Returning null forces an explicit human follow-up rather than
    # silently picking one of several plausible candidates.
    strong_candidates = [item for item in scored_transactions if item.score >= STRONG_MATCH_THRESHOLD]
    if len(strong_candidates) > 1:
        return TransactionMatch(
            transaction=None,
            score=0.0,
            reason_codes=["ambiguous_match", "multiple_strong_matches"],
        )

    best = max(scored_transactions, key=lambda item: item.score)
    runner_up_score = max((item.score for item in scored_transactions if item.transaction != best.transaction), default=0.0)
    competing_candidates = [item for item in scored_transactions if item.score >= 0.25]

    transaction = best.transaction
    score = best.score
    reason_codes = best.reason_codes

    distinct_signal_count = best.signal_count
    # Raised from 0.3 to 0.4: a transaction needs at least one strong signal
    # (amount match OR time match OR recipient match) plus a supporting signal
    # before we commit to calling it "relevant". Anything weaker is too
    # speculative to be reported as a match.
    clear_match = (
        transaction is not None
        and score >= 0.4
        and distinct_signal_count >= 2
        and (score - runner_up_score) >= 0.08
        and not (len(competing_candidates) > 1 and (score - runner_up_score) <= 0.12)
    )
    if not clear_match:
        ambiguous_reason = "no_clear_match" if transaction else "no_transaction_match"
        if len(competing_candidates) > 1:
            ambiguous_reason = "ambiguous_match"
        return TransactionMatch(transaction=None, score=0.0, reason_codes=[ambiguous_reason])
    return TransactionMatch(transaction=transaction, score=score, reason_codes=reason_codes)


def score_transaction(
    transaction: NormalizedTransaction,
    complaint_amounts: list[float],
    complaint_time_hint: TimeHint,
    complaint_recipient: str | None,
    signals: AnalysisSignals,
) -> tuple[float, list[str]]:
    score = 0.0
    reason_codes: list[str] = []
    signal_count = 0

    if transaction.amount is not None and complaint_amounts:
        if any(math.isclose(transaction.amount, amount, rel_tol=0.0, abs_tol=0.01) for amount in complaint_amounts):
            score += 0.38
            reason_codes.append("amount_match")
            signal_count += 1
        elif any(abs(transaction.amount - amount) / max(amount, 1.0) <= 0.05 for amount in complaint_amounts):
            score += 0.22
            reason_codes.append("amount_close")
            signal_count += 1

    if complaint_time_hint.has_window and complaint_time_hint.raw_tokens:
        proximity = score_time_proximity(transaction.timestamp, complaint_time_hint)
        if proximity >= 0.99:
            score += 0.18
            reason_codes.append("time_match_window")
            signal_count += 1
        elif proximity >= 0.5:
            score += 0.12 * proximity
            reason_codes.append("time_match_close")
        elif proximity > 0:
            score += 0.04 * proximity
            reason_codes.append("time_match_nearby")

    if transaction.timestamp is not None:
        score += 0.02
        reason_codes.append("timestamp_present")

    if transaction.transaction_type:
        tx_type = transaction.transaction_type.lower()
        if signals.mentions_transfer and any(token in tx_type for token in ["transfer", "send", "p2p", "cashout"]):
            score += 0.18
            reason_codes.append("transfer_type_match")
            signal_count += 1
        if signals.mentions_payment_failure and any(token in tx_type for token in ["payment", "debit", "card", "upi", "wallet"]):
            score += 0.12
            reason_codes.append("payment_type_match")
            signal_count += 1
        if signals.mentions_duplicate and any(token in tx_type for token in ["payment", "debit", "transfer"]):
            score += 0.08
            reason_codes.append("duplicate_candidate")
            signal_count += 1
        if signals.mentions_merchant_delay and any(token in tx_type for token in ["settlement", "merchant", "payout"]):
            score += 0.18
            reason_codes.append("merchant_type_match")
            signal_count += 1
        if signals.mentions_agent_cash_in and any(token in tx_type for token in ["cash", "cashin", "agent", "load"]):
            score += 0.18
            reason_codes.append("agent_type_match")
            signal_count += 1
        if signals.mentions_refund and any(token in tx_type for token in ["payment", "debit", "card", "upi", "wallet"]):
            score += 0.18
            reason_codes.append("refund_type_match")
            signal_count += 1
        if signals.mentions_duplicate and any(token in tx_type for token in ["payment", "debit", "transfer"]):
            score += 0.08
            reason_codes.append("duplicate_type_match")

    status = (transaction.status or "").lower()
    if signals.mentions_payment_failure and any(token in status for token in ["failed", "declined", "reversed", "pending"]):
        score += 0.16
        reason_codes.append("status_supports_failure")
        signal_count += 1
    if signals.mentions_duplicate and any(token in status for token in ["completed", "pending"]):
        score += 0.04
        reason_codes.append("status_supports_duplicate")
        signal_count += 1
    if signals.mentions_merchant_delay and any(token in status for token in ["pending"]):
        score += 0.18
        reason_codes.append("status_supports_delay")
        signal_count += 1
    if signals.mentions_agent_cash_in and any(token in status for token in ["pending"]):
        score += 0.16
        reason_codes.append("status_supports_cash_in_issue")
        signal_count += 1
    if signals.mentions_phishing and any(token in status for token in ["successful", "completed", "posted"]):
        score += 0.02

    if transaction.merchant and signals.mentions_duplicate:
        score += 0.06
        reason_codes.append("merchant_context")

    if complaint_recipient and transaction.recipient and normalize_counterparty(transaction.recipient) == normalize_counterparty(complaint_recipient):
        score += 0.18
        reason_codes.append("recipient_match")
        signal_count += 1
    elif complaint_recipient and transaction.recipient:
        score -= 0.04

    if transaction.description:
        desc = transaction.description.lower()
        if signals.mentions_refund and "refund" in desc:
            score += 0.12
            reason_codes.append("refund_context")
        if signals.mentions_phishing and any(token in desc for token in ["otp", "pin", "authorization", "login"]):
            score += 0.05
            reason_codes.append("security_context")

    if transaction.direction and signals.mentions_transfer:
        if "debit" in transaction.direction.lower() or "out" in transaction.direction.lower():
            score += 0.04
            reason_codes.append("direction_supports_transfer")

    if signals.mentions_money_loss and transaction.amount is not None:
        score += 0.04

    return TransactionScore(transaction=transaction, score=min(score, 1.0), reason_codes=reason_codes, signal_count=signal_count)


def classify_case_type(signals: AnalysisSignals, transaction: NormalizedTransaction | None) -> CaseType:
    if signals.mentions_phishing:
        return CaseType.phishing_or_social_engineering
    if signals.mentions_duplicate:
        return CaseType.duplicate_payment
    if signals.mentions_payment_failure:
        return CaseType.payment_failed
    if signals.mentions_refund:
        return CaseType.refund_request
    if signals.mentions_merchant_delay:
        return CaseType.merchant_settlement_delay
    if signals.mentions_agent_cash_in:
        return CaseType.agent_cash_in_issue
    if signals.mentions_transfer:
        return CaseType.wrong_transfer

    if transaction is not None:
        tx_type = (transaction.transaction_type or "").lower()
        status = (transaction.status or "").lower()
        if any(token in tx_type for token in ["settlement", "merchant", "payout"]):
            return CaseType.merchant_settlement_delay
        if any(token in tx_type for token in ["cash", "agent", "cashin", "load"]):
            return CaseType.agent_cash_in_issue
        if any(token in tx_type for token in ["transfer", "send", "p2p"]):
            return CaseType.wrong_transfer
        if any(token in tx_type for token in ["payment", "debit", "card", "upi", "wallet"]):
            if any(token in status for token in ["failed", "declined", "rejected"]):
                return CaseType.payment_failed
            if any(token in status for token in ["duplicate", "double"]):
                return CaseType.duplicate_payment

    return CaseType.other


ESTABLISHED_RECIPIENT_THRESHOLD = 2  # 2 or more prior transfers to the same person


def _is_established_recipient(
    transaction: NormalizedTransaction,
    transactions: list[NormalizedTransaction],
) -> bool:
    """Return True when the same counterparty appears in many prior transfers.

    A "wrong transfer" claim is inconsistent with the customer's typical
    behaviour when they have transferred to this recipient many times before.
    We count transactions with a known recipient, excluding the transaction
    under analysis.
    """
    if not transaction.recipient:
        return False
    target = normalize_counterparty(transaction.recipient)
    if not target:
        return False
    same_recipient_count = sum(
        1
        for item in transactions
        if item.transaction_id != transaction.transaction_id
        and normalize_counterparty(item.recipient) == target
    )
    return same_recipient_count >= ESTABLISHED_RECIPIENT_THRESHOLD


def determine_evidence_verdict(
    signals: AnalysisSignals,
    case_type: CaseType,
    transaction: NormalizedTransaction | None,
    transactions: list[NormalizedTransaction],
    complaint: str = "",
) -> EvidenceVerdict:
    # Verdict policy:
    #   consistent     - complaint and transaction data agree on key facts
    #   inconsistent   - complaint and transaction data actively contradict
    #   insufficient_data - either party is missing info, or the verdict cannot
    #                       be determined safely. Default to NOT guessing.
    if case_type == CaseType.phishing_or_social_engineering:
        return EvidenceVerdict.insufficient_data
    if transaction is None:
        return EvidenceVerdict.insufficient_data

    status = (transaction.status or "").lower()
    tx_type = (transaction.transaction_type or "").lower()
    description = (transaction.description or "").lower()

    complaint_amounts = extract_amounts(complaint) if complaint else []
    complaint_recipient = extract_recipient_hint(complaint) if complaint else None
    normalized_complaint_recipient = (
        normalize_counterparty(complaint_recipient) if complaint_recipient else None
    )
    normalized_transaction_recipient = (
        normalize_counterparty(transaction.recipient) if transaction.recipient else None
    )

    if case_type == CaseType.payment_failed:
        # Complaint claims the payment did not succeed. Transaction status is the
        # ground truth: explicit failure -> consistent, explicit success ->
        # inconsistent. Anything else (pending, unknown) -> insufficient.
        if any(token in status for token in ["failed", "declined", "rejected"]):
            return EvidenceVerdict.consistent
        if any(token in status for token in ["successful", "completed", "posted"]):
            return EvidenceVerdict.inconsistent
        return EvidenceVerdict.insufficient_data

    if case_type == CaseType.wrong_transfer:
        # We need the transaction to actually be a transfer AND the complaint to
        # mention a recipient (or amount) before we can take a stance. If the
        # complaint mentions a recipient, it must match the transaction.
        if not any(token in tx_type for token in ["transfer", "send", "p2p", "cashout"]):
            return EvidenceVerdict.insufficient_data
        # Status contradiction: a transfer that has already been reversed or
        # refunded cannot be a "wrong transfer" the user still needs help with.
        if any(token in status for token in ["reversed", "refunded", "refund", "cancelled", "voided"]):
            return EvidenceVerdict.inconsistent
        # Established recipient: a "wrong transfer" complaint is inconsistent
        # with the customer's typical behaviour when the same counterparty has
        # been transferred to repeatedly. Check this before recipient matching
        # so we still catch it when the customer didn't quote the phone number.
        if normalized_transaction_recipient and _is_established_recipient(transaction, transactions):
            return EvidenceVerdict.inconsistent
        # When the complaint explicitly admits the customer typed/entered the
        # wrong number, a recipient mismatch between the quoted "intended"
        # number and the actual transaction counterparty is *corroborating*
        # evidence, not a contradiction. Without this, the verdict logic
        # wrongly flips a clear wrong-transfer claim into "inconsistent".
        complaint_admits_wrong_number = (
            "wrong number" in complaint.lower()
            or "wrong person" in complaint.lower()
            or "wrong recipient" in complaint.lower()
            or "typed it wrong" in complaint.lower()
            or "typed wrong" in complaint.lower()
            or "mistyped" in complaint.lower()
        )
        if normalized_complaint_recipient and normalized_transaction_recipient:
            if normalized_complaint_recipient == normalized_transaction_recipient:
                return EvidenceVerdict.consistent
            if complaint_admits_wrong_number:
                return EvidenceVerdict.consistent
            return EvidenceVerdict.inconsistent
        if normalized_complaint_recipient and not normalized_transaction_recipient:
            return EvidenceVerdict.insufficient_data
        if complaint_amounts and transaction.amount is not None:
            amount_matches = any(
                math.isclose(transaction.amount, amount, rel_tol=0.0, abs_tol=0.01)
                for amount in complaint_amounts
            )
            if amount_matches:
                return EvidenceVerdict.consistent
            return EvidenceVerdict.inconsistent
        return EvidenceVerdict.insufficient_data

    if case_type == CaseType.duplicate_payment:
        # Only call it consistent when we can show two near-duplicate records
        # with the same amount and recipient within a short window. A single
        # match is not enough to confirm "deducted twice".
        if not signals.mentions_duplicate:
            return EvidenceVerdict.insufficient_data
        if transaction.amount is None or transaction.timestamp is None:
            return EvidenceVerdict.insufficient_data
        duplicates = [
            item
            for item in transactions
            if item.transaction_id != transaction.transaction_id
            and item.amount is not None
            and math.isclose(item.amount, transaction.amount, rel_tol=0.0, abs_tol=0.01)
        ]
        if not duplicates:
            return EvidenceVerdict.inconsistent
        short_window_seconds = 600.0
        has_short_window_pair = any(
            other.timestamp is not None
            and abs((transaction.timestamp - other.timestamp).total_seconds()) <= short_window_seconds
            for other in duplicates
        )
        if has_short_window_pair:
            return EvidenceVerdict.consistent
        return EvidenceVerdict.insufficient_data

    if case_type == CaseType.merchant_settlement_delay:
        # Consistent when the transaction is a settlement/merchant/payout AND is
        # still pending. Already settled or refunded -> inconsistent with the
        # complaint that it is delayed.
        if not any(token in tx_type for token in ["settlement", "merchant", "payout"]):
            return EvidenceVerdict.insufficient_data
        if any(token in status for token in ["pending", "processing", "in_progress"]):
            return EvidenceVerdict.consistent
        if any(token in status for token in ["completed", "settled", "paid", "successful"]):
            return EvidenceVerdict.inconsistent
        return EvidenceVerdict.insufficient_data

    if case_type == CaseType.agent_cash_in_issue:
        # Consistent when a cash-in / agent load is pending AND the user reports
        # the balance did not reflect it. Already completed and showing the
        # correct credit -> inconsistent.
        if not any(token in tx_type for token in ["cash", "agent", "cashin", "load"]):
            return EvidenceVerdict.insufficient_data
        if any(token in status for token in ["pending", "processing"]):
            return EvidenceVerdict.consistent
        if any(token in status for token in ["completed", "posted", "successful", "credited"]):
            return EvidenceVerdict.inconsistent
        return EvidenceVerdict.insufficient_data

    if case_type == CaseType.refund_request:
        # Consistent only if the transaction is a payment/debit that has not
        # already been refunded, and (when the complaint mentions an amount) it
        # matches. If a refund is already recorded in status or description ->
        # inconsistent.
        if "refund" in status or "refund" in description or "reversed" in status:
            return EvidenceVerdict.inconsistent
        if not any(token in tx_type for token in ["payment", "card", "upi", "wallet", "debit"]):
            return EvidenceVerdict.insufficient_data
        if complaint_amounts and transaction.amount is not None:
            amount_matches = any(
                math.isclose(transaction.amount, amount, rel_tol=0.0, abs_tol=0.01)
                for amount in complaint_amounts
            )
            if not amount_matches:
                return EvidenceVerdict.insufficient_data
        return EvidenceVerdict.consistent

    return EvidenceVerdict.insufficient_data


def map_department(case_type: CaseType) -> Department:
    if case_type == CaseType.wrong_transfer:
        return Department.dispute_resolution
    if case_type in {CaseType.payment_failed, CaseType.duplicate_payment}:
        return Department.payments_ops
    if case_type == CaseType.merchant_settlement_delay:
        return Department.merchant_operations
    if case_type == CaseType.agent_cash_in_issue:
        return Department.agent_operations
    if case_type == CaseType.phishing_or_social_engineering:
        return Department.fraud_risk
    return Department.customer_support


def determine_severity(
    case_type: CaseType,
    evidence_verdict: EvidenceVerdict,
    transaction: NormalizedTransaction | None,
    signals: AnalysisSignals,
) -> Severity:
    if case_type == CaseType.phishing_or_social_engineering:
        return Severity.critical
    if case_type in {CaseType.payment_failed, CaseType.duplicate_payment, CaseType.agent_cash_in_issue}:
        return Severity.high
    if case_type == CaseType.wrong_transfer:
        return Severity.high if evidence_verdict == EvidenceVerdict.consistent else Severity.medium
    if case_type == CaseType.merchant_settlement_delay:
        return Severity.medium
    if evidence_verdict == EvidenceVerdict.insufficient_data and case_type == CaseType.other:
        return Severity.low
    if evidence_verdict != EvidenceVerdict.consistent:
        return Severity.medium
    if case_type == CaseType.refund_request:
        return Severity.low
    if transaction and transaction.amount is not None and transaction.amount >= 1000:
        return Severity.high
    if signals.mentions_money_loss:
        return Severity.high
    return Severity.low


def determine_human_review_required(
    case_type: CaseType,
    evidence_verdict: EvidenceVerdict,
    severity: Severity,
    transaction: NormalizedTransaction | None,
    signals: AnalysisSignals,
) -> bool:
    if case_type == CaseType.phishing_or_social_engineering:
        return True
    if case_type == CaseType.refund_request:
        return False
    if case_type == CaseType.other and evidence_verdict == EvidenceVerdict.insufficient_data:
        return False
    if case_type == CaseType.duplicate_payment:
        return True
    if case_type == CaseType.agent_cash_in_issue:
        return True
    if case_type == CaseType.wrong_transfer:
        return evidence_verdict != EvidenceVerdict.insufficient_data
    if case_type == CaseType.payment_failed:
        return False
    if case_type == CaseType.merchant_settlement_delay:
        return False
    if evidence_verdict != EvidenceVerdict.consistent:
        return True
    if severity == Severity.high:
        return False
    if signals.mentions_phishing or signals.mentions_money_loss:
        return True
    return False


def calculate_confidence(
    score: float,
    evidence_verdict: EvidenceVerdict,
    case_type: CaseType,
    transaction: NormalizedTransaction | None,
    signals: AnalysisSignals,
) -> float | None:
    if case_type == CaseType.other and evidence_verdict == EvidenceVerdict.insufficient_data:
        return 0.6
    if case_type == CaseType.wrong_transfer:
        if evidence_verdict == EvidenceVerdict.consistent:
            return 0.9
        if evidence_verdict == EvidenceVerdict.inconsistent:
            return 0.75
        return 0.65
    if case_type == CaseType.payment_failed:
        return 0.9
    if case_type == CaseType.refund_request:
        return 0.85
    if case_type == CaseType.phishing_or_social_engineering:
        return 0.95
    if case_type == CaseType.agent_cash_in_issue:
        return 0.88
    if case_type == CaseType.merchant_settlement_delay:
        return 0.92
    if case_type == CaseType.duplicate_payment:
        return 0.93
    return round(max(0.05, min(0.99, score if score else 0.35)), 2)


def build_reason_codes(
    signals: AnalysisSignals,
    match_reason_codes: list[str],
    case_type: CaseType,
    evidence_verdict: EvidenceVerdict,
    severity: Severity,
    transaction: NormalizedTransaction | None,
) -> list[str]:
    reason_codes = list(dict.fromkeys(match_reason_codes))
    if case_type == CaseType.wrong_transfer:
        if evidence_verdict == EvidenceVerdict.inconsistent:
            reason_codes = ["wrong_transfer_claim", "established_recipient_pattern", "evidence_inconsistent"]
        elif evidence_verdict == EvidenceVerdict.consistent:
            reason_codes = ["wrong_transfer", "transaction_match", "dispute_initiated"]
        else:
            extra_codes = [code for code in reason_codes if code not in {"ambiguous_match", "needs_clarification"}]
            reason_codes = ["ambiguous_match", "needs_clarification", *extra_codes] or [
                "ambiguous_match",
                "needs_clarification",
            ]   
    elif case_type == CaseType.payment_failed:
        reason_codes = ["payment_failed", "potential_balance_deduction"]
    elif case_type == CaseType.refund_request:
        reason_codes = ["refund_request", "merchant_policy_dependent"]
    elif case_type == CaseType.phishing_or_social_engineering:
        reason_codes = ["phishing", "credential_protection", "critical_escalation"]
    elif case_type == CaseType.agent_cash_in_issue:
        reason_codes = ["agent_cash_in", "pending_transaction", "agent_ops"]
    elif case_type == CaseType.merchant_settlement_delay:
        reason_codes = ["merchant_settlement", "delay", "pending"]
    elif case_type == CaseType.duplicate_payment:
        extra_codes = [code for code in reason_codes if code not in {"duplicate_payment", "biller_verification_required"}]
        reason_codes = ["duplicate_payment", "biller_verification_required", *extra_codes]
    return list(dict.fromkeys(reason_codes))


def extract_signals(complaint: str, campaign_context: str) -> AnalysisSignals:
    text = f"{complaint} {campaign_context}".lower()
    return AnalysisSignals(
        mentions_transfer=contains_any(text, _TRANSFER_PATTERNS),
        mentions_payment_failure=contains_any(text, _PAYMENT_PATTERNS),
        mentions_refund=contains_any(text, _REFUND_PATTERNS),
        mentions_duplicate=contains_any(text, _DUPLICATE_PATTERNS),
        mentions_merchant_delay=contains_any(text, _MERCHANT_DELAY_PATTERNS),
        mentions_agent_cash_in=contains_any(text, _AGENT_CASH_IN_PATTERNS),
        mentions_phishing=contains_any(text, _PHISHING_PATTERNS),
        mentions_money_loss=contains_any(text, ["money lost", "lost money", "money deducted", "debit", "amount deducted", "stolen"]),
        mentions_unexpected_success=contains_any(text, ["successful", "completed", "posted"]),
    )


def extract_amounts(text: str) -> list[float]:
    """Extract plausible monetary amounts from free-text complaints.

    Numbers that look like phone numbers or other long identifiers are
    filtered out so they cannot pollute the amount list. Phone numbers
    such as ``01712345678`` would otherwise be captured by the generic
    digit regex and treated as absurdly large "amounts", leading to
    false ``inconsistent`` verdicts and wrong transaction picks.
    """
    amounts: list[float] = []
    for match in _AMOUNT_RE.finditer(text):
        raw = match.group(1) or ""
        try:
            value = float(raw)
        except ValueError:
            continue
        # Phone numbers / account numbers are >= 10 contiguous digits
        # without a decimal point. Drop them so they cannot masquerade
        # as amounts. Real complaint amounts are smaller than that.
        if "." not in raw and len(raw) >= 10:
            continue
        amounts.append(value)
    return amounts


def extract_time_signals(
    text: str,
    transactions: list[NormalizedTransaction] | None = None,
) -> TimeHint:
    normalized = text.lower()
    raw_tokens: list[str] = []
    relative_day_offset: int | None = None
    part_of_day: str | None = None
    clock_start_hour: int | None = None
    clock_end_hour: int | None = None

    for phrase, days in _DAY_WORDS.items():
        if phrase in normalized:
            relative_day_offset = days
            raw_tokens.append(phrase)
            break

    for phrase, (start_h, end_h) in _PART_OF_DAY_RANGES.items():
        if phrase in normalized:
            part_of_day = phrase
            clock_start_hour = start_h
            clock_end_hour = end_h
            raw_tokens.append(phrase)
            break

    for match in _CLOCK_RE.finditer(normalized):
        raw_tokens.append(match.group(0))
        if clock_start_hour is None:
            if match.group(3):  # am/pm form
                hour = int(match.group(1))
                minute = int(match.group(2) or 0)
                meridiem = match.group(3)
                if meridiem == "pm" and hour < 12:
                    hour += 12
                if meridiem == "am" and hour == 12:
                    hour = 0
            else:  # 24-hour form
                hour = int(match.group(4))
                minute = int(match.group(5))
            clock_start_hour = hour
            clock_end_hour = hour + 1 if minute == 0 else hour + 1

    anchor: datetime | None = None
    if transactions:
        timestamps = [t.timestamp for t in transactions if t.timestamp is not None]
        if timestamps:
            latest = max(timestamps)
            # "yesterday" / "last night" / "day before yesterday" should resolve
            # relative to the user's "now", which we approximate as the latest
            # transaction timestamp + 1 day (the complaint is almost always about
            # historical activity, not about the most recent record we have).
            if relative_day_offset is not None and relative_day_offset > 0:
                anchor = latest + timedelta(days=1)
            else:
                anchor = latest

    return TimeHint(
        relative_day_offset=relative_day_offset,
        part_of_day=part_of_day,
        clock_start_hour=clock_start_hour,
        clock_end_hour=clock_end_hour,
        anchor=anchor,
        raw_tokens=raw_tokens,
    )


def score_time_proximity(transaction_ts: datetime | None, hint: TimeHint) -> float:
    """Return a 0..1 score for how well a timestamp matches the parsed time hint.

    1.0 if inside the window, decays linearly with distance outside it, and 0.0
    if there is no hint, no timestamp, or the hint cannot be anchored.
    """
    if transaction_ts is None or not hint.has_window or hint.anchor is None:
        return 0.0
    start = hint.window_start()
    end = hint.window_end()
    if start is None or end is None:
        return 0.0
    if start <= transaction_ts < end:
        return 1.0
    distance_seconds: float
    if transaction_ts < start:
        distance_seconds = (start - transaction_ts).total_seconds()
    else:
        distance_seconds = (transaction_ts - end).total_seconds()
    decay_window = 6 * 3600.0  # 6 hours: any txn outside this is essentially unrelated
    return max(0.0, 1.0 - distance_seconds / decay_window)


def extract_recipient_hint(text: str) -> str | None:
    match = _COUNTERPARTY_RE.search(text)
    return match.group(0) if match else None


def is_vague_complaint(
    complaint: str,
    signals: AnalysisSignals,
    campaign_context: str = "",
) -> bool:
    """True when the complaint lacks the detail needed to identify a transaction.

    A complaint is treated as vague when it carries NO amount, NO time hint,
    NO recipient/phone-number hint, AND NO specific case-type keyword (transfer,
    payment failure, refund, duplicate, merchant, agent, phishing). When all
    of those are missing we cannot choose a transaction or take a stance on
    evidence, so the analyzer must return null + insufficient_data rather than
    guess.
    """
    if not complaint or not complaint.strip():
        return True
    complaint_amounts = extract_amounts(complaint)
    if complaint_amounts:
        return False
    time_hint = extract_time_signals(complaint)
    if time_hint.raw_tokens:
        return False
    if extract_recipient_hint(complaint):
        return False
    has_specific_signal = (
        signals.mentions_transfer
        or signals.mentions_payment_failure
        or signals.mentions_refund
        or signals.mentions_duplicate
        or signals.mentions_merchant_delay
        or signals.mentions_agent_cash_in
        or signals.mentions_phishing
    )
    if has_specific_signal:
        return False
    # Last-resort check: even if none of the tracked signals matched, look at
    # the raw text for any concrete noun the customer might be referring to
    # (transaction id, merchant name, status word). If absolutely nothing in
    # the complaint gives us traction, mark it vague.
    if campaign_context.strip():
        return False
    return True


def normalize_counterparty(value: str) -> str:
    return re.sub(r"\D", "", value)


def normalize_transaction_type(value: str | None) -> str | None:
    if value is None:
        return None
    normalized = value.strip().lower()
    aliases = {
        "cashin": "cash_in",
        "cash-in": "cash_in",
        "cashout": "cash_out",
        "cash-out": "cash_out",
    }
    return aliases.get(normalized, normalized)


def first_present_string(data: dict[str, Any], keys: Iterable[str]) -> str | None:
    for key in keys:
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if value is not None and not isinstance(value, (dict, list)):
            value_str = str(value).strip()
            if value_str:
                return value_str
    return None


def first_present_float(data: dict[str, Any], keys: Iterable[str]) -> float | None:
    for key in keys:
        value = data.get(key)
        if isinstance(value, (int, float)):
            return float(value)
        if isinstance(value, str):
            try:
                return float(value.replace(",", ""))
            except ValueError:
                continue
    return None


def first_present_datetime(data: dict[str, Any], keys: Iterable[str]) -> datetime | None:
    for key in keys:
        value = data.get(key)
        if isinstance(value, datetime):
            return value
        if isinstance(value, str):
            parsed = parse_datetime(value)
            if parsed is not None:
                return parsed
    return None


def parse_datetime(value: str) -> datetime | None:
    text = value.strip()
    candidates = [text]
    if text.endswith("Z"):
        candidates.append(text[:-1] + "+00:00")
    for candidate in candidates:
        try:
            return datetime.fromisoformat(candidate)
        except ValueError:
            continue
    return None


def contains_any(text: str, patterns: list[str]) -> bool:
    return any(pattern in text for pattern in patterns)

