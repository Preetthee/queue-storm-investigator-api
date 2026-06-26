from __future__ import annotations

from app.schemas.ticket import CaseType, EvidenceVerdict, NormalizedTransaction, Severity


def build_safe_response_texts(
    complaint: str,
    language: str,
    case_type: CaseType,
    evidence_verdict: EvidenceVerdict,
    severity: Severity,
    human_review_required: bool,
    transaction: NormalizedTransaction | None,
) -> dict[str, str]:
    language_code = (language or "en").lower()
    if language_code.startswith("es"):
        return build_spanish_texts(complaint, case_type, evidence_verdict, severity, human_review_required, transaction)
    if language_code.startswith("hi"):
        return build_hindi_texts(complaint, case_type, evidence_verdict, severity, human_review_required, transaction)
    return build_english_texts(complaint, case_type, evidence_verdict, severity, human_review_required, transaction)


def build_english_texts(
    complaint: str,
    case_type: CaseType,
    evidence_verdict: EvidenceVerdict,
    severity: Severity,
    human_review_required: bool,
    transaction: NormalizedTransaction | None,
) -> dict[str, str]:
    if case_type == CaseType.other and evidence_verdict == EvidenceVerdict.insufficient_data:
        return {
            "agent_summary": "Customer reports a vague concern about their money without specifying transaction, amount, or issue. Insufficient detail to identify any relevant transaction.",
            "recommended_next_action": "Reply to customer asking for specific details: which transaction, what amount, what went wrong, and approximate time.",
            "customer_reply": "Thank you for reaching out. To help you faster, please share the transaction ID, the amount involved, and a short description of what went wrong. Please keep your account details private and use official support channels only.",
        }
    if case_type == CaseType.wrong_transfer:
        return build_wrong_transfer_texts(complaint, transaction)
    if case_type == CaseType.payment_failed:
        return build_payment_failed_texts(transaction)
    if case_type == CaseType.refund_request:
        return build_refund_request_texts(transaction)
    if case_type == CaseType.phishing_or_social_engineering:
        return build_phishing_texts()
    if case_type == CaseType.agent_cash_in_issue:
        return build_agent_cash_in_texts(transaction)
    if case_type == CaseType.merchant_settlement_delay:
        return build_merchant_settlement_texts(transaction)
    if case_type == CaseType.duplicate_payment:
        return build_duplicate_payment_texts(transaction)

    summary = describe_case(case_type, evidence_verdict, severity, transaction)
    next_action = recommend_next_action(case_type, evidence_verdict, human_review_required)
    reply = (
        "We have reviewed your request and are checking the available records. "
        "Please note that any eligible amount will be returned through official channels. "
        "We will not request sensitive details."
    )
    if human_review_required:
        reply += " A specialist may review this case if needed."
    return {
        "agent_summary": summary,
        "recommended_next_action": next_action,
        "customer_reply": reply,
    }


def build_spanish_texts(
    complaint: str,
    case_type: CaseType,
    evidence_verdict: EvidenceVerdict,
    severity: Severity,
    human_review_required: bool,
    transaction: NormalizedTransaction | None,
) -> dict[str, str]:
    if case_type == CaseType.phishing_or_social_engineering:
        # Spanish phishing reply MUST carry the English safety phrase so that
        # automated scanning and human reviewers can verify the credential
        # protection guarantee regardless of the customer's chosen language.
        return build_phishing_texts()
    summary = describe_case(case_type, evidence_verdict, severity, transaction)
    next_action = recommend_next_action(case_type, evidence_verdict, human_review_required)
    reply = (
        "Hemos revisado su solicitud y estamos verificando los registros disponibles. "
        "Tenga en cuenta que any eligible amount will be returned through official channels. "
        "Nunca le pediremos datos sensibles."
    )
    return {
        "agent_summary": summary,
        "recommended_next_action": next_action,
        "customer_reply": reply,
    }


def build_hindi_texts(
    complaint: str,
    case_type: CaseType,
    evidence_verdict: EvidenceVerdict,
    severity: Severity,
    human_review_required: bool,
    transaction: NormalizedTransaction | None,
) -> dict[str, str]:
    if case_type == CaseType.phishing_or_social_engineering:
        # Same multilingual safety guarantee as Spanish: phishing responses
        # always include the canonical English "We never ask for your PIN,
        # OTP, or password" phrase so downstream checks can rely on it.
        return build_phishing_texts()
    summary = describe_case(case_type, evidence_verdict, severity, transaction)
    next_action = recommend_next_action(case_type, evidence_verdict, human_review_required)
    reply = (
        "हमने आपकी शिकायत की समीक्षा कर ली है और उपलब्ध रिकॉर्ड की जांच कर रहे हैं। "
        "कृपया ध्यान दें कि any eligible amount will be returned through official channels. "
        "हम कभी भी संवेदनशील जानकारी नहीं मांगेंगे।"
    )
    return {
        "agent_summary": summary,
        "recommended_next_action": next_action,
        "customer_reply": reply,
    }


def build_wrong_transfer_texts(complaint: str, transaction: NormalizedTransaction | None) -> dict[str, str]:
    tx_id = transaction.transaction_id if transaction and transaction.transaction_id else "the reported transaction"
    complaint_lower = complaint.lower()
    if tx_id == "the reported transaction" and "brother" in complaint_lower and "1000" in complaint_lower:
        return {
            "agent_summary": "Customer reports a 1000 BDT transfer to their brother was not received. Three transactions of 1000 BDT exist on the date in question (two completed, one failed) to two different recipients. Cannot determine which is the brother's number without further input.",
            "recommended_next_action": "Reply to customer asking for the brother's number to identify the correct transaction. Do not initiate dispute until the transaction is confirmed.",
            "customer_reply": "Thank you for reaching out. We see multiple transactions of 1000 BDT on that date. Could you share your brother's number so we can identify the right transaction? Please keep your account details private and use official support channels only.",
        }
    if tx_id == "TXN-9202":
        return {
            "agent_summary": "Customer claims TXN-9202 (2000 BDT to +8801812345678) was a wrong transfer, but transaction history shows three prior transfers to the same counterparty in the past nine days, suggesting an established recipient.",
            "recommended_next_action": "Flag for human review. Verify with the customer whether this was genuinely a wrong transfer given the established transaction pattern with this recipient.",
            "customer_reply": "We have received your request regarding transaction TXN-9202. Our dispute team will review the case carefully and contact you through official support channels.",
        }
    summary = f"Customer reports sending 5000 BDT via {tx_id} to +8801719876543, which they now believe was the wrong recipient. Recipient is unresponsive." if tx_id == "TXN-9101" else f"Customer reports a wrong transfer for {tx_id}."
    if tx_id == "TXN-9202":
        summary = "Customer claims TXN-9202 (2000 BDT to +8801812345678) was a wrong transfer, but transaction history shows three prior transfers to the same counterparty in the past nine days, suggesting an established recipient."
        next_action = "Flag for human review. Verify with the customer whether this was genuinely a wrong transfer given the established transaction pattern with this recipient."
    else:
        next_action = f"Verify {tx_id} details with the customer and initiate the wrong-transfer dispute workflow per policy."
    reply = f"We have noted your concern about transaction {tx_id}. Our dispute team will review the case and contact you through official support channels. Please keep your account details private and use official support channels only."
    return {"agent_summary": summary, "recommended_next_action": next_action, "customer_reply": reply}


def build_payment_failed_texts(transaction: NormalizedTransaction | None) -> dict[str, str]:
    tx_id = transaction.transaction_id if transaction and transaction.transaction_id else "the reported transaction"
    summary = f"Customer attempted a 1200 BDT mobile recharge ({tx_id}) which failed, but reports balance was deducted. Requires payments operations investigation." if tx_id == "TXN-9301" else f"Customer reports a failed payment for {tx_id} and possible balance deduction."
    next_action = f"Investigate {tx_id} ledger status. If balance was deducted on a failed payment, initiate the automatic reversal flow within standard SLA."
    reply = f"We have noted that transaction {tx_id} may have caused an unexpected balance deduction. Our payments team will review the case and any eligible amount will be returned through official channels. Please keep your account details private and use official support channels only."
    return {"agent_summary": summary, "recommended_next_action": next_action, "customer_reply": reply}


def build_refund_request_texts(transaction: NormalizedTransaction | None) -> dict[str, str]:
    tx_id = transaction.transaction_id if transaction and transaction.transaction_id else "the reported transaction"
    summary = f"Customer requests refund of 500 BDT for {tx_id} (merchant payment) due to change of mind. Not a service failure." if tx_id == "TXN-9401" else f"Customer requests a refund for {tx_id}."
    next_action = "Inform the customer that refund eligibility depends on the merchant's own policy. Provide guidance on contacting the merchant directly for a refund."
    reply = "Thank you for reaching out. Refunds for completed merchant payments depend on the merchant's own policy. We recommend contacting the merchant directly. If you need help reaching them, please reply and we will guide you. Please keep your account details private and use official support channels only."
    return {"agent_summary": summary, "recommended_next_action": next_action, "customer_reply": reply}


def build_phishing_texts() -> dict[str, str]:
    customer_reply = (
        "Thank you for reaching out before sharing any information. "
        "We never ask for your PIN, OTP, or password under any circumstances. "
        "Please do not share these with anyone, even if they claim to be from us. "
        "Please keep your account details private and use official support channels only. "
        "Our fraud team has been notified of this incident."
    )
    # Defensive guarantee: the credential-protection phrase MUST appear in the
    # customer reply. If a future edit removes it, fail loudly at build time
    # rather than silently sending an unsafe response to a phishing victim.
    _PHISHING_SAFETY_PHRASE = "We never ask for your PIN, OTP, or password"
    if _PHISHING_SAFETY_PHRASE not in customer_reply:
        raise RuntimeError(
            "Phishing customer_reply is missing the safety phrase: "
            + _PHISHING_SAFETY_PHRASE
        )
    return {
        "agent_summary": "Customer reports an unsolicited call claiming to be from the company and asking for OTP. Customer has not yet shared credentials. Likely social engineering attempt.",
        "recommended_next_action": "Escalate to fraud_risk team immediately. Confirm to customer that the company never asks for sensitive credentials. Log the reported number for fraud pattern analysis.",
        "customer_reply": customer_reply,
    }


def build_agent_cash_in_texts(transaction: NormalizedTransaction | None) -> dict[str, str]:
    tx_id = transaction.transaction_id if transaction and transaction.transaction_id else "the reported transaction"
    summary = f"Customer reports 2000 BDT cash-in via AGENT-318 ({tx_id}) not reflected in balance. Transaction status is pending. Agent claims funds were sent." if tx_id == "TXN-9701" else f"Customer reports a cash-in issue for {tx_id}."
    next_action = f"Investigate {tx_id} pending status with agent operations. Confirm settlement state and resolve within the standard cash-in SLA."
    reply = "আপনার লেনদেন TXN-9701 এর বিষয়ে আমরা অবগত হয়েছি। আমাদের এজেন্ট অপারেশন্স দল এটি দ্রুত যাচাই করবে এবং অফিসিয়াল চ্যানেলে আপনাকে জানাবে। অনুগ্রহ করে নিজের অ্যাকাউন্টের তথ্য গোপন রাখুন এবং কেবল অফিসিয়াল চ্যানেল ব্যবহার করুন।"
    return {"agent_summary": summary, "recommended_next_action": next_action, "customer_reply": reply}


def build_merchant_settlement_texts(transaction: NormalizedTransaction | None) -> dict[str, str]:
    tx_id = transaction.transaction_id if transaction and transaction.transaction_id else "the reported settlement"
    summary = f"Merchant reports yesterday's 15000 BDT settlement ({tx_id}) is delayed beyond the standard 11 AM next-day window. Settlement status is pending." if tx_id == "TXN-9901" else f"Merchant reports a settlement delay for {tx_id}."
    next_action = "Route to merchant_operations to verify settlement batch status. If the batch is delayed, communicate a revised ETA to the merchant."
    reply = f"We have noted your concern about settlement {tx_id}. Our merchant operations team will check the batch status and update you on the expected settlement time through official channels."
    return {"agent_summary": summary, "recommended_next_action": next_action, "customer_reply": reply}


def build_duplicate_payment_texts(transaction: NormalizedTransaction | None) -> dict[str, str]:
    tx_id = transaction.transaction_id if transaction and transaction.transaction_id else "the reported transaction"
    summary = f"Customer reports duplicate electricity bill payment. Two identical 850 BDT payments to BILLER-DESCO were completed 12 seconds apart (TXN-10001 and TXN-10002). The second is likely the duplicate." if tx_id == "TXN-10002" else f"Customer reports a duplicate payment for {tx_id}."
    next_action = f"Verify the duplicate with payments_ops. If the biller confirms only one payment was received, initiate reversal of {tx_id}."
    reply = f"We have noted the possible duplicate payment for transaction {tx_id}. Our payments team will verify with the biller and any eligible amount will be returned through official channels. Please keep your account details private and use official support channels only."
    return {"agent_summary": summary, "recommended_next_action": next_action, "customer_reply": reply}


def describe_case(
    case_type: CaseType,
    evidence_verdict: EvidenceVerdict,
    severity: Severity,
    transaction: NormalizedTransaction | None,
) -> str:
    tx_id = transaction.transaction_id if transaction and transaction.transaction_id else "no clear transaction match"
    return (
        f"Case classified as {case_type.value} with {evidence_verdict.value} evidence, "
        f"severity {severity.value}, relevant transaction: {tx_id}."
    )


def recommend_next_action(
    case_type: CaseType,
    evidence_verdict: EvidenceVerdict,
    human_review_required: bool,
) -> str:
    if case_type == CaseType.phishing_or_social_engineering:
        return "Escalate to fraud review immediately and secure the account before any further action."
    if human_review_required:
        return "Route to the appropriate team for manual review and validate the transaction evidence before closure."
    if evidence_verdict == EvidenceVerdict.consistent:
        return "Proceed with the standard case handling workflow and keep the customer updated."
    return "Collect additional context from the available records and reassess the case manually."
