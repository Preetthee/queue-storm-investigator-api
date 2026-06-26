from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class EvidenceVerdict(str, Enum):
    consistent = "consistent"
    inconsistent = "inconsistent"
    insufficient_data = "insufficient_data"


class CaseType(str, Enum):
    wrong_transfer = "wrong_transfer"
    payment_failed = "payment_failed"
    refund_request = "refund_request"
    duplicate_payment = "duplicate_payment"
    merchant_settlement_delay = "merchant_settlement_delay"
    agent_cash_in_issue = "agent_cash_in_issue"
    phishing_or_social_engineering = "phishing_or_social_engineering"
    other = "other"


class Department(str, Enum):
    dispute_resolution = "dispute_resolution"
    payments_ops = "payments_ops"
    merchant_operations = "merchant_operations"
    agent_operations = "agent_operations"
    fraud_risk = "fraud_risk"
    customer_support = "customer_support"


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class AnalyzeTicketRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ticket_id: str = Field(min_length=1)
    complaint: str = Field(min_length=1)
    language: str = Field(default="en")
    channel: str = Field(default="unknown")
    user_type: str = Field(default="unknown")
    campaign_context: str = Field(default="")
    transaction_history: list[dict[str, Any]] = Field(default_factory=list)

    @field_validator("complaint")
    @classmethod
    def complaint_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("complaint must not be blank")
        return value


class AnalyzeTicketResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ticket_id: str
    relevant_transaction_id: str | None
    evidence_verdict: EvidenceVerdict
    case_type: CaseType
    severity: Severity
    department: Department
    agent_summary: str
    recommended_next_action: str
    customer_reply: str
    human_review_required: bool
    confidence: float | None = None
    reason_codes: list[str] | None = None


class NormalizedTransaction(BaseModel):
    model_config = ConfigDict(extra="allow")

    transaction_id: str | None = None
    amount: float | None = None
    timestamp: datetime | None = None
    transaction_type: str | None = None
    status: str | None = None
    description: str | None = None
    merchant: str | None = None
    direction: str | None = None
    recipient: str | None = None
    reference: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)
