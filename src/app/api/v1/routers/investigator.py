from fastapi import APIRouter

from app.schemas.ticket import AnalyzeTicketRequest, AnalyzeTicketResponse
from app.services.analyzer import analyze_ticket

router = APIRouter(tags=["investigator"])


@router.post("/analyze-ticket", response_model=AnalyzeTicketResponse)
def analyze_ticket_endpoint(payload: AnalyzeTicketRequest) -> AnalyzeTicketResponse:
    return analyze_ticket(payload)
