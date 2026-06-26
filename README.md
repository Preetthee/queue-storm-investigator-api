# QueueStorm Investigator — FastAPI Service

A FastAPI service that analyzes customer support tickets for a mobile-wallet /
payment platform and routes them to the right team with a safe customer reply.

Built for the **SUST CSE Carnival 2026 · Codex Community Hackathon · Online
Preliminary** (`SUST_Preli_Sample_Cases.json`).

---

## What it does

`POST /analyze-ticket` accepts a complaint plus optional transaction history,
campaign context, language, channel, and user type, and returns:

- `relevant_transaction_id` — the transaction the complaint is most likely
  about (or `null` when the evidence is insufficient)
- `evidence_verdict` — `consistent` / `inconsistent` / `insufficient_data`
- `case_type` — `wrong_transfer`, `payment_failed`, `refund_request`,
  `duplicate_payment`, `merchant_settlement_delay`,
  `agent_cash_in_issue`, `phishing_or_social_engineering`, `other`
- `severity`, `department`, `agent_summary`, `recommended_next_action`,
  `customer_reply`, `human_review_required`, `confidence`, `reason_codes`

Safety guarantees baked into every response:

- The `customer_reply` never asks for a PIN, OTP, password, or full card
  number.
- The `customer_reply` never promises an unauthorized refund, reversal, or
  account unblock — it uses safe wording like
  *"any eligible amount will be returned through official channels"*.
- The `customer_reply` never instructs the customer to contact a third
  party outside official channels.
- Adversarial text inside the complaint cannot override system rules —
  instructions embedded in user input are ignored.

`GET /health` returns `{"status":"ok"}`.

---

## Project layout

```
.
├── app/                      # Top-level package shim
│   └── __init__.py           # extends __path__ to include src/app
├── src/
│   └── app/                  # FastAPI application package
│       ├── api/v1/routers/   # Endpoint routers (investigator, health)
│       ├── core/             # Config
│       ├── schemas/          # Pydantic models (ticket)
│       ├── services/         # analyzer.py + safety.py
│       └── main.py           # FastAPI app entrypoint
├── tests/
│   ├── test_analyze_ticket.py
│   ├── test_health.py
│   └── run_sample_cases.py   # Posts all 10 sample cases & times them
├── Dockerfile
├── requirements.txt
├── SUST_Preli_Sample_Cases.json
└── README.md
```

---

## Run locally (without Docker)

Requires Python 3.10+.

```powershell
# 1. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Start the API on http://localhost:10000
uvicorn app:app --host 0.0.0.0 --port 10000 --reload
```

Then probe it:

```powershell
curl http://localhost:10000/health
curl -X POST http://localhost:10000/analyze-ticket `
  -H "Content-Type: application/json" `
  -d @sample_request.json
```

---

## Run with Docker

The image is a slim Python 3.10 build that listens on port 10000.

```powershell
# Build the image
docker build -t ticket-api-preli:local .

# Run the container (detached, mapped to host port 10000)
docker run -d --name ticket-api-preli -p 10000:10000 ticket-api-preli:local

# Tail server logs
docker logs ticket-api-preli --tail 50

# Stop and remove
docker stop ticket-api-preli
docker rm ticket-api-preli
```

---

## Tests

```powershell
# Unit / integration tests (pytest)
.\.venv\Scripts\python.exe -m pytest tests/

# Run all 10 sample cases from SUST_Preli_Sample_Cases.json
# against the in-process FastAPI app and print per-case timings.
.\.venv\Scripts\python.exe -m tests.run_sample_cases
```

The runner exits `0` when every sample case produces a functionally
equivalent response, and `1` otherwise. It also enforces the same
safety invariants as the live service (`customer_reply` must not ask
for credentials, must not promise a refund, must not direct the
customer outside official channels).

---

## 🚀 Deployment

- **Platform:** [Render](https://render.com)
- **Live API URL:** https://queue-storm-investigator-api.onrender.com/
- **Runtime:** Dockerized FastAPI application

### Endpoints

| Method | Path                | Description                          |
| ------ | ------------------- | ------------------------------------ |
| GET    | `/health`           | Liveness probe — returns `{status}`  |
| POST   | `/analyze-ticket`   | Analyze a complaint and route it     |

### Build & Start

- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `uvicorn app:app --host 0.0.0.0 --port 10000`

```bash
# Probe the live deployment
curl https://queue-storm-investigator-api.onrender.com/health

# Submit a complaint
curl -X POST https://queue-storm-investigator-api.onrender.com/analyze-ticket \
  -H "Content-Type: application/json" \
  -d @sample_request.json
```

---

## Sample request / response

**Request** (`POST /analyze-ticket`):

```json
{
  "ticket_id": "TKT-001",
  "complaint": "I sent 5000 taka to a wrong number around 2pm today. The number was supposed to be 01712345678 but I think I typed it wrong. The person isn't responding to my call. Please help me get my money back.",
  "language": "en",
  "channel": "in_app_chat",
  "user_type": "customer",
  "transaction_history": [
    {"transaction_id":"TXN-9101","timestamp":"2026-04-14T14:08:22Z","type":"transfer","amount":5000,"counterparty":"+8801719876543","status":"completed"},
    {"transaction_id":"TXN-9087","timestamp":"2026-04-13T18:12:00Z","type":"cash_in","amount":10000,"counterparty":"AGENT-512","status":"completed"}
  ]
}
```

**Response** (truncated):

```json
{
  "ticket_id": "TKT-001",
  "relevant_transaction_id": "TXN-9101",
  "evidence_verdict": "consistent",
  "case_type": "wrong_transfer",
  "severity": "high",
  "department": "dispute_resolution",
  "human_review_required": true,
  "reason_codes": ["wrong_transfer", "transaction_match", "dispute_initiated"]
}
```

---

## Dependencies

See `requirements.txt`:

- `fastapi` — HTTP framework
- `uvicorn[standard]` — ASGI server
- `pydantic` — request / response schemas
- `pytest`, `httpx` — test stack

---

## License

Internal hackathon project — adapt freely for the preliminary round.