# AIDCI - AI Digital Crime Investigator

A full-stack 3-tier digital forensics and cybercrime case management platform. It ingests screenshots, PDFs, chat exports, emails, and audio recordings, extracts structured cybercrime indicators, maintains a tamper-evident chain of custody, and generates police-ready PDF dossiers.

## Key Features
- **Multimodal Evidence Analysis:** Extracts structured JSON (crime category, risk score, phones, UPI IDs, UTRs, amounts, phishing URLs, timeline, red flags) via Google Gemini (`gemini-3.5-flash-lite`).
- **Privacy-First PII Redaction:** Masks Indian Aadhaar, PAN, and account numbers before LLM calls while keeping payment UTRs intact.
- **Forensic Integrity:** 64 KB chunked SHA-256 hashing on upload and one-click re-verification, plus a hash-chained `AuditLog` that detects tampering.
- **Legal-Ready PDF Dossier:** Generates structured ReportLab PDFs with an executive summary, entity table, timeline, audit trail, and a draft Section 63 BSA, 2023 certificate annexure.
- **Clean Investigator UI:** Restraint-first light casework workspace built with React and Vite.

## Architecture
- `frontend/` (Port 5173): React + Vite web workspace
- `backend/` (Port 5000): Flask REST API, SQLAlchemy (SQLite), JWT auth (`scrypt`), ReportLab PDF export
- `ai_service/` (Port 5001): FastAPI microservice, Google GenAI SDK, EXIF/PDF metadata extraction, PII redactor

## Quick Start
1. **AI Microservice (`:5001`)**
   - `cd ai_service && python3 -m venv venv && source venv/bin/activate`
   - `pip install -r requirements.txt`
   - Copy `.env.example` to `.env`, add your `GEMINI_API_KEY`, then run `uvicorn server:app --reload --port 5001`
2. **Backend (`:5000`)**
   - `cd backend && python3 -m venv venv && source venv/bin/activate`
   - `pip install -r requirements.txt`
   - Copy `.env.example` to `.env`, set `JWT_SECRET_KEY`, then run `python3 app.py`
3. **Frontend (`:5173`)**
   - `cd frontend && npm install && npm run dev`
