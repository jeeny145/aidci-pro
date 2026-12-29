import hashlib
import io
import json
import os
from typing import Optional

from dotenv import load_dotenv
from fastapi import FastAPI, File, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from google import genai
from google.genai import types
from PIL import Image, ExifTags
from pypdf import PdfReader

from redactor import redact_text

load_dotenv()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
INTERNAL_API_KEY = os.getenv("AI_SERVICE_API_KEY", "aidci-local-secret")

app = FastAPI(title="AIDCI AI Microservice", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:5000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

PROMPT = """
You are a digital forensics analyst for Indian cybercrime investigation.
Analyze the evidence and return ONLY valid JSON:
{
  "crime_category": "UPI Fraud | Phishing | Impersonation | Job Scam | Sextortion | Malware | Harassment | Other",
  "risk_score": 0,
  "risk_level": "Low | Medium | High | Critical",
  "risk_reasoning": "Short factual reason",
  "extracted_text": "Verbatim text or transcript",
  "summary": "2-3 sentence summary",
  "entities": {
    "phones": [], "emails": [], "upi_ids": [], "utr_numbers": [],
    "urls": [], "amounts": [], "suspect_handles": []
  },
  "timeline_events": [{"timestamp": "Unknown", "actor": "Unknown", "event": "What happened"}],
  "red_flags": [],
  "recommended_next_steps": []
}
Never invent details not in the evidence.
"""

def sha256_chunked(data: bytes, chunk_size: int = 65536) -> str:
    h = hashlib.sha256()
    bio = io.BytesIO(data)
    while chunk := bio.read(chunk_size):
        h.update(chunk)
    return h.hexdigest()

def extract_metadata(data: bytes, mime_type: str) -> dict:
    meta = {"mime_type": mime_type, "size_bytes": len(data)}
    try:
        if mime_type.startswith("image/"):
            img = Image.open(io.BytesIO(data))
            meta["dimensions"] = f"{img.width}x{img.height}"
            exif = img.getexif()
            if exif:
                meta["exif"] = {ExifTags.TAGS.get(k, str(k)): str(v) for k, v in exif.items() if ExifTags.TAGS.get(k) in ("Make", "Model", "DateTime", "Software")}
        elif mime_type == "application/pdf":
            reader = PdfReader(io.BytesIO(data))
            meta["page_count"] = len(reader.pages)
    except Exception:
        pass
    return meta

@app.get("/health")
def health():
    return {
        "status": "ok",
        "gemini_configured": bool(GEMINI_API_KEY and "PASTE_YOUR" not in GEMINI_API_KEY),
    }

@app.post("/analyze")
async def analyze_evidence(file: UploadFile = File(...), x_api_key: Optional[str] = Header(default=None)):
    if x_api_key and x_api_key != INTERNAL_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")
    if not GEMINI_API_KEY or "PASTE_YOUR" in GEMINI_API_KEY:
        raise HTTPException(status_code=500, detail="Set GEMINI_API_KEY in .env first")

    data = await file.read()
    mime_type = file.content_type or "application/octet-stream"
    redacted_count = 0
    contents = [PROMPT]

    if mime_type in ("text/plain", "message/rfc822") or (file.filename or "").endswith((".txt", ".eml")):
        safe_text, redacted_count = redact_text(data.decode("utf-8", errors="ignore"))
        contents.append(f"Evidence text:\n{safe_text}")
    elif mime_type == "application/pdf":
        text = "\n".join((p.extract_text() or "") for p in PdfReader(io.BytesIO(data)).pages).strip()
        if text:
            safe_text, redacted_count = redact_text(text)
            contents.append(f"PDF text:\n{safe_text}")
        else:
            contents.append(types.Part.from_bytes(data=data, mime_type="application/pdf"))
    else:
        contents.append(types.Part.from_bytes(data=data, mime_type=mime_type))

    try:
        client = genai.Client(api_key=GEMINI_API_KEY)
        resp = client.models.generate_content(
            model="gemini-3.5-flash-lite",
            contents=contents,
            config=types.GenerateContentConfig(response_mime_type="application/json"),
        )
        analysis = json.loads(resp.text)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"AI error: {exc}")

    return {
        "filename": file.filename,
        "sha256_hash": sha256_chunked(data),
        "metadata": extract_metadata(data, mime_type),
        "pii_redactions_applied": redacted_count,
        "analysis": analysis,
    }
