import io
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_file
from flask_cors import CORS
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    get_jwt_identity,
    jwt_required,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from forensics import append_audit_log, sha256_chunked, verify_audit_chain
from models import AuditLog, Case, Evidence, User, db
from report_gen import build_case_pdf

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "pdf", "txt", "eml", "mp3", "wav", "m4a"}
AI_SERVICE_URL = os.getenv("AI_SERVICE_URL", "http://127.0.0.1:5001")
AI_SERVICE_API_KEY = os.getenv("AI_SERVICE_API_KEY", "aidci-local-secret")

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{os.path.join(BASE_DIR, 'aidci.db')}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY", "change-me-in-env")
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=12)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024

CORS(app, origins=["http://localhost:5173", "http://127.0.0.1:5173"])
db.init_app(app)
JWTManager(app)

with app.app_context():
    db.create_all()

def _allowed(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

@app.get("/api/health")
def health():
    return jsonify({"status": "ok", "service": "aidci-backend"})

@app.post("/api/auth/register")
def register():
    body = request.get_json(silent=True) or {}
    name = (body.get("name") or "").strip()
    email = (body.get("email") or "").strip().lower()
    password = body.get("password") or ""
    role = body.get("role") or "investigator"
    if not name or not email or len(password) < 6:
        return jsonify({"error": "Name, email, and password (6+ chars) required"}), 400
    if User.query.filter_by(email=email).first():
        return jsonify({"error": "Email already registered"}), 409
    user = User(name=name, email=email, password_hash=generate_password_hash(password), role=role)
    db.session.add(user)
    db.session.commit()
    token = create_access_token(identity=str(user.id))
    return jsonify({"token": token, "user": {"id": user.id, "name": user.name, "email": user.email, "role": user.role}}), 201

@app.post("/api/auth/login")
def login():
    body = request.get_json(silent=True) or {}
    email = (body.get("email") or "").strip().lower()
    password = body.get("password") or ""
    user = User.query.filter_by(email=email).first()
    if not user or not check_password_hash(user.password_hash, password):
        return jsonify({"error": "Invalid email or password"}), 401
    token = create_access_token(identity=str(user.id))
    return jsonify({"token": token, "user": {"id": user.id, "name": user.name, "email": user.email, "role": user.role}})

@app.get("/api/cases")
@jwt_required()
def list_cases():
    cases = Case.query.order_by(Case.created_at.desc()).all()
    out = []
    for c in cases:
        risks = []
        for ev in c.evidence_items:
            a = json.loads(ev.ai_analysis_json or "{}")
            if isinstance(a.get("risk_score"), (int, float)):
                risks.append(a["risk_score"])
        out.append({
            "id": c.id,
            "case_number": c.case_number,
            "title": c.title,
            "crime_type": c.crime_type,
            "status": c.status,
            "evidence_count": len(c.evidence_items),
            "peak_risk": max(risks) if risks else 0,
            "created_at": c.created_at.isoformat(),
        })
    return jsonify(out)

@app.post("/api/cases")
@jwt_required()
def create_case():
    uid = int(get_jwt_identity())
    body = request.get_json(silent=True) or {}
    title = (body.get("title") or "").strip()
    crime_type = (body.get("crime_type") or "UPI Fraud").strip()
    if not title:
        return jsonify({"error": "Case title is required"}), 400
    year = datetime.now(timezone.utc).year
    count = Case.query.count() + 1
    case_number = f"AIDCI-{year}-{count:04d}"
    case = Case(case_number=case_number, title=title, crime_type=crime_type, created_by=uid)
    db.session.add(case)
    db.session.commit()
    append_audit_log(case.id, uid, "CASE_CREATED", f"Opened {case_number}: {title}")
    return jsonify({"id": case.id, "case_number": case.case_number, "title": case.title, "crime_type": case.crime_type, "status": case.status}), 201

@app.get("/api/cases/<int:case_id>")
@jwt_required()
def get_case(case_id):
    case = db.session.get(Case, case_id)
    if not case:
        return jsonify({"error": "Case not found"}), 404
    evidence = [{
        "id": ev.id,
        "original_filename": ev.original_filename,
        "mime_type": ev.mime_type,
        "size_bytes": ev.size_bytes,
        "sha256_hash": ev.sha256_hash,
        "pii_redactions": ev.pii_redactions,
        "metadata": json.loads(ev.metadata_json or "{}"),
        "analysis": json.loads(ev.ai_analysis_json or "{}"),
        "status": ev.status,
        "uploaded_at": ev.uploaded_at.isoformat(),
    } for ev in case.evidence_items]
    logs = AuditLog.query.filter_by(case_id=case.id).order_by(AuditLog.id.asc()).all()
    audit = [{
        "id": a.id,
        "action": a.action,
        "details": a.details,
        "timestamp": a.timestamp.isoformat(),
        "prev_hash": a.prev_hash,
        "entry_hash": a.entry_hash,
    } for a in logs]
    return jsonify({
        "id": case.id,
        "case_number": case.case_number,
        "title": case.title,
        "crime_type": case.crime_type,
        "status": case.status,
        "created_at": case.created_at.isoformat(),
        "evidence": evidence,
        "audit_logs": audit,
        "audit_chain": verify_audit_chain(case.id),
    })

@app.post("/api/cases/<int:case_id>/evidence")
@jwt_required()
def upload_evidence(case_id):
    uid = int(get_jwt_identity())
    case = db.session.get(Case, case_id)
    if not case:
        return jsonify({"error": "Case not found"}), 404
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    f = request.files["file"]
    if not f.filename or not _allowed(f.filename):
        return jsonify({"error": f"Allowed types: {', '.join(sorted(ALLOWED_EXTENSIONS))}"}), 400

    orig_name = secure_filename(f.filename)
    data = f.read()
    digest = sha256_chunked(data)
    stored_name = f"{uuid.uuid4().hex}_{orig_name}"
    storage_path = os.path.join(UPLOAD_DIR, stored_name)
    with open(storage_path, "wb") as out:
        out.write(data)

    # Call AI microservice
    meta_json, analysis_json, pii_count, status = "{}", "{}", 0, "done"
    try:
        resp = requests.post(
            f"{AI_SERVICE_URL}/analyze",
            headers={"X-API-Key": AI_SERVICE_API_KEY},
            files={"file": (orig_name, io.BytesIO(data), f.mimetype or "application/octet-stream")},
            timeout=90,
        )
        if resp.ok:
            res_data = resp.json()
            meta_json = json.dumps(res_data.get("metadata", {}))
            analysis_json = json.dumps(res_data.get("analysis", {}))
            pii_count = int(res_data.get("pii_redactions_applied", 0))
            if res_data.get("analysis", {}).get("crime_category"):
                case.crime_type = res_data["analysis"]["crime_category"]
        else:
            status = "failed"
    except Exception:
        status = "failed"

    ev = Evidence(
        case_id=case.id,
        original_filename=orig_name,
        storage_path=storage_path,
        mime_type=f.mimetype or "application/octet-stream",
        size_bytes=len(data),
        sha256_hash=digest,
        metadata_json=meta_json,
        ai_analysis_json=analysis_json,
        pii_redactions=pii_count,
        status=status,
        uploaded_by=uid,
    )
    db.session.add(ev)
    db.session.commit()
    append_audit_log(case.id, uid, "EVIDENCE_UPLOADED", f"{orig_name} | SHA-256: {digest[:16]}... | AI: {status}")
    return jsonify({
        "id": ev.id,
        "original_filename": ev.original_filename,
        "sha256_hash": ev.sha256_hash,
        "status": ev.status,
        "pii_redactions": ev.pii_redactions,
        "analysis": json.loads(ev.ai_analysis_json),
    }), 201

@app.post("/api/evidence/<int:ev_id>/verify")
@jwt_required()
def verify_evidence(ev_id):
    uid = int(get_jwt_identity())
    ev = db.session.get(Evidence, ev_id)
    if not ev:
        return jsonify({"error": "Evidence not found"}), 404
    if not os.path.exists(ev.storage_path):
        append_audit_log(ev.case_id, uid, "INTEGRITY_MISSING", f"{ev.original_filename} missing on disk")
        return jsonify({"intact": False, "error": "File missing on disk"}), 404
    with open(ev.storage_path, "rb") as f:
        current_hash = sha256_chunked(f.read())
    intact = (current_hash == ev.sha256_hash)
    append_audit_log(
        ev.case_id,
        uid,
        "INTEGRITY_VERIFIED" if intact else "TAMPER_ALERT",
        f"{ev.original_filename} -> {'INTACT' if intact else 'HASH MISMATCH'}",
    )
    return jsonify({"intact": intact, "stored_hash": ev.sha256_hash, "current_hash": current_hash})

@app.get("/api/cases/<int:case_id>/report")
@jwt_required()
def download_report(case_id):
    uid = int(get_jwt_identity())
    user = db.session.get(User, uid)
    case = db.session.get(Case, case_id)
    if not case:
        return jsonify({"error": "Case not found"}), 404
    logs = AuditLog.query.filter_by(case_id=case.id).order_by(AuditLog.id.asc()).all()
    chain = verify_audit_chain(case.id)
    pdf_bytes = build_case_pdf(case, case.evidence_items, logs, chain, user.name if user else "Investigator")
    append_audit_log(case.id, uid, "REPORT_EXPORTED", f"PDF dossier exported for {case.case_number}")
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{case.case_number}_Dossier.pdf",
    )

if __name__ == "__main__":
    app.run(port=5000, debug=True)
