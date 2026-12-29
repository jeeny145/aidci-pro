from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

def utcnow():
    return datetime.now(timezone.utc)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(160), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(32), default="investigator")  # investigator | supervisor | admin
    created_at = db.Column(db.DateTime, default=utcnow)

class Case(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    case_number = db.Column(db.String(40), unique=True, nullable=False)
    title = db.Column(db.String(200), nullable=False)
    crime_type = db.Column(db.String(80), default="Other")
    status = db.Column(db.String(32), default="open")  # open | analyzing | verified | closed
    created_by = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow)

    evidence_items = db.relationship("Evidence", backref="case", lazy=True, cascade="all, delete-orphan")
    audit_logs = db.relationship("AuditLog", backref="case", lazy=True, cascade="all, delete-orphan")

class Evidence(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("case.id"), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    storage_path = db.Column(db.String(500), nullable=False)
    mime_type = db.Column(db.String(120), default="application/octet-stream")
    size_bytes = db.Column(db.Integer, default=0)
    sha256_hash = db.Column(db.String(64), nullable=False)
    metadata_json = db.Column(db.Text, default="{}")
    ai_analysis_json = db.Column(db.Text, default="{}")
    pii_redactions = db.Column(db.Integer, default=0)
    status = db.Column(db.String(32), default="done")
    uploaded_by = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    uploaded_at = db.Column(db.DateTime, default=utcnow)

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("case.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    action = db.Column(db.String(80), nullable=False)
    details = db.Column(db.Text, default="")
    timestamp = db.Column(db.DateTime, default=utcnow)
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False)
