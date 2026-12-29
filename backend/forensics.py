import hashlib
import io
from models import AuditLog, db

GENESIS_HASH = "0" * 64

def sha256_chunked(data: bytes, chunk_size: int = 65536) -> str:
    h = hashlib.sha256()
    bio = io.BytesIO(data)
    while chunk := bio.read(chunk_size):
        h.update(chunk)
    return h.hexdigest()

def _compute_entry_hash(case_id, user_id, action, details, ts_iso, prev_hash) -> str:
    payload = f"{case_id}|{user_id}|{action}|{details}|{ts_iso}|{prev_hash}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()

def append_audit_log(case_id: int, user_id: int | None, action: str, details: str = "") -> AuditLog:
    last = AuditLog.query.filter_by(case_id=case_id).order_by(AuditLog.id.desc()).first()
    prev_hash = last.entry_hash if last else GENESIS_HASH

    entry = AuditLog(
        case_id=case_id,
        user_id=user_id,
        action=action,
        details=details,
        prev_hash=prev_hash,
        entry_hash="",
    )
    db.session.add(entry)
    db.session.flush()  # generates entry.timestamp

    ts_iso = entry.timestamp.replace(tzinfo=None).isoformat()
    entry.entry_hash = _compute_entry_hash(case_id, user_id, action, details, ts_iso, prev_hash)
    db.session.commit()
    return entry

def verify_audit_chain(case_id: int) -> dict:
    logs = AuditLog.query.filter_by(case_id=case_id).order_by(AuditLog.id.asc()).all()
    expected_prev = GENESIS_HASH
    for entry in logs:
        if entry.prev_hash != expected_prev:
            return {"chain_valid": False, "broken_at_id": entry.id, "total_entries": len(logs)}
        recomputed = _compute_entry_hash(
            entry.case_id, entry.user_id, entry.action, entry.details, entry.timestamp.replace(tzinfo=None).isoformat(), entry.prev_hash
        )
        if recomputed != entry.entry_hash:
            return {"chain_valid": False, "broken_at_id": entry.id, "total_entries": len(logs)}
        expected_prev = entry.entry_hash
    return {"chain_valid": True, "broken_at_id": None, "total_entries": len(logs)}
