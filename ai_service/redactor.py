import re

PATTERNS = {
    # Skip 12-digit numbers prefixed by UTR / Ref / Txn so payment evidence stays intact
    "AADHAAR": re.compile(r"(?<!UTR\s)(?<!UTR:\s)(?<!Ref\s)(?<!Txn\s)\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b", re.IGNORECASE),
    "PAN": re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
    "CARD_OR_ACCT": re.compile(r"\b\d{13,18}\b"),
}

def redact_text(text: str) -> tuple[str, int]:
    count = 0
    for label, pattern in PATTERNS.items():
        def _repl(match):
            nonlocal count
            count += 1
            return f"[{label}_{count}]"
        text = pattern.sub(_repl, text)
    return text, count
