"""Privacy helpers: hashing, masking and redaction applied at ingest.

Rule: nothing downstream of a collector ever sees a plain-text password, and emails are stored
only as hashes plus a masked display form.
"""
from __future__ import annotations

import hashlib
import re

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
# email:password or email;password or email|password "combo" lines
COMBO_RE = re.compile(r"(\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b)\s*[:;|]\s*(\S+)")


def normalise_email(email: str) -> str:
    return email.strip().lower()


def email_sha256(email: str) -> str:
    """Storage identifier for an email (never store the address itself in exposures)."""
    return hashlib.sha256(normalise_email(email).encode()).hexdigest()


def email_sha1(email: str) -> str:
    """Halt Check identifier: SHA-1 hex, upper case, split into a 5-char prefix and 35-char suffix."""
    return hashlib.sha1(normalise_email(email).encode()).hexdigest().upper()


def k_anon_split(email: str) -> tuple[str, str]:
    h = email_sha1(email)
    return h[:5], h[5:]


def mask_email(email: str) -> str:
    local, _, domain = normalise_email(email).partition("@")
    if not domain:
        return "***"
    head = local[0] if local else "*"
    return f"{head}***@{domain}"


def password_strength_class(pw: str) -> str:
    """Coarse class only; the password itself is discarded."""
    classes = sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if len(pw) >= 12 and classes >= 3:
        return "strong"
    if len(pw) >= 8 and classes >= 2:
        return "medium"
    return "weak"


def redact(text: str) -> str:
    """Replace combo passwords with a marker and mask emails. Used on every excerpt we keep."""
    text = COMBO_RE.sub(lambda m: f"{mask_email(m.group(1))}:[REDACTED-{password_strength_class(m.group(2)).upper()}]", text)
    text = EMAIL_RE.sub(lambda m: mask_email(m.group(0)), text)
    return text
