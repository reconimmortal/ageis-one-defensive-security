"""AEGIS ONE — Module 18: Phishing Investigation Lab Service.

Offline, safe, defensive email header & artifact analyzer.
- NEVER visits extracted URLs.
- NEVER executes attachments or scripts.
- Clearly distinguishes SPF/DKIM/DMARC authentication results from phishing risk.
"""

from __future__ import annotations

import email
import email.policy
import hashlib
import re
from typing import Dict, List, Literal, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field

MAX_RAW_EMAIL_BYTES = 512 * 1024  # 512 KB bounded limit
_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


class AttachmentMeta(BaseModel):
    filename: str
    content_type: str
    size_bytes: int
    sha256: str


class ExtractedURL(BaseModel):
    url: str
    hostname: str
    scheme: str


class PhishingAnalysisReport(BaseModel):
    subject: str
    from_header: str
    reply_to: Optional[str] = None
    return_path: Optional[str] = None
    from_reply_to_mismatch: bool
    received_hops: int
    auth_results: Dict[str, str]
    auth_disclaimer: str
    extracted_urls: List[ExtractedURL]
    attachments: List[AttachmentMeta]
    risk_score: int = Field(ge=0, le=100)
    verdict: Literal["low_risk", "suspicious", "high_risk"]
    risk_factors: List[str]
    offline_only: bool = True


def _extract_email_domain(header_value: str) -> str:
    match = re.search(r"@([A-Za-z0-9.-]+)", header_value or "")
    return match.group(1).lower() if match else ""


def _parse_auth_results(header_val: str) -> Dict[str, str]:
    results: Dict[str, str] = {"spf": "none", "dkim": "none", "dmarc": "none"}
    lower = (header_val or "").lower()
    for proto in ("spf", "dkim", "dmarc"):
        m = re.search(rf"{proto}=([a-z]+)", lower)
        if m:
            results[proto] = m.group(1)
    return results


def analyze_raw_email(raw_email: str) -> PhishingAnalysisReport:
    """Parse raw RFC 5322 email offline without visiting URLs or executing attachments."""
    encoded = raw_email.encode("utf-8", errors="replace")
    if len(encoded) > MAX_RAW_EMAIL_BYTES:
        raise ValueError(f"Email payload exceeds maximum size of {MAX_RAW_EMAIL_BYTES} bytes.")

    msg = email.message_from_bytes(encoded, policy=email.policy.default)
    subject = str(msg.get("Subject", ""))
    from_header = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", "")) or None
    return_path = str(msg.get("Return-Path", "")) or None
    received_hops = len(msg.get_all("Received") or [])

    auth_raw = " ".join(str(v) for v in (msg.get_all("Authentication-Results") or []))
    auth_results = _parse_auth_results(auth_raw)

    from_domain = _extract_email_domain(from_header)
    reply_domain = _extract_email_domain(reply_to or "")
    mismatch = bool(reply_domain and from_domain and reply_domain != from_domain)

    body_text_parts: List[str] = []
    attachments: List[AttachmentMeta] = []

    if msg.is_multipart():
        for part in msg.walk():
            disp = part.get_content_disposition()
            if disp == "attachment":
                payload = part.get_payload(decode=True)
                raw_bytes = payload if isinstance(payload, bytes) else b""
                attachments.append(
                    AttachmentMeta(
                        filename=part.get_filename() or "unnamed",
                        content_type=part.get_content_type(),
                        size_bytes=len(raw_bytes),
                        sha256=hashlib.sha256(raw_bytes).hexdigest(),
                    )
                )
            elif part.get_content_type() in ("text/plain", "text/html"):
                payload = part.get_payload(decode=True)
                if isinstance(payload, bytes):
                    body_text_parts.append(payload.decode("utf-8", errors="replace"))
    else:
        payload = msg.get_payload(decode=True)
        if isinstance(payload, bytes):
            body_text_parts.append(payload.decode("utf-8", errors="replace"))

    full_body = "\n".join(body_text_parts)
    seen_urls: set[str] = set()
    extracted_urls: List[ExtractedURL] = []
    for raw_url in _URL_RE.findall(full_body):
        clean = raw_url.rstrip(".,;)")
        if clean not in seen_urls:
            seen_urls.add(clean)
            parsed = urlparse(clean)
            extracted_urls.append(
                ExtractedURL(url=clean, hostname=(parsed.hostname or "").lower(), scheme=parsed.scheme.lower())
            )

    risk = 0
    factors: List[str] = []
    if mismatch:
        risk += 30
        factors.append(f"From domain ({from_domain}) differs from Reply-To domain ({reply_domain}).")
    for proto in ("spf", "dkim", "dmarc"):
        if auth_results[proto] in ("fail", "softfail"):
            risk += 15
            factors.append(f"{proto.upper()} result is '{auth_results[proto]}'.")
    if extracted_urls:
        risk += min(25, len(extracted_urls) * 10)
        factors.append(f"Contains {len(extracted_urls)} URL(s) (extracted offline; never visited).")
    if attachments:
        risk += 20
        factors.append(f"Contains {len(attachments)} attachment(s) (SHA-256 hashed offline; never executed).")
    if re.search(r"urgent|verify your account|suspended|password expire", f"{subject} {full_body}", re.I):
        risk += 20
        factors.append("Contains common credential-phishing urgency language.")

    risk = min(100, risk)
    verdict: Literal["low_risk", "suspicious", "high_risk"] = (
        "high_risk" if risk >= 60 else "suspicious" if risk >= 30 else "low_risk"
    )
    return PhishingAnalysisReport(
        subject=subject,
        from_header=from_header,
        reply_to=reply_to,
        return_path=return_path,
        from_reply_to_mismatch=mismatch,
        received_hops=received_hops,
        auth_results=auth_results,
        auth_disclaimer="SPF/DKIM/DMARC pass indicates sender authentication only, not that a message is safe.",
        extracted_urls=extracted_urls,
        attachments=attachments,
        risk_score=risk,
        verdict=verdict,
        risk_factors=factors,
    )


def get_sample_phishing_email() -> str:
    """Harmless offline synthetic sample email for training/testing."""
    return (
        "From: Security Notice <alerts@example.com>\r\n"
        "Reply-To: helpdesk@suspicious-lab.example.org\r\n"
        "Return-Path: <bounce@example.com>\r\n"
        "Subject: Urgent: Verify your account status\r\n"
        "Authentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail\r\n"
        "Received: from mail.example.com (198.51.100.10) by mx.example.com; Fri, 25 Dec 2026 12:00:00 +0000\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        "Your account will be suspended. Review at https://portal.example.org/verify\r\n"
    )
