"""Transactional email. In development/test no SMTP is needed: messages are logged
(and kept in `outbox` for tests). In production configure SMTP_HOST & co."""
import logging
import smtplib
from email.message import EmailMessage

from app.core.config import get_settings

log = logging.getLogger("cyberguard.email")
outbox: list[dict] = []  # inspected by tests only


def send_email(to: str, subject: str, body: str) -> None:
    s = get_settings()
    outbox.append({"to": to, "subject": subject, "body": body})
    if not s.smtp_host:
        # Dev fallback: NOT a real delivery. Never enabled silently in production.
        if s.is_production:
            log.error("SMTP not configured in production: email to %s not sent", to)
        else:
            log.warning("[DEV EMAIL] to=%s subject=%s\n%s", to, subject, body)
        return
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = s.smtp_from, to, subject
    msg.set_content(body)
    try:
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=10) as smtp:
            smtp.starttls()
            if s.smtp_user:
                smtp.login(s.smtp_user, s.smtp_password)
            smtp.send_message(msg)
    except Exception:  # never let a mail failure break the request or leak details
        log.exception("Failed to send email to %s", to)
