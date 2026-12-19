"""Bounded parsing of untrusted mail. Returns text for review only."""

from email import message_from_bytes
from email.policy import default as email_policy


def plain_message(raw: bytes, host: str, uid: bytes):
    if len(raw) > 120_000:
        return None
    try:
        message = message_from_bytes(raw, policy=email_policy)
        subject = str(message.get("subject", ""))[:300]
        sender = str(message.get("from", ""))[:300]
        message_id = (
            str(message.get("message-id", ""))[:300] or f"{host}:{uid.decode()}"
        )
        if message.is_multipart():
            parts = []
            for part in message.walk():
                if (
                    part.get_content_type() == "text/plain"
                    and part.get_content_disposition() != "attachment"
                ):
                    parts.append(str(part.get_content()))
            body = "\n".join(parts)
        elif message.get_content_type() == "text/plain":
            body = str(message.get_content())
        else:
            return None
        body = body[:100_000]
        return subject, sender, body, message_id
    except Exception:
        # Broken MIME, encodings and headers are untrusted input. Skip this one message.
        return None
