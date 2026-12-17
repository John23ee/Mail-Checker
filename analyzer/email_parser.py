from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import urlparse
import re

URL_PATTERN = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)

def parse_email(raw_email: bytes) -> dict:
    msg = BytesParser(policy=policy.default).parsebytes(raw_email)

    body_parts = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_maintype() == "text":
                try:
                    body_parts.append(part.get_content())
                except Exception:
                    payload = part.get_payload(decode=True) or b""
                    body_parts.append(payload.decode("utf-8", errors="replace"))
    else:
        try:
            body_parts.append(msg.get_content())
        except Exception:
            payload = msg.get_payload(decode=True) or b""
            body_parts.append(payload.decode("utf-8", errors="replace"))

    body = "\n".join(str(x) for x in body_parts)
    urls = sorted(set(URL_PATTERN.findall(body)))

    from_header = msg.get("From", "")
    _, from_address = parseaddr(str(from_header))
    return {
        "from": from_address or str(from_header),
        "from_header": str(from_header),
        "to": str(msg.get("To", "")),
        "subject": str(msg.get("Subject", "")),
        "date": str(msg.get("Date", "")),
        "return_path": str(msg.get("Return-Path", "")),
        "reply_to": str(msg.get("Reply-To", "")),
        "received": [str(v) for v in msg.get_all("Received", [])],
        "message_id": str(msg.get("Message-ID", "")),
        "authentication_results": [str(v) for v in msg.get_all("Authentication-Results", [])],
        "urls": urls,
        "body": body,
        "raw_message": msg,
    }
