from email.utils import parseaddr

def _address(value):
    return parseaddr(value or "")[1].lower()

def _domain(address):
    return address.rsplit("@", 1)[1] if "@" in address else ""

def analyze_headers(parsed: dict) -> list:
    findings = []
    from_addr = (parsed.get("from") or "").lower()
    reply_to = _address(parsed.get("reply_to", ""))
    return_path = _address(parsed.get("return_path", ""))

    if reply_to and from_addr and reply_to != from_addr:
        findings.append({
            "severity": "warning",
            "finding": f"Reply-To ({reply_to}) differs from From ({from_addr}). This can be legitimate, but should be reviewed."
        })
    if return_path and from_addr and _domain(return_path) != _domain(from_addr):
        findings.append({
            "severity": "warning",
            "finding": f"Return-Path domain ({_domain(return_path)}) differs from From domain ({_domain(from_addr)}). This is not automatically malicious."
        })
    if not parsed.get("received"):
        findings.append({"severity": "warning", "finding": "No Received headers were found in the supplied message."})
    if not parsed.get("message_id"):
        findings.append({"severity": "info", "finding": "Message-ID header is missing."})
    if parsed.get("authentication_results"):
        findings.append({
            "severity": "info",
            "finding": "Authentication-Results header(s) are present. Treat them as claims unless they were added by a trusted receiving system."
        })
    else:
        findings.append({"severity": "info", "finding": "No Authentication-Results header was found."})
    if not findings:
        findings.append({"severity": "info", "finding": "No basic sender-header inconsistencies were identified."})
    return findings
