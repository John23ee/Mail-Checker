import dns.resolver
from email.utils import parseaddr

def _domain_from_address(address: str) -> str:
    _, parsed = parseaddr(address or "")
    if "@" not in parsed:
        return ""
    return parsed.rsplit("@", 1)[1].strip().strip(">").lower()

def check_dmarc(from_address: str) -> dict:
    domain = _domain_from_address(from_address)
    if not domain:
        return {"status": "NOT CHECKED", "detail": "A valid From address/domain was not found."}
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
        records = ["".join(part.decode() if isinstance(part, bytes) else str(part) for part in r.strings) for r in answers]
        record = next((r for r in records if r.lower().startswith("v=dmarc1")), None)
        if not record:
            return {"status": "NONE", "detail": f"No DMARC record was found for {domain}."}
        policy = "not specified"
        for item in record.split(";"):
            item = item.strip()
            if item.startswith("p="):
                policy = item[2:]
        return {"status": "RECORD FOUND", "detail": f"DMARC record found for {domain}; policy={policy}. This checks DNS policy presence, not message DMARC alignment/pass."}
    except Exception as exc:
        return {"status": "ERROR", "detail": f"DMARC DNS lookup could not be completed: {exc}"}
