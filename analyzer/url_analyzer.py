from urllib.parse import urlparse
import ipaddress

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "rb.gy"}

def analyze_urls(urls: list) -> list:
    results = []
    for url in urls:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        reasons = []
        if parsed.scheme != "https":
            reasons.append("URL does not use HTTPS")
        if host in SHORTENERS:
            reasons.append("URL uses a known link-shortening domain")
        try:
            ipaddress.ip_address(host)
            reasons.append("URL uses an IP address instead of a domain name")
        except ValueError:
            pass
        if "@" in parsed.netloc:
            reasons.append("URL contains user-info syntax that may confuse readers")
        results.append({
            "url": url,
            "status": "REVIEW" if reasons else "NO BASIC FLAG",
            "reason": "; ".join(reasons) if reasons else "No basic URL heuristic was triggered; this does not establish that the URL is safe."
        })
    return results
