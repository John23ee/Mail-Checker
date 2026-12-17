def generate_verdict(spf: dict, dkim: dict, dmarc: dict, headers: list, urls: list) -> dict:
    reasons = []
    risk = 0

    if spf.get("status") in {"FAIL", "SOFTFAIL"}:
        risk += 2
        reasons.append(f"SPF result: {spf['status']}.")
    if dkim.get("status") == "FAIL":
        risk += 2
        reasons.append("DKIM verification failed.")
    if dmarc.get("status") == "NONE":
        risk += 1
        reasons.append("No DMARC DNS record was found for the visible From domain.")
    for item in headers:
        if item.get("severity") == "warning":
            risk += 1
            reasons.append(item["finding"])
    flagged_urls = [u for u in urls if u["status"] == "REVIEW"]
    if flagged_urls:
        risk += min(2, len(flagged_urls))
        reasons.append(f"{len(flagged_urls)} URL(s) triggered basic review heuristics.")

    checked = [spf.get("status"), dkim.get("status"), dmarc.get("status")]
    if all(x in {"NOT CHECKED", "ERROR"} for x in checked) and not headers and not urls:
        return {"label": "INCONCLUSIVE", "summary": "There is not enough usable evidence to assess this message.", "reasons": ["Authentication checks were unavailable."]}

    if risk >= 5:
        label, summary = "LIKELY PHISHING", "Several indicators were identified. Review the evidence and investigate the message before taking action."
    elif risk >= 2:
        label, summary = "SUSPICIOUS", "Some indicators require further investigation. The findings do not independently prove phishing."
    elif spf.get("status") == "NOT CHECKED" and dkim.get("status") in {"ERROR", "FAIL"}:
        label, summary = "INCONCLUSIVE", "The available evidence is incomplete. Additional message and SMTP context is needed."
    else:
        label, summary = "NO STRONG INDICATORS FOUND", "No strong indicators were identified by the checks performed. This does not guarantee the email is legitimate."

    if not reasons:
        reasons.append("No high-risk indicators were identified by the implemented checks.")
    return {"label": label, "summary": summary, "reasons": reasons}
