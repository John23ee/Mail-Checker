import streamlit as st
from analyzer.email_parser import parse_email
from analyzer.spf_checker import check_spf
from analyzer.dkim_checker import check_dkim
from analyzer.dmarc_checker import check_dmarc
from analyzer.header_analyzer import analyze_headers
from analyzer.url_analyzer import analyze_urls
from analyzer.verdict_engine import generate_verdict

st.set_page_config(page_title="Mail Checker", page_icon="✉️", layout="wide")
st.title("✉️ Mail Checker")
st.caption("Email Authentication & Phishing Investigation Tool")

st.info(
    "Upload an authorized .eml sample. Header values such as Authentication-Results "
    "are treated as reported claims, not proof. Independent SPF verification needs "
    "the original connecting IP and SMTP envelope sender."
)

uploaded = st.file_uploader("Upload an email (.eml)", type=["eml"])
with st.expander("Optional information for an independent SPF check"):
    source_ip = st.text_input("Original sending IP address", placeholder="203.0.113.10")
    mail_from = st.text_input("SMTP envelope sender (MAIL FROM)", placeholder="sender@example.com")

if uploaded:
    raw_email = uploaded.getvalue()
    parsed = parse_email(raw_email)

    st.subheader("Message overview")
    c1, c2 = st.columns(2)
    c1.metric("From", parsed["from"] or "Not found")
    c2.metric("Subject", parsed["subject"] or "Not found")
    st.write("**To:**", parsed["to"] or "Not found")
    st.write("**Date:**", parsed["date"] or "Not found")

    spf = check_spf(source_ip.strip(), mail_from.strip()) if source_ip.strip() and mail_from.strip() else {
        "status": "NOT CHECKED", "detail": "Original connecting IP and SMTP envelope sender were not provided."
    }
    dkim = check_dkim(raw_email)
    dmarc = check_dmarc(parsed["from"])
    headers = analyze_headers(parsed)
    urls = analyze_urls(parsed["urls"])
    verdict = generate_verdict(spf, dkim, dmarc, headers, urls)

    st.subheader("Authentication results")
    cols = st.columns(3)
    for col, name, result in zip(cols, ["SPF", "DKIM", "DMARC"], [spf, dkim, dmarc]):
        with col:
            col_status = result["status"]
            st.metric(name, col_status)
            st.caption(result["detail"])

    st.subheader("Header investigation")
    for finding in headers:
        st.write(("Alarm " if finding["severity"] == "warning" else "ℹ️ ") + finding["finding"])

    st.subheader("URL analysis")
    if urls:
        for item in urls:
            st.write(f"- `{item['url']}` — {item['status']}: {item['reason']}")
    else:
        st.write("No URLs found in the message.")

    st.subheader("SOC assessment")
    st.header(verdict["label"])
    st.write(verdict["summary"])
    for reason in verdict["reasons"]:
        st.write(f"- {reason}")

    report = {
        "message": {k: parsed[k] for k in ["from", "to", "subject", "date"]},
        "authentication": {"spf": spf, "dkim": dkim, "dmarc": dmarc},
        "header_findings": headers,
        "url_findings": urls,
        "assessment": verdict,
        "limitations": [
            "Authentication-Results headers are not independently trusted.",
            "SPF requires the original SMTP connecting IP and envelope sender.",
            "A passing authentication result does not prove that a message is safe."
        ]
    }
    st.download_button(
        "Download investigation report (JSON)",
        data=__import__("json").dumps(report, indent=2),
        file_name="mail_checker_report.json",
        mime="application/json"
    )
else:
    st.markdown("### Getting started")
    st.write("Upload an `.eml` file to inspect its sender, authentication, headers, and URLs.")
    st.write("You can start with one of the sample messages in the `samples` folder.")
