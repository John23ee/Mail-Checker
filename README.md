# Mail Checker
### Email Authentication & Phishing Investigation Tool

Mail Checker is a Python-based project developed to help investigate suspicious emails and identify potential email spoofing and phishing indicators.

The main focus is analyzing email authentication protocols (SPF, DKIM, and DMARC), inspecting email headers, and identifying inconsistencies in sender information.

The idea is to provide a simple tool that helps SOC analysts understand what can be verified about an email and which indicators need more investigation.

## Features

- **Email parsing:** Reads `.eml` files and extracts common headers and message content.
- **SPF check:** Runs an SPF check when the original sending IP and SMTP envelope sender are provided.
- **DKIM verification:** Attempts to verify the DKIM signature using the original message.
- **DMARC DNS lookup:** Checks whether the visible From domain publishes a DMARC record.
- **Header analysis:** Reviews From, Reply-To, Return-Path, Received, and Message-ID.
- **URL analysis:** Extracts URLs and flags a few basic characteristics for manual review.
- **Verdict generation:** Combines findings into an assessment with supporting reasons.
- **JSON report:** Exports the investigation results.

## Important notes about authentication

An `.eml` file does not normally contain all the information needed to independently verify every email authentication protocol.

- **SPF** requires the original SMTP connecting IP and envelope sender (MAIL FROM). These are not reliably available from a saved message alone.
- **DKIM** verification uses the original signed message and the public key published in DNS.
- **DMARC** requires evaluating SPF/DKIM results and their alignment with the visible From domain. This project currently checks whether a DMARC DNS record exists; it does not claim to perform a complete DMARC evaluation.
- `Authentication-Results` headers are reported results. They should only be trusted when they were added by a known, trusted receiving mail server.

A passing SPF, DKIM, or DMARC result does not guarantee that an email is safe. A compromised legitimate account can still send phishing messages.

## Possible assessments

- **LIKELY PHISHING:** Several indicators were identified and the message needs prompt investigation.
- **SUSPICIOUS:** One or more indicators require review.
- **NO STRONG INDICATORS FOUND:** The implemented checks did not identify strong indicators. This is not a guarantee that the email is legitimate.
- **INCONCLUSIVE:** There is not enough usable information to reach an assessment.

## Project structure

```text
Mail-Checker/
├── app.py
├── analyzer/
│   ├── __init__.py
│   ├── email_parser.py
│   ├── spf_checker.py
│   ├── dkim_checker.py
│   ├── dmarc_checker.py
│   ├── header_analyzer.py
│   ├── url_analyzer.py
│   └── verdict_engine.py
├── samples/
├── reports/
├── tests/
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md
```

## Installation

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/Mail-Checker.git
cd Mail-Checker
```

Create and activate a virtual environment.

**Windows:**
```bash
python -m venv venv
venv\Scripts\activate
```

**Linux:**
```bash
python3 -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Run the application

```bash
streamlit run app.py
```

Upload an authorized `.eml` sample through the page. For an SPF check, provide the original connecting IP and SMTP envelope sender if those details are available from the receiving mail system.

## Testing

Run the tests with:

```bash
pytest
```

## Current limitations

- SPF cannot be independently checked from an `.eml` file without SMTP transaction details.
- The DMARC module currently checks DNS record presence and policy; full DMARC alignment evaluation is not yet implemented.
- URL checks are simple heuristics, not reputation lookups or a guarantee of safety.
- The verdict is an aid for investigation, not a replacement for analyst judgment.
- Do not upload confidential or personal emails to an environment you do not control.

## Project goal

I developed Mail Checker to practice email security investigation and understand how email authentication protocols help reduce sender spoofing. It is also a practical way to apply Python to common SOC analysis tasks.

## Disclaimer

This project is intended for education and authorized defensive security investigations. Use email samples that you own or have permission to analyze.
