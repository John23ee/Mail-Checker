def check_spf(source_ip: str, mail_from: str) -> dict:
    """Run SPF only when original SMTP connection details are supplied."""
    if not source_ip or not mail_from:
        return {"status": "NOT CHECKED", "detail": "Original connecting IP and SMTP envelope sender are required."}
    try:
        import spf
        result, explanation = spf.check2(i=source_ip, s=mail_from, h="mail-checker.local")
        normalized = str(result).upper()
        return {
            "status": normalized,
            "detail": f"SPF evaluated for {mail_from} from {source_ip}. {explanation}"
        }
    except ImportError:
        return {"status": "ERROR", "detail": "pyspf is not installed. Install dependencies from requirements.txt."}
    except Exception as exc:
        return {"status": "ERROR", "detail": f"SPF check could not be completed: {exc}"}
