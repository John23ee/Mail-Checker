def check_dkim(raw_email: bytes) -> dict:
    try:
        import dkim
        verifier = dkim.DKIM(raw_email)
        valid = verifier.verify()
        if valid:
            return {"status": "PASS", "detail": "At least one DKIM signature was successfully verified."}
        return {"status": "FAIL", "detail": "DKIM verification failed or no usable valid signature was found."}
    except ImportError:
        return {"status": "ERROR", "detail": "dkimpy is not installed. Install dependencies from requirements.txt."}
    except Exception as exc:
        return {"status": "ERROR", "detail": f"DKIM verification could not be completed: {exc}"}
