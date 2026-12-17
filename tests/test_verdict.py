from analyzer.verdict_engine import generate_verdict

def test_verdict_returns_assessment():
    result = generate_verdict(
        {"status": "NOT CHECKED", "detail": ""},
        {"status": "PASS", "detail": ""},
        {"status": "RECORD FOUND", "detail": ""},
        [],
        []
    )
    assert "label" in result
    assert "summary" in result
    assert isinstance(result["reasons"], list)
