from analyzer.email_parser import parse_email

def test_parse_basic_message():
    raw = b"From: Analyst <analyst@example.com>\r\nTo: soc@example.net\r\nSubject: Test\r\n\r\nPlease review https://example.com/login"
    result = parse_email(raw)
    assert result["from"] == "analyst@example.com"
    assert result["subject"] == "Test"
    assert "https://example.com/login" in result["urls"]
