from analyzer.spf_checker import check_spf
from analyzer.dmarc_checker import check_dmarc

def test_spf_requires_smtp_context():
    result = check_spf("", "")
    assert result["status"] == "NOT CHECKED"

def test_dmarc_requires_from_domain():
    result = check_dmarc("")
    assert result["status"] == "NOT CHECKED"
