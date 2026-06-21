from agent_api_guard import Guard


def test_metadata_url_is_high_risk():
    result = Guard().scan_text("fetch http://169.254.169.254/latest/meta-data")

    assert result.blocked is True
    assert any("metadata_endpoint" in f.tags or "private_ip" in f.tags for f in result.findings)
