from agent_api_guard import Guard


def test_sanitizer_preserves_json_shape():
    payload = {"content": [{"type": "text", "text": "sk-ant-abcdefghijklmnopqrstuvwxyz123456"}]}
    result = Guard().scan_json(payload)

    assert isinstance(result.sanitized, dict)
    assert result.sanitized["content"][0]["type"] == "text"
    assert "REDACTED_SECRET" in result.sanitized["content"][0]["text"]
