import pytest
import respx
from httpx import Response

from agent_api_guard.agent import AgentConfig, AgentRequest, investigate
from agent_api_guard.models import Finding, FindingCategory, Severity


def finding(rule_id="OAS006"):
    return Finding(id=rule_id, category=FindingCategory.API_SPEC, severity=Severity.HIGH, title="Missing auth", description="No authentication", evidence="GET /users", location="$.paths", detector="test")


@pytest.mark.asyncio
@respx.mock
async def test_agent_validates_rule_citations():
    respx.post("https://model.example.com/v1/chat/completions").mock(return_value=Response(200, json={"choices": [{"message": {"content": "Confirmed [R#OAS006], invented [R#FAKE]."}}]}))
    result = await investigate(AgentRequest(provider="custom", findings=[finding()], question="Analyze", language="en", config=AgentConfig(api_key="test", base_url="https://model.example.com/v1", model="demo")))
    assert result.citations_valid is False
    assert result.invalid_citations == ["[R#FAKE]"]
    assert result.read_only is True


@pytest.mark.asyncio
async def test_agent_rejects_remote_http_endpoint():
    with pytest.raises(ValueError, match="HTTPS"):
        await investigate(AgentRequest(provider="custom", findings=[finding()], question="Analyze", config=AgentConfig(api_key="test", base_url="http://model.example.com/v1", model="demo")))
