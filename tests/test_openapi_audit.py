from agent_api_guard.openapi_audit import audit_openapi


def test_openapi_audit_flags_unauthenticated_mutation_and_http_server():
    spec = {
        "openapi": "3.1.0",
        "info": {"title": "Unsafe demo", "version": "1"},
        "servers": [{"url": "http://api.example.com"}],
        "paths": {
            "/users/{id}": {
                "delete": {
                    "parameters": [{"name": "id", "in": "path", "schema": {"type": "string"}}],
                    "responses": {"204": {"description": "deleted"}},
                }
            }
        },
    }
    result = audit_openapi(spec)
    ids = {finding.id for finding in result.findings}
    assert result.blocked is True
    assert {"OAS002", "OAS004", "OAS006", "OAS007", "OAS010"}.issubset(ids)
    assert result.sanitized["operations"] == 1


def test_openapi_audit_accepts_a_constrained_authenticated_read_operation():
    spec = {
        "openapi": "3.1.0",
        "info": {"title": "Safe demo", "version": "1"},
        "servers": [{"url": "https://api.example.com"}],
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "security": [{"bearer": []}],
        "paths": {"/health": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }
    result = audit_openapi(spec)
    assert result.blocked is False
    assert result.risk_score == 0
