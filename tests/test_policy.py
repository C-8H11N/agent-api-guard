from agent_api_guard.policy import ActionPolicy, ActionRequest, PolicyRule, evaluate_action


def test_read_only_action_is_allowed_without_confirmation():
    decision = evaluate_action(ActionRequest(name="list_users", method="GET"))
    assert decision.allowed is True
    assert decision.requires_confirmation is False


def test_delete_action_requires_specific_confirmation():
    blocked = evaluate_action(ActionRequest(name="delete_user", method="DELETE"))
    confirmed = evaluate_action(ActionRequest(name="delete_user", method="DELETE", user_confirmed=True, confirmation_token=blocked.confirmation_token))
    assert blocked.allowed is False
    assert blocked.risk_level == "critical"
    assert confirmed.allowed is True
    assert confirmed.requires_confirmation is True


def test_yaml_style_policy_can_deny_a_named_tool():
    policy = ActionPolicy(rules=[PolicyRule(name="deny-shell", tool="*shell*", action="deny")])
    decision = evaluate_action(ActionRequest(name="run_shell", method="GET"), policy)
    assert decision.allowed is False
    assert decision.policy == "deny-shell"


def test_confirmation_token_is_bound_to_the_exact_action():
    first = evaluate_action(ActionRequest(name="create_user", method="POST", target="https://api.example.com/users"))
    changed = evaluate_action(ActionRequest(name="create_admin", method="POST", target="https://api.example.com/users", user_confirmed=True, confirmation_token=first.confirmation_token))
    assert changed.allowed is False
