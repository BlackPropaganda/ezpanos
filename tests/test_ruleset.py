import pytest
from ezpanos.ruleset import (RuleManager, RuleScope, SecurityRule, simulate_rules)


class Client:
    def __init__(self):
        self.calls = []
        self.response = {"response": {"status": "success", "result": {"rules": {"entry": {"name": "alpha", "from": {"member": "trust"}, "to": {"member": "untrust"}, "source": {"member": "10.0.0.0/8"}, "destination": {"member": "any"}, "application": {"member": "web-browsing"}, "service": {"member": "service-http"}, "action": "allow"}}}}}

    def execute(self, **kwargs):
        self.calls.append(kwargs)
        return self.response


def test_rule_scope_explicitly_limits_panorama():
    assert RuleScope.panorama("edge", tier="pre").rules_xpath().endswith("/pre-rulebase/security/rules")
    assert "/device-group/" in RuleScope.panorama("edge", tier="post").rules_xpath()
    assert RuleScope.panorama().rules_xpath().startswith("/config/shared/")
    with pytest.raises(ValueError):
        RuleScope("firewall", "vsys1", tier="pre")
    with pytest.raises(ValueError):
        RuleScope.panorama("edge", tier="local")


def test_rule_xml_escapes_injected_fields():
    rule = SecurityRule(name="foo'bar", description="A & B < C")
    xml = __import__("xml.etree.ElementTree", fromlist=["ElementTree"]).tostring(rule.to_element(), encoding="unicode")
    assert "A &amp; B &lt; C" in xml
    assert "foo'bar" in xml


def test_plan_is_nonmutating_and_apply_requires_confirmation():
    c = Client()
    rules = RuleManager(c)
    plan = rules.plan_create(SecurityRule("new"))
    assert plan.preview()["requires_confirmation"] is True
    assert plan.preview()["commits"] is False
    assert not c.calls
    with pytest.raises(PermissionError):
        rules.apply(plan)
    assert not c.calls
    assert len(rules.apply(plan, confirm=True)) == 1
    assert c.calls[0]["api_action"] == "set"


def test_list_and_safe_updates():
    c = Client()
    rules = RuleManager(c)
    assert rules.list()[0].name == "alpha"
    plan = rules.plan_members("alpha", "from_zones", add=["dmz"], remove=["trust"])
    assert len(plan.changes) == 1
    assert plan.changes[0].action == "edit"
    assert "<member>dmz</member>" in plan.changes[0].element
    assert "<member>trust</member>" not in plan.changes[0].element
    assert rules.plan_disable("alpha").changes[0].action == "edit"
    assert rules.plan_clone("alpha", "beta").changes[0].action == "set"


def test_move_validation():
    rules = RuleManager(Client())
    with pytest.raises(ValueError):
        rules.plan_move("a", where="before")
    with pytest.raises(ValueError):
        rules.plan_move("a", where="top", anchor="b")
    p = rules.plan_move("a", where="after", anchor="b")
    assert p.changes[0].extra == {"where": "after", "dst": "b"}


def test_unknown_policy_is_not_falsely_allowed():
    rules = [SecurityRule("first", sources=("object-not-resolved",)),
             SecurityRule("second", sources=("any",), services=("service-http",))]
    result = simulate_rules(rules, source_ip="10.1.1.1", destination_ip="8.8.8.8",
                            from_zone="trust", to_zone="untrust", application="ssl", service="service-http")
    assert result["outcome"] == "unknown"
    allowed = simulate_rules([SecurityRule("a", services=("service-http",), action="allow")],
                             source_ip="10.1.1.1", destination_ip="8.8.8.8",
                             from_zone="trust", to_zone="untrust", application="web-browsing", service="service-http")
    assert allowed["outcome"] == "allow"


def test_default_rule_action_is_deny_and_clone_refuses_unknown_attributes():
    assert SecurityRule("default").action == "deny"
    c = Client()
    c.response["response"]["result"]["rules"]["entry"]["source-user"] = {"member": "any"}
    with pytest.raises(NotImplementedError):
        RuleManager(c).plan_clone("alpha", "beta")


def test_member_edits_require_sequences_not_strings():
    with pytest.raises(TypeError):
        RuleManager(Client()).plan_members("alpha", "sources", add="10.0.0.0/8")
