"""Integration checks for the patched original EzPanOS class (no live device)."""
import pytest
pytest.importorskip("ezpanos.ezpanos", reason="Requires the patched upstream repository")
from ezpanos import EzPanOS, PanosAPIError
from conftest import FakeResponse, FakeSession


def test_execute_uses_hardened_transport():
    session = FakeSession(FakeResponse(b"<response status='success'><result><uptime>42</uptime></result></response>"))
    client = EzPanOS("fw.example.com", api_key="secret-key", connect_on_init=False,
                     transport_session=session)
    data = client.execute("show system info")
    assert data["response"]["result"]["uptime"] == "42"
    url, kwargs = session.calls[0]
    assert "secret-key" not in url and "show" not in url
    assert kwargs["headers"]["X-PAN-KEY"] == "secret-key"
    assert "show" in kwargs["data"]["cmd"]
    assert kwargs["verify"] is True


def test_api_error_does_not_return_none():
    client = EzPanOS("fw", api_key="key", connect_on_init=False,
                     transport_session=FakeSession(FakeResponse(b"<response status='error' code='7'/>")))
    with pytest.raises(PanosAPIError):
        client.execute("show system info")


def test_rule_manager_mixin_exists():
    c = EzPanOS("fw", api_key="key", connect_on_init=False)
    assert hasattr(c.rules, "plan_create")
    assert hasattr(c, "synthetic_route")
