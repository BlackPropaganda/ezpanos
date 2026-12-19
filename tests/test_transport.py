import pytest
from ezpanos.transport import (PanosTransport, PanosTransportError,
                               PanosResponseError, PanosAPIError)
from conftest import FakeSession, FakeResponse


def test_secrets_never_appear_in_url():
    session = FakeSession(FakeResponse(b"<response status='success'><result/></response>"))
    t = PanosTransport("fw.example.com", session=session)
    t.xml({"type": "op", "cmd": "<show/>"}, api_key="TOP_SECRET")
    url, options = session.calls[0]
    assert url == "https://fw.example.com/api/"
    assert "TOP_SECRET" not in url
    assert options["headers"]["X-PAN-KEY"] == "TOP_SECRET"
    assert options["verify"] is True
    assert options["timeout"] == 30.0


def test_keygen_uses_post_body_not_query():
    session = FakeSession(FakeResponse(b"<response status='success'><result><key>abc</key></result></response>"))
    t = PanosTransport("10.0.0.1", session=session)
    assert t.keygen("admin", "SECRET") == "abc"
    url, options = session.calls[0]
    assert "SECRET" not in url and "admin" not in url
    assert options["data"]["password"] == "SECRET"
    assert options["data"]["type"] == "keygen"


def test_explicit_ca_bundle():
    session = FakeSession(FakeResponse(b"<config/>"))
    t = PanosTransport("fw", verify_tls="/etc/ssl/custom.pem", session=session)
    t.xml({"type": "export"})
    assert session.calls[0][1]["verify"] == "/etc/ssl/custom.pem"


def test_api_rejection_raises():
    t = PanosTransport("fw", session=FakeSession(FakeResponse(b'<response status="error" code="7"><msg>access denied</msg></response>')))
    with pytest.raises(PanosAPIError) as err:
        t.xml({"type": "op"})
    assert err.value.code == "7"


def test_http_error_raises_explicit_type():
    t = PanosTransport("fw", session=FakeSession(FakeResponse(b"bad", 403)))
    with pytest.raises(PanosTransportError):
        t.xml({"type": "op"})


def test_invalid_xml_detected():
    t = PanosTransport("fw", session=FakeSession(FakeResponse(b"<bad")))
    with pytest.raises(PanosResponseError):
        t.xml({"type": "op"})


def test_no_secret_param_and_valid_endpoint():
    with pytest.raises(ValueError):
        PanosTransport("https://fw.example")
    with pytest.raises(ValueError):
        PanosTransport("fw?key=123")
    with pytest.raises(ValueError):
        PanosTransport("fw").xml({"type": "op", "key": "secret"})


def test_streamed_export_is_checked_and_closed():
    response = FakeResponse(b"<config><shared/></config>")
    session = FakeSession(response)
    t = PanosTransport("fw", session=session)
    assert b"<config>" in t.export_configuration(api_key="key")
    assert response.closed
    assert session.calls[0][1]["stream"] is True


def test_no_automatic_retry_on_error():
    session = FakeSession(FakeResponse(b"bad", 503), FakeResponse(b"<config/>"))
    with pytest.raises(PanosTransportError):
        PanosTransport("fw", session=session).xml({"type": "config", "action": "delete"})
    assert len(session.calls) == 1
