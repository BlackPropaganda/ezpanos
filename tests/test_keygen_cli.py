import sys
import pytest

from get_api_key import main, parse_args
from ezpanos import EzPanOS


@pytest.mark.parametrize("args,expected", [
    (["--endpoint","fw","--username","admin"], True),
    (["--endpoint","fw","--username","admin","--ca-bundle","/tmp/ca.pem"], "/tmp/ca.pem"),
    (["--endpoint","fw","--username","admin","--insecure"], False),
])
def test_keygen_cli_tls_policy(monkeypatch, capsys, args, expected):
    seen = {}
    def fake_request(cls, **kwargs):
        seen.update(kwargs)
        return "fake_key"
    monkeypatch.setattr(EzPanOS, "prompt_and_request_api_key", classmethod(fake_request))
    monkeypatch.setattr(sys, "argv", ["get_api_key.py"] + args)
    assert main() == 0
    assert seen["verify_tls"] == expected
    captured = capsys.readouterr()
    assert "fake_key" in captured.out
    if expected is False:
        assert "WARNING" in captured.err
    else:
        assert "WARNING" not in captured.err


def test_mutually_exclusive_tls_flags(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["get_api_key.py", "--ca-bundle", "ca.pem", "--insecure"])
    with pytest.raises(SystemExit):
        parse_args()
