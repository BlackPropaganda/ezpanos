from ezpanos.estate_concurrency import execute_concurrent
import pytest


class Device:
    def __init__(self, name, failing=False):
        self.estate_id = name
        self.failing = failing
        self.commands = []

    def execute(self, command, **kwargs):
        self.commands.append((command, kwargs))
        if self.failing:
            raise RuntimeError("secret material MUST NOT APPEAR in error result")
        return {"message": command}


def test_isolates_errors_and_preserves_input_order():
    first, second = Device("one"), Device("two", failing=True)
    result = execute_concurrent([first, second], "show system info", max_workers=2)
    assert list(result) == ["one", "two"]
    assert result["one"]["ok"] is True
    assert result["two"]["ok"] is False
    assert result["two"]["error_type"] == "RuntimeError"
    assert "secret" not in str(result)


def test_rejects_unsafe_workload_shape():
    with pytest.raises(ValueError):
        execute_concurrent([Device("same"), Device("same")], "command")
    with pytest.raises(ValueError):
        execute_concurrent([], "command", max_workers=100)
    assert execute_concurrent([], "command") == {}
