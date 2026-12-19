"""Bounded concurrent estate operations, with per-device result isolation."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Iterable


def execute_concurrent(devices: Iterable[Any], command: str, *, max_workers: int = 4,
                       **kwargs: Any) -> dict[str, dict[str, Any]]:
    """Return one result per device; never retry an operation automatically.

    Each device must use its own EzPanOS transport/session. Failures are
    represented as failure types, not exception messages that could contain
    sensitive operational information. No operations are automatically committed.
    """
    if not isinstance(max_workers, int) or not 1 <= max_workers <= 32:
        raise ValueError("max_workers must be an integer between 1 and 32")
    selected = list(devices)
    if not selected:
        return {}
    names = [str(getattr(dev, "estate_id", getattr(dev, "endpoint", f"device-{i}")))
             for i, dev in enumerate(selected)]
    if len(names) != len(set(names)):
        raise ValueError("Duplicate estate identifiers prevent reliable result correlation")

    def run(device: Any) -> Any:
        return device.execute(command=command, **kwargs)

    results: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=min(max_workers, len(selected))) as pool:
        by_future = {pool.submit(run, device): name for device, name in zip(selected, names)}
        for future in as_completed(by_future):
            name = by_future[future]
            try:
                results[name] = {"ok": True, "response": future.result(), "error_type": None}
            except Exception as exc:
                results[name] = {"ok": False, "response": None, "error_type": type(exc).__name__}
    return {name: results[name] for name in names}
