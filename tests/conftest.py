"""Shared request doubles for deterministic network-free tests."""
from __future__ import annotations

from dataclasses import dataclass
import requests


@dataclass
class FakeResponse:
    body: bytes
    status_code: int = 200
    closed: bool = False

    @property
    def content(self):
        return self.body

    @property
    def text(self):
        return self.body.decode("utf-8")

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size=65536):
        yield self.body

    def close(self):
        self.closed = True


class FakeSession:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.responses.pop(0)
