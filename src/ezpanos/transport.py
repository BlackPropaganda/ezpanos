"""Hardened PAN-OS XML API transport, with explicit failure semantics.

Authentication material stays out of URLs. TLS verification is on by default.
No transport-level automatic retries are performed; callers must explicitly
judge idempotence before retrying a configuration operation.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import xml.etree.ElementTree as ET

import requests


class PanosError(RuntimeError):
    """Base exception for API and transport errors."""


class PanosTransportError(PanosError):
    """HTTPS, TLS, or HTTP failure (sensitive request content is not included)."""


class PanosAPIError(PanosError):
    """PAN-OS explicitly rejected a request."""

    def __init__(self, message: str, code: str | None = None):
        super().__init__(message)
        self.code = code


class PanosResponseError(PanosError):
    """PAN-OS returned an invalid or unexpected XML response."""


def check_response(payload: bytes) -> None:
    try:
        root = ET.fromstring(payload)
    except ET.ParseError as exc:
        raise PanosResponseError("PAN-OS returned invalid XML") from exc
    if root.tag == "response" and root.attrib.get("status", "").lower() == "error":
        # Avoid reflecting untrusted response bodies into logs; codes can be
        # inspected programmatically without leaking request parameters.
        code = root.attrib.get("code")
        raise PanosAPIError("PAN-OS API rejected the request", code)


@dataclass
class PanosTransport:
    endpoint: str
    verify_tls: bool | str = True
    timeout: float = 30.0
    session: Any = None

    def __post_init__(self) -> None:
        if not isinstance(self.endpoint, str) or not self.endpoint.strip():
            raise ValueError("endpoint must be a non-empty host[:port]")
        if any(c in self.endpoint for c in "/?@#") or "://" in self.endpoint:
            raise ValueError("endpoint must be a host[:port], not a URL")
        if not isinstance(self.verify_tls, (bool, str)) or self.verify_tls == "":
            raise ValueError("verify_tls must be a bool or a non-empty CA bundle path")
        if self.timeout <= 0:
            raise ValueError("timeout must be positive")
        if self.session is None:
            self.session = requests.Session()

    @property
    def url(self) -> str:
        return f"https://{self.endpoint}/api/"

    def request(self, params: dict[str, Any], *, api_key: str | None = None,
                timeout: float | None = None, stream: bool = False) -> requests.Response:
        if "key" in params:
            raise ValueError("API keys must be provided via api_key, never in request parameters")
        effective_timeout = self.timeout if timeout is None else float(timeout)
        if effective_timeout <= 0:
            raise ValueError("timeout must be positive")
        body = {str(k): str(v) for k, v in params.items() if v is not None}
        headers = {"Accept": "application/xml", "Content-Type": "application/x-www-form-urlencoded"}
        if api_key:
            headers["X-PAN-KEY"] = api_key
        try:
            response = self.session.post(
                self.url, data=body, headers=headers,
                timeout=effective_timeout, verify=self.verify_tls,
                stream=stream,
            )
            response.raise_for_status()
        except requests.RequestException as exc:
            raise PanosTransportError("PAN-OS HTTPS request failed") from exc
        if not stream:
            try:
                check_response(response.content)
            except PanosError:
                response.close()
                raise
        return response

    def xml(self, params: dict[str, Any], *, api_key: str | None = None,
            timeout: float | None = None) -> str:
        response = self.request(params, api_key=api_key, timeout=timeout)
        try:
            return response.text
        finally:
            response.close()

    def keygen(self, username: str, password: str, *, timeout: float | None = None) -> str:
        if not username or not password:
            raise ValueError("username and password are required")
        response = self.request({"type": "keygen", "user": username, "password": password},
                                timeout=timeout)
        try:
            key = ET.fromstring(response.content).findtext(".//key")
        except ET.ParseError as exc:
            raise PanosResponseError("Invalid XML in key-generation response") from exc
        finally:
            response.close()
        if not key or not key.strip():
            raise PanosResponseError("Key-generation response contained no API key")
        return key.strip()

    def export_configuration(self, *, api_key: str, timeout: float | None = None) -> bytes:
        response = self.request({"type": "export", "category": "configuration"},
                                api_key=api_key, timeout=timeout, stream=True)
        try:
            payload = b"".join(part for part in response.iter_content(chunk_size=65536) if part)
            check_response(payload)
            return payload
        except requests.RequestException as exc:
            raise PanosTransportError("Configuration export stream failed") from exc
        finally:
            response.close()
