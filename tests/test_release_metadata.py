from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_mit_license_and_package_metadata():
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    metadata = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert license_text.startswith("MIT License")
    assert "Copyright (c) 2025-2026 Noah Black" in license_text
    assert 'license = "MIT"' in metadata
    assert 'requires-python = ">=3.10"' in metadata


def test_no_insecure_transport_in_public_core():
    source = (ROOT / "src/ezpanos/ezpanos.py").read_text(encoding="utf-8")
    assert "verify=False" not in source
    assert "requests.get(" not in source
    assert "requests.post(" not in source
    assert "PanosTransport(" in source
