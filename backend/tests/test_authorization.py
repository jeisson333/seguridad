import pytest

from app.core.authorization import (
    AuthorizationError,
    active_scan_enabled,
    assert_active_scan_allowed,
)
from app.models.schemas import ScanProfile, ScanRequest


def test_active_without_authorization_raises():
    req = ScanRequest(url="https://example.com", profile=ScanProfile.ACTIVE, authorized=False)
    with pytest.raises(AuthorizationError):
        assert_active_scan_allowed(req)
    assert active_scan_enabled(req) is False


def test_active_with_authorization_allowed():
    req = ScanRequest(url="https://example.com", profile=ScanProfile.ACTIVE, authorized=True)
    assert_active_scan_allowed(req)  # no raise
    assert active_scan_enabled(req) is True


def test_passive_never_needs_authorization():
    req = ScanRequest(url="https://example.com", profile=ScanProfile.PASSIVE)
    assert_active_scan_allowed(req)
    assert active_scan_enabled(req) is False
