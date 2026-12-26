"""get_access_token returns invalid_client for malformed client assertions and tool keys."""
import base64
import json
from unittest.mock import patch

import pytest

from lti1p3platform.exceptions import InvalidClientAssertion, InvalidJwtToken
from lti1p3platform.registration import Registration

from .platform_config import PlatformConf, TOOL_PRIVATE_KEY_PEM
from .test_ltiplatform_coverage import _make_valid_assertion, _token_request


def _b64url(data):
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


def test_get_access_token_array_header_is_invalid_client():
    platform = PlatformConf()
    assertion = f"{_b64url(['RS256'])}.{_b64url({'iss': 'x'})}.c2ln"
    with pytest.raises(InvalidClientAssertion) as exc_info:
        platform.get_access_token(_token_request(assertion))
    assert isinstance(exc_info.value.__cause__, InvalidJwtToken)


@pytest.mark.parametrize(
    "key_set", [{"no_keys": []}, ["not", "an", "object"], {"keys": "x"}]
)
def test_get_access_token_malformed_key_set_is_invalid_client(key_set):
    platform = PlatformConf()
    with patch.object(platform, "get_tool_key_set", return_value=key_set):
        with pytest.raises(InvalidClientAssertion) as exc_info:
            platform.get_access_token(_token_request(_make_valid_assertion()))
    assert isinstance(exc_info.value.__cause__, InvalidJwtToken)


@pytest.mark.parametrize(
    "bad_key",
    [
        {"alg": "RS256"},
        {"alg": "RS256", "kty": "RSA"},
        {"alg": "RS256", "kty": "RSA", "n": "!!", "e": "AQAB"},
    ],
)
def test_get_access_token_malformed_matching_key_is_invalid_client(bad_key):
    platform = PlatformConf()
    kid = Registration.get_jwk(TOOL_PRIVATE_KEY_PEM).get("kid")
    key_set = {"keys": [dict(bad_key, kid=kid)]}
    with patch.object(platform, "get_tool_key_set", return_value=key_set):
        with pytest.raises(InvalidClientAssertion) as exc_info:
            platform.get_access_token(_token_request(_make_valid_assertion()))
    assert isinstance(exc_info.value.__cause__, InvalidJwtToken)
