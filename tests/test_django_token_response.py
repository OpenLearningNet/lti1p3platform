"""The Django adapter returns RFC 6749 token errors as plain JSON with their headers."""
import json

import django
from django.conf import settings

if not settings.configured:
    settings.configure(DEFAULT_CHARSET="utf-8")
    django.setup()

# pylint: disable=wrong-import-position
from lti1p3platform.exceptions import InvalidClientAssertion
from lti1p3platform.framework.django.response import wrap_access_token_error_resp
from lti1p3platform.token_errors import get_access_token_error_response


def test_wrap_access_token_error_resp_keeps_body_status_and_headers():
    resp = wrap_access_token_error_resp(
        get_access_token_error_response(InvalidClientAssertion("bad"))
    )

    assert resp["Content-Type"] == "application/json"
    assert resp["Cache-Control"] == "no-store"
    assert resp["Pragma"] == "no-cache"
    assert json.loads(resp.content)["error"] == "invalid_client"
    assert resp.status_code == 400
