# pylint: disable=arguments-differ
import logging
import os
import json
import typing as t
from uuid import uuid4

from django.conf import settings
from django.http import JsonResponse
from django.urls import reverse
from django.views.decorators.csrf import csrf_exempt

from lti1p3platform import error_codes
from lti1p3platform.exceptions import (
    InvalidClientAssertion,
    MissingRequiredClaim,
    PlatformNotReadyException,
    UnsupportedGrantType,
)
from lti1p3platform.framework.django.message_launch import DjangoLTI1P3MessageLaunch
from lti1p3platform.framework.django.oidc_login import DjangoAPIOIDCLogin
from lti1p3platform.framework.django.request import DjangoRequest
from lti1p3platform.framework.django.response import wrap_access_token_error_resp
from lti1p3platform.ltiplatform import LTI1P3PlatformConfAbstract
from lti1p3platform.registration import Registration
from lti1p3platform.token_errors import get_access_token_error_response

from .helpers import get_url

logger = logging.getLogger(__name__)

USER_ID = "user_id"
CONTEXT_ID = "context_id"
ALLOW_CREATING_LINEITEMS = True
RESULTS_SERVICE_ENABLED = True
SCORES_SERVICE_ENABLED = True


class LTIPlatformConf(LTI1P3PlatformConfAbstract):
    """
    Concrete platform configuration for the example Django app.

    Cache backend
    -------------
    Replay-detection (JTI and nonce) is backed by Django's cache framework
    (``django.core.cache.cache``) so that entries are shared across
    processes and survive restarts.  Configure the backend in settings.py;
    the default LocMemCache works for local development.

    For production, point ``CACHES`` at Redis or Memcached::

        CACHES = {
            "default": {
                "BACKEND": "django.core.cache.backends.redis.RedisCache",
                "LOCATION": "redis://127.0.0.1:6379",
            }
        }
    """

    # ------------------------------------------------------------------ #
    # Replay-detection cache (implements LTI1P3PlatformConfAbstract API)  #
    # ------------------------------------------------------------------ #

    def cache_get(self, key: str) -> t.Optional[int]:
        """
        Look up a replay-detection entry via Django's cache framework.
        Returns the stored expiration timestamp, or None if absent/expired.
        """
        from django.core.cache import cache  # pylint: disable=import-outside-toplevel

        return cache.get(key)  # type: ignore[return-value]

    def cache_set(self, key: str, exp: int) -> None:
        """
        Persist a replay-detection entry via Django's cache framework.
        TTL is derived from the token expiration so entries are evicted
        automatically when the token would already be invalid.
        """
        import time as _time  # pylint: disable=import-outside-toplevel
        from django.core.cache import cache  # pylint: disable=import-outside-toplevel

        ttl = max(1, exp - int(_time.time()))
        cache.set(key, exp, timeout=ttl)

    def init_platform_config(self, platform_settings: t.Dict[str, t.Any]) -> None:
        """
        register platform configuration
        """
        registration = (
            Registration()
            .set_iss(platform_settings["iss"])
            .set_client_id(platform_settings["client_id"])
            .set_deployment_id(platform_settings["deployment_id"])
            .set_launch_url(platform_settings["launch_url"])
            .set_deeplink_launch_url(platform_settings["deeplink_launch_url"])
            .set_oidc_login_url(platform_settings["oidc_login_url"])
            .set_tool_key_set_url(platform_settings["key_set_url"])
            .set_platform_public_key(platform_settings["public_key"])
            .set_platform_private_key(platform_settings["private_key"])
        )

        access_token_url = platform_settings.get("access_token_url") or get_url(
            reverse("access-token")
        )
        registration.set_access_token_url(access_token_url)

        self._registration = registration

    def get_registration_by_params(self, **kwargs: t.Any) -> Registration:
        return self._registration


class OIDCLogin(DjangoAPIOIDCLogin):
    def set_lti_message_hint(self, lti_message_hint: str) -> "OIDCLogin":
        self._lti_message_hint = lti_message_hint

        return self


def get_registered_platform() -> LTIPlatformConf:
    """
    get registered platform
    """
    config_file = os.path.join(settings.BASE_DIR, "..", "configs", "platform.json")
    configs_dir = os.path.dirname(config_file)
    private_key_file = None
    public_key_file = None

    with open(config_file, encoding="utf-8") as cfg:
        config = json.load(cfg)

        private_key_file = configs_dir + "/" + config.get("private_key_file")
        public_key_file = configs_dir + "/" + config.get("public_key_file")

    if private_key_file:
        with open(private_key_file, encoding="utf-8") as key_file:
            config["private_key"] = key_file.read()

    if public_key_file:
        with open(public_key_file, encoding="utf-8") as key_file:
            config["public_key"] = key_file.read()

    return LTIPlatformConf(platform_settings=config)


def preflight_lti_1p3_launch(request):
    platform = get_registered_platform()
    oidc_login = OIDCLogin(DjangoRequest(request), platform)
    oidc_login.set_lti_message_hint(lti_message_hint=str(uuid4()))

    return oidc_login.initiate_login(USER_ID)


def get_user_data():
    return {
        "user_id": USER_ID,
        "lis_roles": ["http://purl.imsglobal.org/vocab/lis/v2/system/person#User"],
        "full_name": "John Doe",
        "email_address": "john@example.com",
    }


def authorization(request):
    platform = get_registered_platform()
    launch_req = DjangoLTI1P3MessageLaunch(DjangoRequest(request), platform)

    launch_req.set_ags(
        get_url(reverse("ags-lineitems")),
        None,
        ALLOW_CREATING_LINEITEMS,
        RESULTS_SERVICE_ENABLED,
        SCORES_SERVICE_ENABLED,
    )

    user_data = get_user_data()
    launch_req.set_user_data(**user_data)
    launch_req.set_resource_link_claim(
        resource_link_id="resource_link_id",
    )
    launch_req.set_launch_context_claim(
        context_id=CONTEXT_ID,
        context_types=["http://purl.imsglobal.org/vocab/lis/v2/course#Group"],
        context_label="Test Course",
        context_title="Test Course",
    )
    launch_req.set_nrps(get_url(reverse("nrps", kwargs={"context_id": CONTEXT_ID})))

    return launch_req.lti_launch()


@csrf_exempt
def access_token(request):
    try:
        platform = get_registered_platform()
        return JsonResponse(platform.get_access_token(request.POST.dict()))
    except (
        MissingRequiredClaim,
        UnsupportedGrantType,
        InvalidClientAssertion,
        PlatformNotReadyException,
    ) as error:
        return wrap_access_token_error_resp(get_access_token_error_response(error))
    except Exception:  # pylint: disable=broad-exception-caught
        # Anything else is a server fault: log it, and keep its details out of the response.
        logger.exception("Access token request failed")
        return wrap_access_token_error_resp(
            get_access_token_error_response(error_codes.SERVER_ERROR)
        )


# pylint: disable=unused-argument
def get_jwks(request):
    platform = get_registered_platform()

    return JsonResponse(platform.get_jwks())
