"""OIDC authentication and request identity helpers."""

import os
from typing import Any, Optional
from urllib.parse import urlparse

from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.starlette_client import OAuth
from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import RedirectResponse


router = APIRouter()
oauth = OAuth()
OIDC_CLIENT_NAME = "organization"


def auth_mode() -> str:
    """Returns the configured authentication mode."""
    mode = os.environ.get("AUTH_MODE", "local").strip().casefold()
    if mode not in {"local", "oidc"}:
        raise RuntimeError("AUTH_MODE must be 'local' or 'oidc'.")
    return mode


def _oidc_settings() -> dict[str, str]:
    keys = (
        "OIDC_ISSUER_URL",
        "OIDC_CLIENT_ID",
        "OIDC_CLIENT_SECRET",
        "OIDC_REDIRECT_URI",
        "SESSION_SECRET",
    )
    settings = {key: os.environ.get(key, "").strip() for key in keys}
    missing = [key for key, value in settings.items() if not value]
    if missing:
        raise RuntimeError(
            "OIDC authentication is missing required settings: "
            + ", ".join(missing)
        )
    if len(settings["SESSION_SECRET"]) < 32:
        raise RuntimeError("SESSION_SECRET must contain at least 32 characters.")
    parsed_issuer = urlparse(settings["OIDC_ISSUER_URL"])
    parsed_redirect = urlparse(settings["OIDC_REDIRECT_URI"])
    if parsed_issuer.scheme != "https" or not parsed_issuer.netloc:
        raise RuntimeError("OIDC issuer must use HTTPS and redirect URI must be valid.")
    if parsed_redirect.scheme not in {"https", "http"} or not parsed_redirect.netloc:
        raise RuntimeError("OIDC redirect URI must be an absolute HTTP(S) URL.")
    local_hosts = {"localhost", "127.0.0.1", "::1"}
    if parsed_redirect.scheme == "http" and parsed_redirect.hostname not in local_hosts:
        raise RuntimeError("HTTP OIDC redirects are permitted only on loopback.")
    cookie_secure = os.environ.get("SESSION_COOKIE_SECURE", "true").casefold()
    if cookie_secure != "true" and parsed_redirect.hostname not in local_hosts:
        raise RuntimeError("SESSION_COOKIE_SECURE must be true outside loopback.")
    return settings


def configure_authentication() -> None:
    """Validates and registers the OIDC client before serving requests."""
    if auth_mode() != "oidc":
        return
    settings = _oidc_settings()
    oauth.register(
        name=OIDC_CLIENT_NAME,
        client_id=settings["OIDC_CLIENT_ID"],
        client_secret=settings["OIDC_CLIENT_SECRET"],
        server_metadata_url=(
            settings["OIDC_ISSUER_URL"].rstrip("/")
            + "/.well-known/openid-configuration"
        ),
        client_kwargs={"scope": os.environ.get("OIDC_SCOPE", "openid profile email")},
    )


def authenticated_user(
    request: Request,
    *,
    allow_missing: bool = False,
) -> Optional[dict[str, Any]]:
    """Returns the signed-in identity, or a local-only development identity."""
    if auth_mode() == "local":
        return {
            "user_id": "local-development-user",
            "display_name": "Local development administrator",
            "email": None,
            "is_admin": True,
        }

    identity = request.session.get("identity")
    if not isinstance(identity, dict) or not identity.get("user_id"):
        if allow_missing:
            return None
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sign in with your organization account to continue.",
        )
    return identity


def require_admin(request: Request) -> dict[str, Any]:
    """Authenticates and restricts administrative actions to the configured role."""
    identity = authenticated_user(request)
    if identity is None or not identity.get("is_admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The SOC administrator role is required.",
        )
    return identity


def _soc_redirect_url() -> str:
    """Returns the configured SOC URL used after administrator authentication."""
    value = os.environ.get("SOC_PUBLIC_URL", "").strip()
    if not value:
        return "/"
    parsed = urlparse(value)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        raise RuntimeError("SOC_PUBLIC_URL must be an absolute HTTP(S) URL.")
    local_hosts = {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme == "http" and parsed.hostname not in local_hosts:
        raise RuntimeError("HTTP SOC_PUBLIC_URL is permitted only on loopback.")
    return value


@router.get("/auth/login", include_in_schema=False)
async def oidc_login(request: Request) -> RedirectResponse:
    if auth_mode() != "oidc":
        return RedirectResponse(_soc_redirect_url())
    redirect_uri = _oidc_settings()["OIDC_REDIRECT_URI"]
    client = oauth.create_client(OIDC_CLIENT_NAME)
    if client is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OIDC authentication is not configured.",
        )
    return await client.authorize_redirect(request, redirect_uri)


@router.get("/auth/callback", include_in_schema=False)
async def oidc_callback(request: Request) -> RedirectResponse:
    if auth_mode() != "oidc":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="OIDC authentication is not enabled.",
        )
    client = oauth.create_client(OIDC_CLIENT_NAME)
    if client is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OIDC authentication is not configured.",
        )
    try:
        token = await client.authorize_access_token(request)
    except OAuthError as error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Organization sign-in failed.",
        ) from error

    claims = token.get("userinfo")
    if not isinstance(claims, dict):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="The identity provider did not return verified user claims.",
        )
    tenant_id = str(claims.get("tid") or "").strip()
    object_id = str(claims.get("oid") or "").strip()
    subject = str(claims.get("sub") or "").strip()
    user_id = f"{tenant_id}:{object_id}" if tenant_id and object_id else subject
    if not user_id or len(user_id) > 128:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="The identity provider returned an unsupported user identifier.",
        )

    roles = claims.get("roles") or []
    if isinstance(roles, str):
        roles = [roles]
    configured_admin_role = os.environ.get("OIDC_ADMIN_ROLE", "SOC.Admin").strip()
    display_name = str(
        claims.get("name")
        or claims.get("preferred_username")
        or claims.get("email")
        or user_id
    )
    email = str(
        claims.get("preferred_username")
        or claims.get("email")
        or claims.get("upn")
        or ""
    ).strip() or None

    request.session["identity"] = {
        "user_id": user_id,
        "display_name": display_name,
        "email": email,
        "tenant_id": tenant_id or None,
        "is_admin": configured_admin_role in roles,
    }
    return RedirectResponse(_soc_redirect_url())


@router.get("/auth/session", include_in_schema=False)
def auth_session(request: Request) -> dict[str, Any]:
    """Returns non-secret identity claims for the SOC administrator interface."""
    identity = authenticated_user(request, allow_missing=True)
    if identity is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sign in with your organization account to continue.",
        )
    return identity


@router.get("/auth/logout", include_in_schema=False)
@router.post("/auth/logout", include_in_schema=False)
def oidc_logout(request: Request) -> RedirectResponse:
    request.session.clear()
    return RedirectResponse(_soc_redirect_url())
