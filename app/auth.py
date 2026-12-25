"""Sign-in: SSO through Authentik (OpenID Connect) and a local login as backup.

Environment:
  SESSION_SECRET         random string that signs the session cookie (required)
  SENTRY_USER / SENTRY_PASSWORD   local login (set LOCAL_LOGIN=0 to turn it off)
  OIDC_ISSUER            e.g. https://auth.example.com/application/o/sentry/
  OIDC_CLIENT_ID / OIDC_CLIENT_SECRET
  OIDC_ALLOWED_GROUPS    optional, comma separated Authentik groups allowed in
  OIDC_REDIRECT_URI      optional, overrides the callback URL (useful behind a proxy)
"""
from __future__ import annotations

import os
import secrets

from fastapi import HTTPException, Request

LOGIN_REDIRECT = HTTPException(status_code=303, headers={"Location": "/login"})


def sso_enabled() -> bool:
    return all(os.environ.get(k) for k in ("OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET"))


def local_enabled() -> bool:
    return os.environ.get("LOCAL_LOGIN", "1") != "0" and bool(os.environ.get("SENTRY_PASSWORD"))


def allowed_groups() -> set[str]:
    return {g.strip() for g in os.environ.get("OIDC_ALLOWED_GROUPS", "").split(",") if g.strip()}


_oauth = None


def oauth():
    """Authlib client for Authentik, built on first use."""
    global _oauth
    if _oauth is None:
        from authlib.integrations.starlette_client import OAuth
        _oauth = OAuth()
        issuer = os.environ["OIDC_ISSUER"].rstrip("/") + "/"
        _oauth.register(
            name="authentik",
            client_id=os.environ["OIDC_CLIENT_ID"],
            client_secret=os.environ["OIDC_CLIENT_SECRET"],
            server_metadata_url=issuer + ".well-known/openid-configuration",
            client_kwargs={"scope": "openid email profile"},
        )
    return _oauth.authentik


def check_local(username: str, password: str) -> bool:
    if not local_enabled():
        return False
    user = os.environ.get("SENTRY_USER", "admin")
    pw = os.environ.get("SENTRY_PASSWORD", "")
    return secrets.compare_digest(username, user) and secrets.compare_digest(password, pw)


def user_from_claims(claims: dict) -> str | None:
    """Return the display user if the SSO claims are allowed in, else None."""
    groups = set(claims.get("groups") or [])
    need = allowed_groups()
    if need and not (groups & need):
        return None
    return claims.get("preferred_username") or claims.get("email") or claims.get("sub")


def current_user(request: Request) -> str:
    """FastAPI dependency: the signed-in user, or a redirect to /login."""
    user = request.session.get("user")
    if not user:
        raise LOGIN_REDIRECT
    return user
