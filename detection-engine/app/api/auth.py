"""No public sign-up, passwords or browser-readable session credentials."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import math
import secrets
import time
from dataclasses import dataclass
from typing import Any

import jwt
from fastapi import HTTPException, Request, Response, WebSocket
from kubernetes import client, config

from kscore.settings import Settings

COOKIE = "__Host-ks"
ROLES = {"viewer": 0, "analyst": 1, "admin": 2}


@dataclass(frozen=True)
class Subject:
    sub: str
    role: str
    exp: float


def key(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def client_address(req: Request | WebSocket, cfg: Settings) -> str:
    """Trust a single overwritten address only from an enrolled direct peer."""
    peer = req.client.host if req.client else "unknown"
    if not cfg.trusted_proxies or cfg.demo:
        return peer
    try:
        address = ipaddress.ip_address(peer)
        if any(address in ipaddress.ip_network(c) for c in cfg.trusted_proxies):
            forwarded = req.headers.getlist("x-forwarded-for")
            if len(forwarded) == 1 and "%" not in forwarded[0]:
                return str(ipaddress.ip_address(forwarded[0].strip()))
    except ValueError:
        pass
    return peer


def reviewed_expiry(token: str) -> float:
    """Only after successful TokenReview. Embedded expiry can shorten, never
    extend the locally imposed 60 s bound; identity comes solely from Kubernetes.
    Require projected, expiring service account tokens rather than legacy tokens.
    """
    _, payload, _ = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    expiry = claims["exp"]
    if type(expiry) not in (int, float) or not math.isfinite(expiry):
        raise ValueError("expiry required")
    return min(time.time() + 60, expiry)


def same_origin(req: Request | WebSocket, cfg: Settings) -> bool:
    origin = req.headers.get("origin", "")
    if cfg.demo:
        host = req.headers.get("host", "")
        return origin in (f"http://{host}", f"https://{host}")
    return bool(cfg.origin and secrets.compare_digest(origin.encode(), cfg.origin.encode()))


class Auth:
    def __init__(self, cfg: Settings, store: Any) -> None:
        self.cfg = cfg
        self.store = store
        self.kube = None
        if cfg.mode == "cluster":
            config.load_incluster_config()
            self.kube = client.AuthenticationV1Api()

    def bound(self, sub: str, exp: float) -> Subject:
        role = self.cfg.identities.get(sub)
        if not role or not math.isfinite(exp) or exp <= time.time():
            raise HTTPException(401, "Invalid or expired identity")
        return Subject(sub, role, exp)

    def bearer(self, header: str) -> Subject:
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not 16 <= len(token) <= 12000:
            raise HTTPException(401, "Invalid or expired identity")
        try:
            if self.cfg.public_key:
                try:
                    claims = jwt.decode(
                        token,
                        self.cfg.public_key,
                        algorithms=["RS256"],
                        issuer=self.cfg.issuer,
                        audience=self.cfg.audience,
                        options={"require": ["sub", "iat", "exp", "iss", "aud"]},
                    )
                except jwt.InvalidTokenError:
                    if not self.kube:
                        raise
                else:
                    if (
                        claims.get("email_verified") is not True
                        or not isinstance(claims.get("amr"), list)
                        or "mfa" not in claims["amr"]
                        or not claims["sub"]
                        or type(claims["exp"]) not in (int, float)
                        or type(claims["iat"]) not in (int, float)
                        or not 0 < claims["exp"] - claims["iat"] <= 3600
                    ):
                        raise HTTPException(401, "Verified short-lived MFA token required")
                    return self.bound("oidc:" + claims["sub"], float(claims["exp"]))
            if self.kube:
                review = client.V1TokenReview(
                    spec=client.V1TokenReviewSpec(token=token, audiences=[self.cfg.audience])
                )
                status = self.kube.create_token_review(review, _request_timeout=4).status
                if (
                    status
                    and status.authenticated
                    and self.cfg.audience in (status.audiences or [])
                    and status.user
                    and status.user.username.startswith("system:serviceaccount:")
                ):
                    return self.bound(status.user.username, reviewed_expiry(token))
        except (
            jwt.InvalidTokenError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            OverflowError,
            RecursionError,
        ):
            pass
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(503, "Identity service unavailable") from exc
        raise HTTPException(401, "Invalid or expired identity")

    def session(self, request: Request | WebSocket) -> Subject:
        if self.cfg.demo:
            return Subject("training-console", "admin", time.time() + 3600)
        cookie = request.cookies.get(COOKIE, "")
        if not 32 <= len(cookie) <= 128:
            raise HTTPException(401, "Sign in required")
        record = self.store.session(key(cookie))
        if not record:
            raise HTTPException(401, "Session expired")
        return self.bound(record["sub"], record["exp"])

    def sign_in(self, request: Request, response: Response) -> Subject:
        if self.cfg.demo:
            raise HTTPException(404)
        if not same_origin(request, self.cfg) or request.headers.get("x-kubeshield") != "console":
            raise HTTPException(403, "Origin not permitted")
        ip = client_address(request, self.cfg)
        if not self.store.allow("login:" + ip, 5, 900):
            raise HTTPException(429, "Try again later", headers={"Retry-After": "900"})
        actor = self.bearer(request.headers.get("authorization", ""))
        age = min(900, int(actor.exp - time.time()))
        if age < 1:
            raise HTTPException(401, "Token expired")
        old = request.cookies.get(COOKIE)
        if old:
            self.store.revoke(key(old))
        sid = secrets.token_urlsafe(42)
        exp = time.time() + age
        self.store.issue(key(sid), {"sub": actor.sub, "exp": exp}, age)
        response.set_cookie(
            COOKIE, sid, secure=True, httponly=True, samesite="strict", max_age=age, path="/"
        )
        return Subject(actor.sub, actor.role, exp)

    def principal(self, request: Request) -> Subject:
        if request.headers.get("authorization") and not self.cfg.demo:
            return self.bearer(request.headers["authorization"])
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            if request.headers.get("x-kubeshield") != "console" or not same_origin(request, self.cfg):
                raise HTTPException(403, "Invalid mutation origin")
        return self.session(request)


def require(role: str):
    def check(request: Request) -> Subject:
        actor = request.app.state.auth.principal(request)
        if ROLES[actor.role] < ROLES[role]:
            raise HTTPException(403, "Insufficient role")
        return actor

    return check
