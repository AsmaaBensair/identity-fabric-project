"""Validation des jetons Keycloak et contrôle d'accès (RBAC + isolation par tenant).

Chaque requête protégée est contrôlée dans cet ordre :
  1. jeton présent, signature RS256 valide (clés JWKS du realm), non expiré ;
  2. émetteur (iss) = realm attendu, audience (aud) contient « portal-api » ;
  3. compte non suspendu (claim account_status issu du cycle de vie IAM) ;
  4. rôle requis détenu, et - si demandé - appartenance au tenant interne.
Chaque décision (autorisée ou refusée) est tracée dans le journal d'accès.
"""
import functools
import json
import logging
import time
from dataclasses import dataclass, field

import jwt
from flask import current_app, g, jsonify, request

from . import db

log = logging.getLogger("portal-api.audit")

# Rôles Keycloak « techniques » qu'on n'expose pas dans l'interface.
TECHNICAL_ROLES = frozenset({"offline_access", "uma_authorization"})


@dataclass(frozen=True)
class Principal:
    subject: str
    username: str
    name: str
    email: str
    roles: frozenset
    tenant: str
    department: str
    status: str
    expires_at: int
    claims: dict = field(repr=False, default_factory=dict)

    def has_any(self, *roles):
        return bool(self.roles.intersection(roles))

    @property
    def is_internal(self):
        return self.tenant == current_app.config["INTERNAL_TENANT"]

    def public(self):
        return {
            "subject": self.subject, "username": self.username, "name": self.name, "email": self.email,
            "roles": sorted(r for r in self.roles if r not in TECHNICAL_ROLES and not r.startswith("default-roles-")),
            "tenant": self.tenant, "department": self.department, "account_status": self.status,
            "token_expires_at": self.expires_at,
        }


class AuthError(Exception):
    def __init__(self, status, code, detail, www_error=None):
        super().__init__(detail)
        self.status, self.code, self.detail, self.www_error = status, code, detail, www_error


class TokenValidator:
    def __init__(self, issuer, jwks_url, audience, leeway=10):
        self.issuer, self.audience, self.leeway = issuer, audience, leeway
        self._jwks = jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=300, timeout=5)

    def validate(self, token):
        try:
            key = self._jwks.get_signing_key_from_jwt(token).key
            return jwt.decode(
                token, key, algorithms=["RS256"], audience=self.audience, issuer=self.issuer,
                leeway=self.leeway, options={"require": ["exp", "iat", "iss", "aud", "sub"]})
        except jwt.ExpiredSignatureError:
            raise AuthError(401, "token_expired", "Le jeton d'accès a expiré.", "invalid_token")
        except jwt.InvalidAudienceError:
            raise AuthError(401, "invalid_audience", "Jeton non émis pour cette API (audience).", "invalid_token")
        except jwt.InvalidIssuerError:
            raise AuthError(401, "invalid_issuer", "Émetteur du jeton inattendu.", "invalid_token")
        except jwt.PyJWKClientConnectionError:
            raise AuthError(503, "idp_unreachable", "Clés de signature indisponibles (Keycloak injoignable).")
        except (jwt.PyJWKClientError, jwt.InvalidTokenError):
            raise AuthError(401, "invalid_token", "Jeton invalide.", "invalid_token")


def _principal(claims):
    roles = claims.get("roles") or claims.get("realm_access", {}).get("roles", [])
    return Principal(
        subject=claims["sub"], username=claims.get("preferred_username", claims["sub"]),
        name=claims.get("name") or claims.get("preferred_username", ""), email=claims.get("email", ""),
        roles=frozenset(roles), tenant=(claims.get("tenant") or "").lower(),
        department=claims.get("department", ""), status=(claims.get("account_status") or "active").lower(),
        expires_at=int(claims["exp"]), claims=claims)


def _audit(decision, reason, status):
    p = getattr(g, "principal", None)
    entry = {
        "ts": time.time(), "subject": p.subject if p else None, "username": p.username if p else None,
        "tenant": p.tenant if p else None, "roles": ",".join(sorted(p.roles)) if p else None,
        "method": request.method, "path": request.path, "decision": decision, "reason": reason,
        "status": status, "ip": request.headers.get("X-Forwarded-For", request.remote_addr),
    }
    try:
        db.log_access(current_app.config["DB_PATH"], entry)
    except Exception:  # l'audit ne doit jamais casser la requête
        log.exception("écriture du journal d'accès impossible")
    log.info(json.dumps({k: v for k, v in entry.items() if v is not None}, ensure_ascii=False))


def _error(status, code, detail, www_error=None):
    resp = jsonify({"type": f"urn:fabric:error:{code}", "title": code, "status": status, "detail": detail})
    resp.status_code = status
    resp.mimetype = "application/problem+json"
    if status == 401:
        challenge = 'Bearer realm="portal-api"'
        if www_error:
            challenge += f', error="{www_error}", error_description="{detail}"'
        resp.headers["WWW-Authenticate"] = challenge
    return resp


def authorize(roles=(), internal_only=False):
    """Décorateur : authentification obligatoire, rôles (au moins un) et tenant interne optionnels."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            header = request.headers.get("Authorization", "")
            scheme, _, token = header.partition(" ")
            if scheme.lower() != "bearer" or not token.strip():
                _audit("deny", "missing_token", 401)
                return _error(401, "missing_token", "Jeton Bearer requis.")
            try:
                claims = current_app.validator.validate(token.strip())
            except AuthError as exc:
                _audit("deny", exc.code, exc.status)
                return _error(exc.status, exc.code, exc.detail, exc.www_error)
            g.principal = p = _principal(claims)
            if p.status in current_app.config["BLOCKED_STATUSES"]:
                _audit("deny", "account_" + p.status, 403)
                return _error(403, "account_blocked", f"Compte {p.status} : accès interdit.")
            if internal_only and not p.is_internal:
                _audit("deny", "internal_only", 403)
                return _error(403, "internal_only", "Ressource réservée aux employés du tenant interne.")
            if roles and not p.has_any(*roles):
                _audit("deny", "missing_role:" + "|".join(roles), 403)
                return _error(403, "missing_role", "Rôle requis : " + " ou ".join(roles))
            response = fn(*a, **kw)
            _audit("allow", "ok", getattr(response, "status_code", 200))
            return response
        return wrapper
    return deco
