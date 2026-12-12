"""Configuration de portal-web (tout vient de l'environnement)."""
import os
import secrets


def _env(name, default=None):
    value = os.environ.get(name)
    return value if value not in (None, "") else default


class Config:
    # Découverte OIDC lue côté serveur (URL interne au réseau Docker).
    # Keycloak y annonce l'issuer public (localhost:8080) et les endpoints de back-channel.
    OIDC_DISCOVERY_URL = _env("OIDC_DISCOVERY_URL",
                              "http://keycloak:8080/realms/workforce/.well-known/openid-configuration")
    OIDC_CLIENT_ID = _env("OIDC_CLIENT_ID", "portal-web")
    PORTAL_PUBLIC_URL = _env("PORTAL_PUBLIC_URL", "http://localhost:3000").rstrip("/")
    API_URL = _env("API_URL", "http://portal-api:8100").rstrip("/")
    SECRET_KEY = _env("PORTAL_SECRET_KEY") or secrets.token_hex(32)
    SESSION_DIR = _env("SESSION_DIR", "/sessions")
    SESSION_COOKIE_NAME = "fabric_portal"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env("SESSION_COOKIE_SECURE", "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME = int(_env("SESSION_LIFETIME_SECONDS", "28800"))
    TOKEN_REFRESH_LEEWAY = int(_env("TOKEN_REFRESH_LEEWAY", "30"))  # renouvelle le jeton N secondes avant expiration
    INTERNAL_TENANT = _env("INTERNAL_TENANT", "fabric")
    LOG_LEVEL = _env("LOG_LEVEL", "INFO")
    # Fournisseurs d'identité proposés (alias Keycloak du hub) -> libellé
    IDP_HINTS = {"acme-oidc": "ACME Corp (OIDC)", "globex-saml": "Globex Inc (SAML 2.0)"}
