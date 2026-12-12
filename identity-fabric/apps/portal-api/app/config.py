"""Configuration de portal-api (12-factor : tout vient de l'environnement)."""
import os


def _env(name, default=None):
    value = os.environ.get(name)
    return value if value not in (None, "") else default


class Config:
    # Émetteur (iss) attendu dans les jetons = URL publique du realm Keycloak.
    OIDC_ISSUER = _env("OIDC_ISSUER", "http://localhost:8080/realms/workforce")
    # URL (interne) où récupérer les clés publiques de signature.
    OIDC_JWKS_URL = _env("OIDC_JWKS_URL", OIDC_ISSUER + "/protocol/openid-connect/certs")
    # Audience : le jeton doit avoir été émis pour cette API (mapper « audience-portal-api »).
    API_AUDIENCE = _env("API_AUDIENCE", "portal-api")
    DB_PATH = _env("DB_PATH", "/data/portal.db")
    CLOCK_LEEWAY_SECONDS = int(_env("CLOCK_LEEWAY_SECONDS", "10"))
    INTERNAL_TENANT = _env("INTERNAL_TENANT", "fabric")
    # Statuts de cycle de vie (claim account_status) qui interdisent tout accès.
    BLOCKED_STATUSES = frozenset({"suspended", "terminated", "disabled"})
    LOG_LEVEL = _env("LOG_LEVEL", "INFO")
    JSON_SORT_KEYS = False
