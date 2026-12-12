"""Client HTTP de portal-api : le navigateur n'a jamais le jeton, le serveur l'envoie pour lui (pattern BFF)."""
from dataclasses import dataclass

import requests


@dataclass
class ApiResult:
    status: int          # 0 = API injoignable
    data: object = None

    @property
    def ok(self):
        return 200 <= self.status < 300

    @property
    def reason(self):
        if self.status == 0:
            return "API injoignable"
        if isinstance(self.data, dict):
            return self.data.get("detail") or self.data.get("title") or ""
        return ""


class ApiClient:
    def __init__(self, base_url, timeout=5):
        self.base, self.timeout = base_url, timeout

    def call(self, method, path, token, **kw):
        try:
            r = requests.request(method, self.base + path, timeout=self.timeout,
                                 headers={"Authorization": f"Bearer {token}"}, **kw)
        except requests.RequestException:
            return ApiResult(0)
        try:
            data = r.json()
        except ValueError:
            data = None
        return ApiResult(r.status_code, data)
