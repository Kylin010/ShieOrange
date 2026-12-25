"""Optional global spammer blacklist pre-check via Combot Anti-Spam (CAS)."""

from __future__ import annotations

import logging
import time
from typing import Callable, Optional

import httpx

logger = logging.getLogger("shieorange.cas")

CAS_API_URL = "https://api.cas.chat/check"


class CASChecker:
    """Async CAS checker with 24h cache for valid responses and short retry cooldown on errors."""

    def __init__(
        self,
        ttl_seconds: int = 86400,
        error_ttl_seconds: int = 120,
        timeout: float = 2.5,
        max_cache: int = 10000,
        api_key: str = "",
        auth_cooldown_seconds: int = 21600,
    ):
        self.ttl = ttl_seconds
        self.error_ttl = error_ttl_seconds
        self.timeout = timeout
        self.max_cache = max_cache
        self.api_key = (api_key or "").strip()
        self._valid_key = bool(self.api_key) and self.api_key.isascii() and self.api_key.isprintable() and " " not in self.api_key
        self.auth_cooldown = auth_cooldown_seconds
        self._disabled_until: float = 0.0
        self._error = ""
        self._last_success: Optional[float] = None
        self._cache: dict[int, tuple[float, bool]] = {}
        self._client: Optional[httpx.AsyncClient] = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            headers = {"User-Agent": "ShieOrange/0.2"}
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"
            self._client = httpx.AsyncClient(
                timeout=self.timeout,
                headers=headers,
            )
        return self._client

    def status(self, *, now: Optional[float] = None) -> str:
        if not self.api_key:
            return "未配置 CAS_API_KEY，已暂停"
        if not self._valid_key:
            return "CAS_API_KEY 格式错误，已暂停"
        ts = time.time() if now is None else now
        last = time.strftime("%m-%d %H:%M UTC", time.gmtime(self._last_success)) if self._last_success else "暂无"
        if self._error:
            retry = time.strftime("%H:%M UTC", time.gmtime(self._disabled_until))
            wait = f"{retry} 后重试" if self._disabled_until > ts else "等待下次查询"
            return f"{self._error}，{wait}，上次成功 {last}"
        return f"正常，上次成功 {last}" if self._last_success else "已配置，等待首次查询"

    def _pause(self, reason: str, ts: float, duration: int) -> None:
        self._error = reason
        self._disabled_until = ts + duration
        logger.warning("CAS 查询暂停 %d 秒（%s）", duration, reason)

    async def is_banned(
        self, user_id: int, *, now: Optional[float] = None,
        record: Optional[Callable[[str], None]] = None,
    ) -> bool:
        ts = now if now is not None else time.time()
        if not self._valid_key:
            return False
        cached = self._cache.get(user_id)
        if cached and cached[0] > ts:
            return cached[1]
        if self._disabled_until > ts:
            return False

        result = await self._query(user_id, ts)
        if record:
            record("cas_errors" if result is None else "cas_successes")
        return result is True

    async def _query(self, user_id: int, ts: float) -> Optional[bool]:
        try:
            resp = await self._get_client().get(CAS_API_URL, params={"user_id": user_id})
            code = resp.status_code
            if code in (401, 403):
                return self._pause(f"HTTP {code}，请检查密钥", ts, self.auth_cooldown)
            if code not in (200, 404):
                # Never redirect an authenticated query or record an error as a clean verdict.
                return self._pause(f"HTTP {code}", ts, self.error_ttl)
            data = resp.json()
            if not isinstance(data, dict) or type(data.get("ok")) is not bool:
                return self._pause("响应格式异常", ts, self.error_ttl)
            if code == 404 and data["ok"]:
                return self._pause("HTTP 404", ts, self.error_ttl)
            if not data["ok"]:
                code = data.get("error_code")
                if code in (401, 403):
                    return self._pause(f"鉴权失败 {code}", ts, self.auth_cooldown)
                if code != 404 and "not found" not in str(data.get("description")).lower():
                    return self._pause("查询被拒绝", ts, self.error_ttl)
            result = data["ok"]
        except (httpx.HTTPError, ValueError) as exc:
            return self._pause(type(exc).__name__, ts, self.error_ttl)

        self._last_success = ts
        self._error = ""
        self._disabled_until = 0
        self._set_cache(user_id, result, ts + self.ttl)
        return result

    def _set_cache(self, user_id: int, val: bool, expires_at: float) -> None:
        if len(self._cache) >= self.max_cache:
            self._cache.pop(next(iter(self._cache)))
        self._cache[user_id] = (expires_at, val)

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()
