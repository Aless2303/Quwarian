from __future__ import annotations

from dataclasses import dataclass
import json
import os
import time
from typing import Any, Callable, Dict, Optional

try:  # pragma: no cover - optional dependency
    import redis
except Exception:  # pragma: no cover - optional dependency
    redis = None  # type: ignore[assignment]


@dataclass
class CacheConfig:
    redis_url: str = "redis://localhost:6379/0"
    default_ttl: int = 300
    retry_attempts: int = 3
    retry_backoff: float = 0.5
    retry_max_backoff: float = 4.0


class CacheBackend:
    def get_json(self, key: str) -> Optional[Any]:
        raise NotImplementedError

    def set_json(self, key: str, payload: Any, *, ttl: Optional[int] = None) -> None:
        raise NotImplementedError

    def delete(self, key: str) -> None:
        raise NotImplementedError

    def close(self) -> None:
        return None


class RedisCache(CacheBackend):
    def __init__(self, config: CacheConfig) -> None:
        if redis is None:
            raise RuntimeError("redis package is required for Redis cache")
        self.config = config
        self.client = redis.Redis.from_url(config.redis_url, decode_responses=True)

    def get_json(self, key: str) -> Optional[Any]:
        payload = self._run_with_retry(lambda: self.client.get(key))
        if payload is None:
            return None
        try:
            return json.loads(payload)
        except json.JSONDecodeError:
            return payload

    def set_json(self, key: str, payload: Any, *, ttl: Optional[int] = None) -> None:
        serialized = json.dumps(payload)
        effective_ttl = ttl if ttl is not None else self.config.default_ttl
        if effective_ttl:
            self._run_with_retry(lambda: self.client.setex(key, effective_ttl, serialized))
        else:
            self._run_with_retry(lambda: self.client.set(key, serialized))

    def delete(self, key: str) -> None:
        self._run_with_retry(lambda: self.client.delete(key))

    def close(self) -> None:
        try:
            self.client.close()
        except Exception:
            return None

    def _run_with_retry(self, action: Callable[[], Any]) -> Any:
        attempts = max(1, self.config.retry_attempts)
        for attempt in range(attempts):
            try:
                return action()
            except Exception:
                if attempt >= attempts - 1:
                    raise
                delay = min(
                    self.config.retry_backoff * (2**attempt),
                    self.config.retry_max_backoff,
                )
                time.sleep(delay)
        return None


class InMemoryCache(CacheBackend):
    def __init__(self, default_ttl: int = 300) -> None:
        self.default_ttl = default_ttl
        self._store: Dict[str, Dict[str, Any]] = {}

    def get_json(self, key: str) -> Optional[Any]:
        entry = self._store.get(key)
        if not entry:
            return None
        expires_at = entry.get("expires_at")
        if expires_at is not None and expires_at < time.time():
            self._store.pop(key, None)
            return None
        return entry.get("payload")

    def set_json(self, key: str, payload: Any, *, ttl: Optional[int] = None) -> None:
        effective_ttl = ttl if ttl is not None else self.default_ttl
        expires_at = None
        if effective_ttl:
            expires_at = time.time() + effective_ttl
        self._store[key] = {"payload": payload, "expires_at": expires_at}

    def delete(self, key: str) -> None:
        self._store.pop(key, None)


def cache_from_env() -> Optional[RedisCache]:
    enabled = _env_truthy(os.getenv("DISCOVERY_CACHE_ENABLED"))
    if not enabled:
        return None

    redis_url = os.getenv("DISCOVERY_CACHE_REDIS_URL", "redis://localhost:6379/0")
    default_ttl = _env_int("DISCOVERY_CACHE_TTL", 300)
    retry_attempts = _env_int("DISCOVERY_CACHE_RETRY_ATTEMPTS", 3)
    retry_backoff = _env_float("DISCOVERY_CACHE_RETRY_BACKOFF", 0.5)
    retry_max_backoff = _env_float("DISCOVERY_CACHE_RETRY_MAX_BACKOFF", 4.0)

    config = CacheConfig(
        redis_url=redis_url,
        default_ttl=default_ttl,
        retry_attempts=retry_attempts,
        retry_backoff=retry_backoff,
        retry_max_backoff=retry_max_backoff,
    )
    return RedisCache(config)


def _env_truthy(value: Optional[str]) -> bool:
    if value is None:
        return False
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError:
        return default
