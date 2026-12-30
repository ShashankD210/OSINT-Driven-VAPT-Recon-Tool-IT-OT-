"""Shared resilient HTTP client: host pacing, bounded retries and TTL response cache."""
import logging
import threading
import time
from urllib.parse import urlsplit
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

LOG = logging.getLogger("osint.http")
_CACHE, _LAST_CALL, _LOCK = {}, {}, threading.Lock()
_SESSION = requests.Session()
_RETRY = Retry(total=3, connect=3, read=2, status=3, backoff_factor=0.6,
    status_forcelist=(429, 500, 502, 503, 504), allowed_methods=frozenset(["GET"]),
    respect_retry_after_header=True)
_SESSION.mount("https://", HTTPAdapter(max_retries=_RETRY))
_SESSION.mount("http://", HTTPAdapter(max_retries=_RETRY))


def pace(host, min_interval=0.25):
    with _LOCK:
        now = time.monotonic()
        wait = min_interval - (now - _LAST_CALL.get(host, 0))
        if wait > 0:
            time.sleep(wait)
        _LAST_CALL[host] = time.monotonic()


def get(url, *, params=None, headers=None, auth=None, timeout=20, cache_ttl=300, min_interval=0.25):
    key = (url, repr(sorted((params or {}).items())), repr(sorted((headers or {}).items())), repr(auth) if auth else None)
    now = time.monotonic()
    with _LOCK:
        cached = _CACHE.get(key)
        if cached and now - cached[0] < cache_ttl:
            LOG.debug("HTTP cache hit host=%s", urlsplit(url).netloc)
            return cached[1]
    host = urlsplit(url).netloc
    pace(host, min_interval)
    response = _SESSION.get(url, params=params, headers=headers, auth=auth, timeout=timeout)
    response.raise_for_status()
    with _LOCK:
        _CACHE[key] = (time.monotonic(), response)
    LOG.info("HTTP request succeeded source=%s status=%s", host, response.status_code)
    return response


def clear_cache():
    with _LOCK:
        _CACHE.clear()
        _LAST_CALL.clear()
