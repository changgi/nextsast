"""
forensic/collectors/_error_handlers.py
NextSAST v7.1 — 공통 예외 처리 유틸리티

네트워크 오류·DB 잠금·타임아웃에 대한 재시도 로직과
안전한 DB 연결 컨텍스트 매니저를 제공합니다.
"""
from __future__ import annotations
import functools, logging, sqlite3, time, urllib.error
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Optional, TypeVar

logger = logging.getLogger(__name__)
F = TypeVar('F', bound=Callable)


def retry(max_tries: int = 3, delay: float = 1.0,
           backoff: float = 2.0,
           exceptions: tuple = (Exception,)) -> Callable:
    """재시도 데코레이터 (지수 백오프)"""
    def decorator(fn: F) -> F:
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            wait = delay
            for attempt in range(max_tries):
                try:
                    return fn(*args, **kwargs)
                except exceptions as e:
                    if attempt == max_tries - 1:
                        raise
                    logger.debug("[retry] %s 실패 (시도 %d/%d): %s — %.1f초 후 재시도",
                                 fn.__name__, attempt+1, max_tries, e, wait)
                    time.sleep(wait)
                    wait *= backoff
        return wrapper  # type: ignore
    return decorator


def retry_network(max_tries: int = 3, delay: float = 2.0):
    """네트워크 요청 재시도 데코레이터"""
    return retry(
        max_tries=max_tries, delay=delay, backoff=2.0,
        exceptions=(urllib.error.URLError, urllib.error.HTTPError,
                    TimeoutError, ConnectionError, OSError),
    )


def retry_db(max_tries: int = 5, delay: float = 0.1):
    """DB 잠금 재시도 데코레이터"""
    return retry(
        max_tries=max_tries, delay=delay, backoff=1.5,
        exceptions=(sqlite3.OperationalError,),
    )


@contextmanager
def safe_db(db_path: str, timeout: float = 30.0,
             row_factory: bool = True):
    """
    안전한 SQLite 연결 컨텍스트 매니저

    - WAL 모드로 동시 읽기 최적화
    - 자동 커밋/롤백
    - DB 잠금 자동 재시도
    """
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = None
    try:
        conn = sqlite3.connect(db_path, timeout=timeout,
                                check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=10000")  # 10초 잠금 대기
        if row_factory:
            conn.row_factory = sqlite3.Row
        yield conn
        conn.commit()
    except sqlite3.OperationalError as e:
        if conn:
            try: conn.rollback()
            except Exception: pass
        logger.error("[safe_db] DB 오류 %s: %s", db_path, e)
        raise
    except Exception:
        if conn:
            try: conn.rollback()
            except Exception: pass
        raise
    finally:
        if conn:
            try: conn.close()
            except Exception: pass


def safe_fetch_json(url: str, timeout: int = 15,
                     headers: dict = None,
                     max_tries: int = 3) -> Optional[dict]:
    """
    안전한 JSON API 요청 (재시도 포함)

    Returns:
        JSON dict 또는 None (실패 시)
    """
    import json, urllib.request
    headers = headers or {"User-Agent": "NextSAST/7.1"}

    for attempt in range(max_tries):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as e:
            if e.code in (404, 403):
                logger.debug("[fetch] %s HTTP %d — 재시도 없음", url, e.code)
                return None
            wait = (attempt + 1) * 2.0
            logger.debug("[fetch] %s HTTP %d — %.1f초 후 재시도", url, e.code, wait)
            time.sleep(wait)
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            wait = (attempt + 1) * 2.0
            logger.debug("[fetch] %s 네트워크 오류: %s — %.1f초 후 재시도", url, e, wait)
            if attempt < max_tries - 1:
                time.sleep(wait)
    return None


def safe_fetch_text(url: str, timeout: int = 15,
                     headers: dict = None,
                     max_tries: int = 3) -> Optional[str]:
    """안전한 텍스트(RSS 등) 요청"""
    import urllib.request
    headers = headers or {
        "User-Agent": "NextSAST/7.1",
        "Accept": "application/rss+xml, application/xml, text/xml, */*",
    }
    for attempt in range(max_tries):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except Exception as e:
            wait = (attempt + 1) * 2.0
            logger.debug("[fetch_text] %s 오류: %s", url, e)
            if attempt < max_tries - 1:
                time.sleep(wait)
    return None
