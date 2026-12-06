"""
forensic/collectors/_parallel.py
NextSAST v7.1 — 병렬 수집 유틸리티

포렌식 수집기들을 ThreadPoolExecutor로 병렬 실행하여
수집 시간을 단축합니다.
"""
from __future__ import annotations
import concurrent.futures
import logging
import time
from typing import Callable, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


def run_collectors_parallel(
    collectors: List[Tuple[str, Callable]],
    max_workers: int = 4,
    timeout: int = 120,
) -> Dict:
    """
    여러 수집기를 병렬로 실행

    Args:
        collectors: [(이름, 함수), ...] 리스트
        max_workers: 최대 스레드 수
        timeout:     각 수집기 타임아웃 (초)

    Returns:
        {이름: 결과} 딕셔너리
    """
    results = {}
    start   = time.time()

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        future_map = {
            ex.submit(_safe_run, fn, timeout): name
            for name, fn in collectors
        }
        for future in concurrent.futures.as_completed(
            future_map, timeout=timeout + 10
        ):
            name = future_map[future]
            try:
                results[name] = future.result(timeout=timeout)
            except concurrent.futures.TimeoutError:
                results[name] = {"error": f"타임아웃 ({timeout}초)", "timeout": True}
                logger.warning("[Parallel] %s 타임아웃", name)
            except Exception as e:
                results[name] = {"error": str(e)[:100]}
                logger.debug("[Parallel] %s 실패: %s", name, e)

    logger.info("[Parallel] 수집 완료: %d개 / %.2f초",
                len(collectors), time.time()-start)
    return results


def _safe_run(fn: Callable, timeout: int) -> Dict:
    """타임아웃과 함께 함수 실행"""
    result = fn()
    return result if isinstance(result, dict) else {"data": result}


def batch_hash_check(
    file_paths: List[str],
    max_workers: int = 8,
) -> Dict[str, str]:
    """
    파일 목록의 SHA256 해시를 병렬 계산

    Returns:
        {파일경로: sha256해시} 딕셔너리
    """
    import hashlib, os

    def calc_one(path: str) -> Tuple[str, str]:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return path, h.hexdigest()
        except Exception:
            return path, ""

    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        for path, hash_val in ex.map(calc_one, file_paths):
            if hash_val:
                results[path] = hash_val
    return results
