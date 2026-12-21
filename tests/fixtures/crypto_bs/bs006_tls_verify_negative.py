# CRYPTO-BS-006 음성 — 인증서 검증을 켠다
import ssl

import requests


def fetch(url: str):
    return requests.get(url, verify=True, timeout=15)


def context():
    return ssl.create_default_context()
