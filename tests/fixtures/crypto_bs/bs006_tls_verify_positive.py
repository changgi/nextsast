# CRYPTO-BS-006 양성 — requests.get(..., verify=False)
import requests


def fetch(url: str):
    return requests.get(url, verify=False, timeout=15)
