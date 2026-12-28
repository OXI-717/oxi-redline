# Synthetic Opengrep fixture (positive + sanitized cases).
from urllib.parse import urlparse
import requests


def assert_allowed_outbound_url(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    if parsed.hostname != "api.example.invalid":
        raise ValueError("disallowed outbound host")
    return raw_url


def fetch_upstream(url: str):
    # ruleid: oxi-redline.py.interfile-ssrf
    return requests.get(url, timeout=5)


def vulnerable_webhook_check(request):
    target = request.args.get("target", "https://api.example.invalid/health")
    return fetch_upstream(target)


def safe_webhook_check(request):
    safe_target = assert_allowed_outbound_url(
        request.args.get("target", "https://api.example.invalid/health")
    )
    # ok: oxi-redline.py.interfile-ssrf
    return requests.get(safe_target, timeout=5)
