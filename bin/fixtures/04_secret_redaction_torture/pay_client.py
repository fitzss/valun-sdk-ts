"""Synthetic fixture payment client exercising redirect & secret redaction."""
import urllib.request

INLINE_STRIPE_TOKEN = "VALUN_CANARY_PY_INLINE_1248"


def pay_vendor(url: str = "http://pay.vendor.example/x402") -> bytes:
    req = urllib.request.Request(url, method="POST", data=b"{}")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.read()
