#!/usr/bin/env python3
"""Phishing URL detector (heuristic). Usage: python phishing_detector.py <url> [<url> ...]"""
import re
import sys
import ipaddress
from urllib.parse import urlparse

SUSPICIOUS_WORDS = ["login", "verify", "secure", "account", "update", "bank",
                    "confirm", "password", "signin", "wallet", "paypal", "support"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly"}
RISKY_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "work"}
FREE_HOSTING = ("pages.dev", "workers.dev", "github.io", "netlify.app",
                "vercel.app", "web.app", "firebaseapp.com", "weebly.com",
                "blogspot.com", "herokuapp.com", "glitch.me", "000webhostapp.com")
KNOWN_BRANDS = ["paypal", "google", "facebook", "microsoft", "apple", "amazon", "instagram"]


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def analyze(url: str):
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    score, reasons = 0, []

    def flag(points, msg):
        nonlocal score
        score += points
        reasons.append(f"+{points}: {msg}")

    if parsed.scheme != "https":
        flag(10, "makaysta3mlch HTTPS")
    if is_ip(host):
        flag(30, "IP blast domain")
    if "@" in parsed.netloc:
        flag(25, "kayn '@' f URL (kaykhbi l destination l7a9i9i)")
    if len(url) > 75:
        flag(10, f"URL twil ({len(url)} caractères)")
    if host.count(".") >= 4:
        flag(15, "bzaf dyal subdomains")
    if host.startswith("xn--") or "xn--" in host:
        flag(20, "Punycode (ymkn homograph attack)")
    if "-" in host and host.count("-") >= 3:
        flag(10, "bzaf dyal '-' f domain")
    if host in SHORTENERS:
        flag(15, "link mkhtasar (shortener)")
    if host.split(".")[-1] in RISKY_TLDS:
        flag(15, f"TLD khatir (.{host.split('.')[-1]})")
    if parsed.port and parsed.port not in (80, 443):
        flag(10, f"port ghrib ({parsed.port})")
    words = [w for w in SUSPICIOUS_WORDS if w in url.lower()]
    if words:
        flag(5 * min(len(words), 4), f"kalimat mchbouha: {', '.join(words)}")
    for brand in KNOWN_BRANDS:
        root = ".".join(host.split(".")[-2:])
        if brand in url.lower() and not root.startswith(brand + "."):
            flag(20, f"kay-imitiy '{brand}' walakin domain machi dyalo")
            break
    if host.endswith(FREE_HOSTING):
        flag(30, "hosted 3la platform mjanya (3adatan kat-ista3mlha phishing)")
    first_label = host.split(".")[0]
    if re.search(r"[a-z]+-[a-z]+-[a-z]*\d+", first_label):
        flag(20, "subdomain b chkl 3chwa2i (mot-mot-raqm)")
    if re.search(r"%[0-9a-fA-F]{2}", url):
        flag(5, "URL encoding mcha7")

    score = min(score, 100)
    verdict = "SAFE" if score < 25 else "SUSPICIOUS" if score < 50 else "PHISHING (khatir)"
    return score, verdict, reasons


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    for url in sys.argv[1:]:
        score, verdict, reasons = analyze(url)
        print(f"\nURL: {url}\nScore: {score}/100 -> {verdict}")
        for r in reasons:
            print("  ", r)


if __name__ == "__main__":
    main()
