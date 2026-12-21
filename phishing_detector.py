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


LEET = str.maketrans("013457", "oleast")


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def typosquat_target(host: str):
    parts = host.split(".")
    if len(parts) < 2:
        return None
    label = parts[-2]
    if label in KNOWN_BRANDS:
        return None
    norm = label.translate(LEET).replace("rn", "m").replace("vv", "w")
    for brand in KNOWN_BRANDS:
        if norm == brand:
            return brand
        if len(brand) >= 5 and levenshtein(norm, brand) == 1:
            return brand
    return None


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
        flag(15, f"TLD dangerous (.{host.split('.')[-1]})")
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
    target = typosquat_target(host)
    if target:
        flag(35, f"typosquatting: domain qrib l-'{target}'")
    if re.search(r"%[0-9a-fA-F]{2}", url):
        flag(5, "URL encoding mcha7")

    score = min(score, 100)
    verdict = "SAFE" if score < 25 else "SUSPICIOUS" if score < 50 else "PHISHING (dangerous)"
    return score, verdict, reasons


def main():
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Heuristic phishing URL detector")
    parser.add_argument("urls", nargs="*", help="URLs to analyze")
    parser.add_argument("-f", "--file", help="file with one URL per line")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    urls = list(args.urls)
    if args.file:
        with open(args.file) as fh:
            urls += [line.strip() for line in fh if line.strip()]
    if not urls:
        parser.print_help()
        sys.exit(1)

    results = []
    for url in urls:
        score, verdict, reasons = analyze(url)
        results.append({"url": url, "score": score, "verdict": verdict, "reasons": reasons})

    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
        return
    for r in results:
        print(f"\nURL: {r['url']}\nScore: {r['score']}/100 -> {r['verdict']}")
        for reason in r["reasons"]:
            print("  ", reason)


if __name__ == "__main__":
    main()
