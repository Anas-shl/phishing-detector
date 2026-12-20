from phishing_detector import analyze


def test_safe_url():
    _, verdict, _ = analyze("https://www.google.com")
    assert verdict == "SAFE"


def test_ip_url_is_flagged():
    score, _, reasons = analyze("http://192.168.1.5/login")
    assert score >= 25
    assert any("IP" in r for r in reasons)


def test_at_symbol_in_host_is_flagged():
    _, _, reasons = analyze("http://google.com@evil.xyz")
    assert any("'@'" in r for r in reasons)


def test_at_symbol_in_path_not_flagged():
    _, _, reasons = analyze("https://example.com/user@name")
    assert not any("'@'" in r for r in reasons)


def test_brand_impersonation():
    _, _, reasons = analyze("http://paypal.evil-site.xyz/login")
    assert any("paypal" in r for r in reasons)


def test_real_brand_domain_not_flagged():
    _, _, reasons = analyze("https://www.paypal.com")
    assert not any("kay-imitiy" in r for r in reasons)


def test_shortener():
    _, _, reasons = analyze("https://bit.ly/abc123")
    assert any("mkhtasar" in r for r in reasons)


def test_free_hosting_flagged():
    _, _, reasons = analyze("https://balkavi-zurmelo-cu20.pages.dev/")
    assert any("mjanya" in r for r in reasons)


def test_random_subdomain_flagged():
    _, _, reasons = analyze("https://balkavi-zurmelo-cu20.pages.dev/")
    assert any("3chwa2i" in r for r in reasons)
