# Phishing URL Detector

A lightweight, rule-based phishing URL detector written in Python. It scores a URL from 0 to 100 using lexical and structural heuristics and explains every point it adds, so each verdict can be audited.

## Features

- Pure Python standard library, no dependencies for the detector itself
- Transparent scoring: each triggered rule is printed with its weight
- Heuristics: missing HTTPS, IP address as host, `@` in the authority part, very long URLs, excessive subdomains, Punycode, URL shorteners, risky TLDs, unusual ports, suspicious keywords, brand impersonation, free hosting platforms, random-looking subdomains, typosquatting (leetspeak and Levenshtein distance against known brands)
- Evaluation script with threshold sweep
- Unit tests with `pytest`

## Usage

```bash
python3 phishing_detector.py "http://google.com@evil.xyz"
```

Example output (rule messages are in Moroccan Darija):

```
URL: http://google.com@evil.xyz
Score: 70/100 -> PHISHING (khatir)
   +10: no HTTPS
   +25: '@' in URL (hides the real destination)
   +15: risky TLD (.xyz)
   +20: impersonates 'google' but the domain is not google
```

Batch mode and JSON output:

```bash
python3 phishing_detector.py --file urls.txt
python3 phishing_detector.py --json "https://example.com"
```

Verdicts: `SAFE` (< 25), `SUSPICIOUS` (25-49), `PHISHING` (>= 50).

## Run the tests

```bash
pip install pytest
pytest -v
```

## Evaluation

Datasets (not committed, to avoid storing live phishing URLs):

- Phishing: 300 URLs from the OpenPhish community feed
- Legitimate: top 500 domains from the Tranco list

```bash
python3 evaluate.py
```

| Threshold | Recall | False positives | Accuracy |
|----------:|-------:|----------------:|---------:|
| 20 | 60.3% | 7.0% | 80.8% |
| 25 | 58.0% | 1.0% | 83.6% |
| 35 | 46.7% | 0.0% | 80.0% |
| 50 | 25.0% | 0.0% | 71.9% |
| 65 | 2.7% | 0.0% | 63.5% |

A threshold of 25 gives the best balance (58% recall, 1% false positives), so it is used as the `SUSPICIOUS` cutoff.

## Limitations

- Heuristics only look at the URL string, not the page content, certificate, domain age or reputation. Many phishing URLs look completely normal.
- The phishing sample comes from a single feed snapshot dominated by free-hosting domains (`*.pages.dev`), and the free-hosting rules were tuned after seeing it, so the results are optimistic.
- The legitimate sample is made of well-known domains. Small legitimate sites, especially developer sites on free hosting, would score higher and cause more false positives.
- Brand impersonation covers only a short hard-coded brand list.
- Typosquatting detection is covered by unit tests only: the evaluation datasets contain almost no typosquatted domains, so it does not change the table above.

## Roadmap

- WHOIS domain age
- TLS certificate checks

## Safety note

Never open URLs from phishing feeds in a browser. This tool only reads them as strings.
