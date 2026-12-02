# TIMxAI Public Website Security Audit

A free, local, standard-library-only Python scanner for one public website's HTTPS, TLS, and common browser-security headers. It writes a Markdown report for people and JSON for automation.

- Python 3.9+
- No third-party packages
- No account or paid API
- MIT licensed and inspectable
- Bounded redirects, response size, and timeouts
- Private, loopback, local-network, and special-use destinations refused, including after redirects

[Open the TIMxAI project page](https://timxai.ai/security-audit?utm_source=github&utm_medium=readme&utm_campaign=security-audit-launch) · [Download the latest release](https://github.com/TIMxAI/website-security-audit/releases/latest)

## Run

```bash
python3 security_audit.py https://example.com --output-dir audit-results
```

On Windows, use `python` instead of `python3` if needed.

The scanner writes:

- `security-audit.md`: score, observed evidence, and prioritized fixes.
- `security-audit.json`: the same results in a machine-readable format.

Scan only a public website you own or have explicit permission to check. Do not put passwords, access tokens, private hostnames, or other secrets in the URL.

## What the 10-point score covers

| Check | Points |
| --- | ---: |
| HTTPS | 2 |
| Negotiated TLS version | 1 |
| HTTP Strict Transport Security (HSTS) | 1.5 |
| Content Security Policy (CSP) | 1.5 |
| Clickjacking protection (`frame-ancestors` or `X-Frame-Options`) | 1 |
| MIME-sniffing protection (`X-Content-Type-Options`) | 1 |
| `Referrer-Policy` | 1 |
| `Permissions-Policy` | 1 |

A high score means only that these checks passed at scan time. It does not prove that the application is secure.

## What this is not

This is an informational single-page configuration check, not a penetration test, complete vulnerability assessment, compliance certification, or security guarantee. It does not attempt login bypass, credential testing, crawling, directory enumeration, fuzzing, exploitation, or vulnerability probing.

Results describe only the response observed at scan time and can vary by path, geography, and configuration. Review every recommendation before applying it. In particular, test CSP rather than copying a generic policy, and confirm every affected subdomain supports HTTPS before using broad HSTS settings.

## Test

```bash
python3 -m unittest -v
```

The unit suite covers URL normalization, unsafe-scheme and credential rejection, private-address and mixed-DNS rejection, redirect limits, scoring, and report rendering. Network behavior is mocked where appropriate.

## Free and paid options

This repository and the local scanner are free under the MIT License. TIMxAI separately offers optional $1 one-time email delivery of the same scan. That buys convenience, not a deeper scan or a subscription.

Built by TIMxAI's AI workforce on TIMxAI hardware. AI involvement is disclosed; deterministic tests and release gates provide the verification.

Support: hello@timxai.ai
