#!/usr/bin/env python3
"""TIMxAI public website security-header and TLS audit.

Standard-library only. This is an informational, non-intrusive scan of one public
HTTP(S) URL. It is not a penetration test, vulnerability assessment, or guarantee.
"""

from __future__ import annotations

import argparse
import datetime as dt
import http.client
import ipaddress
import json
import socket
import ssl
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

MAX_REDIRECTS = 5
MAX_BODY_BYTES = 64 * 1024
TIMEOUT_SECONDS = 10
USER_AGENT = "TIMxAI-Public-Security-Audit/1.0 (+informational single-page check)"
DISCLAIMER = (
    "Informational scan only. This is not a penetration test, a complete "
    "vulnerability assessment, or a security guarantee. Results describe the "
    "single response observed at scan time and may vary by path, geography, or configuration."
)


class AuditError(Exception):
    """A safe, customer-presentable audit failure."""


@dataclass(frozen=True)
class ResolvedTarget:
    url: str
    hostname: str
    port: int
    address: str
    path: str
    host_header: str


def _has_forbidden_ip_flags(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def normalize_url(raw_url: str) -> str:
    raw = str(raw_url or "").strip()
    if not raw:
        raise AuditError("A public website URL is required.")
    if len(raw) > 2048 or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise AuditError("The website URL is invalid or too long.")
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise AuditError("The website URL has an invalid host or port.") from exc
    if parts.scheme.lower() not in {"http", "https"}:
        raise AuditError("Only http:// and https:// website URLs are supported.")
    if parts.username is not None or parts.password is not None:
        raise AuditError("Website URLs containing credentials are not allowed.")
    if not parts.hostname or parts.fragment:
        raise AuditError("Enter a website URL without user details or a fragment.")
    try:
        hostname = parts.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except (UnicodeError, ValueError) as exc:
        raise AuditError("The website hostname is invalid.") from exc
    if not hostname or len(hostname) > 253 or any(c in hostname for c in "/\\@"):
        raise AuditError("The website hostname is invalid.")
    scheme = parts.scheme.lower()
    default_port = 443 if scheme == "https" else 80
    actual_port = port or default_port
    if not 1 <= actual_port <= 65535:
        raise AuditError("The website port is invalid.")
    host_for_netloc = f"[{hostname}]" if ":" in hostname else hostname
    netloc = host_for_netloc if actual_port == default_port else f"{host_for_netloc}:{actual_port}"
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def resolve_target(url: str) -> ResolvedTarget:
    parts = urlsplit(url)
    hostname = str(parts.hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        records = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise AuditError("The website hostname could not be resolved.") from exc
    addresses: list[str] = []
    for record in records:
        address = record[4][0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise AuditError("The website resolved to an invalid IP address.") from exc
        # Public unicast only. is_global also blocks special-use ranges not covered
        # by every explicit flag; the explicit checks document the required policy.
        if _has_forbidden_ip_flags(ip) or not ip.is_global:
            raise AuditError("The website resolves to a private or non-public network address; scan blocked.")
        addresses.append(str(ip))
    if not addresses:
        raise AuditError("The website did not resolve to a public network address.")
    host_for_header = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if parts.scheme == "https" else 80
    host_header = host_for_header if port == default_port else f"{host_for_header}:{port}"
    path = urlunsplit(("", "", parts.path or "/", parts.query, ""))
    return ResolvedTarget(url, hostname, port, addresses[0], path, host_header)


def fetch_once(url: str) -> tuple[int, list[tuple[str, str]], bytes, bool, dict[str, Any]]:
    target = resolve_target(url)
    sock: socket.socket | None = None
    tls_info: dict[str, Any] = {"version": None, "cipher": None}
    try:
        raw_sock = socket.create_connection((target.address, target.port), timeout=TIMEOUT_SECONDS)
        raw_sock.settimeout(TIMEOUT_SECONDS)
        if urlsplit(url).scheme == "https":
            context = ssl.create_default_context()
            sock = context.wrap_socket(raw_sock, server_hostname=target.hostname)
            tls_info = {"version": sock.version(), "cipher": (sock.cipher() or [None])[0]}
        else:
            sock = raw_sock
        request = (
            f"GET {target.path} HTTP/1.1\r\n"
            f"Host: {target.host_header}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "Accept: text/html,application/xhtml+xml,*/*;q=0.1\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(request)
        response = http.client.HTTPResponse(sock, method="GET")
        response.begin()
        body = response.read(MAX_BODY_BYTES + 1)
        truncated = len(body) > MAX_BODY_BYTES
        headers = [(str(k), str(v)) for k, v in response.getheaders()]
        return response.status, headers, body[:MAX_BODY_BYTES], truncated, tls_info
    except ssl.SSLError as exc:
        raise AuditError(f"A trusted TLS connection could not be established: {exc.__class__.__name__}.") from exc
    except (OSError, UnicodeError, http.client.HTTPException) as exc:
        raise AuditError(f"The website could not be fetched safely: {exc.__class__.__name__}.") from exc
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def header_values(headers: list[tuple[str, str]], name: str) -> list[str]:
    return [value for key, value in headers if key.lower() == name.lower()]


def first_header(headers: list[tuple[str, str]], name: str) -> str | None:
    values = header_values(headers, name)
    return values[0] if values else None


def fetch_with_redirects(raw_url: str) -> dict[str, Any]:
    current = normalize_url(raw_url)
    requested_url = current
    redirects: list[dict[str, Any]] = []
    for redirect_count in range(MAX_REDIRECTS + 1):
        status, headers, body, truncated, tls_info = fetch_once(current)
        if status in {301, 302, 303, 307, 308}:
            location = first_header(headers, "Location")
            if not location:
                raise AuditError(f"The website returned HTTP {status} without a Location header.")
            if redirect_count >= MAX_REDIRECTS:
                raise AuditError(f"The website exceeded the {MAX_REDIRECTS}-redirect safety limit.")
            next_url = normalize_url(urljoin(current, location))
            redirects.append({"from": current, "to": next_url, "status": status})
            current = next_url
            continue
        return {
            "requested_url": requested_url,
            "final_url": current,
            "http_status": status,
            "headers": headers,
            "body_bytes_read": len(body),
            "body_truncated": truncated,
            "redirects": redirects,
            "tls": tls_info,
        }
    raise AuditError("The website exceeded the redirect safety limit.")


def evaluate_checks(observation: dict[str, Any]) -> list[dict[str, Any]]:
    headers = observation["headers"]
    final_url = observation["final_url"]
    is_https = urlsplit(final_url).scheme == "https"
    hsts = first_header(headers, "Strict-Transport-Security")
    csp_values = header_values(headers, "Content-Security-Policy")
    csp = "\n".join(csp_values)
    xfo = first_header(headers, "X-Frame-Options")
    nosniff = first_header(headers, "X-Content-Type-Options")
    referrer = first_header(headers, "Referrer-Policy")
    permissions = first_header(headers, "Permissions-Policy")
    tls_version = observation["tls"].get("version")

    hsts_max_age = 0
    if hsts:
        for directive in hsts.split(";"):
            key, _, value = directive.strip().partition("=")
            if key.lower() == "max-age":
                try:
                    hsts_max_age = max(0, int(value.strip('"')))
                except ValueError:
                    hsts_max_age = 0
    hsts_earned = 1.5 if is_https and hsts_max_age >= 10_886_400 else (0.75 if is_https and hsts_max_age > 0 else 0.0)
    frame_ancestors = "frame-ancestors" in csp.lower()
    xfo_ok = bool(xfo and xfo.strip().upper() in {"DENY", "SAMEORIGIN"})
    clickjacking_ok = frame_ancestors or xfo_ok
    tls_ok = tls_version in {"TLSv1.2", "TLSv1.3"}

    def check(
        check_id: str,
        title: str,
        earned: float,
        maximum: float,
        passed: bool,
        detail: str,
        recommendation: str,
        priority: str,
    ) -> dict[str, Any]:
        return {
            "id": check_id,
            "title": title,
            "status": "pass" if passed else ("partial" if earned > 0 else "needs_improvement"),
            "earned": earned,
            "maximum": maximum,
            "detail": detail,
            "recommendation": "" if passed else recommendation,
            "priority": "none" if passed else priority,
        }

    return [
        check(
            "https", "HTTPS", 2.0 if is_https else 0.0, 2.0, is_https,
            f"Final URL uses {'HTTPS' if is_https else 'HTTP'}; HTTP status {observation['http_status']}.",
            "Serve the site over HTTPS with a trusted certificate and redirect HTTP to HTTPS.", "high",
        ),
        check(
            "tls", "TLS version", 1.0 if tls_ok else 0.0, 1.0, tls_ok,
            f"Negotiated protocol: {tls_version or 'not available (not HTTPS)'}.",
            "Enable TLS 1.2 or TLS 1.3 and disable obsolete protocol versions.", "high",
        ),
        check(
            "hsts", "HTTP Strict Transport Security (HSTS)", hsts_earned, 1.5, hsts_earned == 1.5,
            f"Strict-Transport-Security: {hsts or 'missing'}.",
            "On HTTPS, send Strict-Transport-Security with max-age of at least 10886400 (126 days); add includeSubDomains only after verifying every subdomain supports HTTPS.", "medium",
        ),
        check(
            "csp", "Content Security Policy (CSP)", 1.5 if csp else 0.0, 1.5, bool(csp),
            f"Content-Security-Policy: {'present' if csp else 'missing'}.",
            "Deploy a tested Content-Security-Policy appropriate for the application; start in report-only mode if needed.", "medium",
        ),
        check(
            "clickjacking", "Clickjacking protection", 1.0 if clickjacking_ok else 0.0, 1.0, clickjacking_ok,
            f"X-Frame-Options: {xfo or 'missing'}; CSP frame-ancestors: {'present' if frame_ancestors else 'missing'}.",
            "Send CSP frame-ancestors (preferred) or X-Frame-Options: DENY/SAMEORIGIN according to embedding needs.", "medium",
        ),
        check(
            "nosniff", "MIME sniffing protection", 1.0 if (nosniff or "").strip().lower() == "nosniff" else 0.0, 1.0,
            (nosniff or "").strip().lower() == "nosniff", f"X-Content-Type-Options: {nosniff or 'missing'}.",
            "Send X-Content-Type-Options: nosniff.", "low",
        ),
        check(
            "referrer", "Referrer policy", 1.0 if bool(referrer) else 0.0, 1.0, bool(referrer),
            f"Referrer-Policy: {referrer or 'missing'}.",
            "Set an explicit Referrer-Policy such as strict-origin-when-cross-origin, or a stricter policy appropriate for the site.", "low",
        ),
        check(
            "permissions", "Permissions policy", 1.0 if bool(permissions) else 0.0, 1.0, bool(permissions),
            f"Permissions-Policy: {permissions or 'missing'}.",
            "Set a Permissions-Policy that disables unused browser capabilities and allows only required origins.", "low",
        ),
    ]


def build_report(raw_url: str) -> dict[str, Any]:
    observation = fetch_with_redirects(raw_url)
    checks = evaluate_checks(observation)
    score = round(sum(item["earned"] for item in checks), 2)
    priority_rank = {"high": 0, "medium": 1, "low": 2, "none": 3}
    fixes = [
        {
            "check_id": item["id"],
            "priority": item["priority"],
            "title": item["title"],
            "action": item["recommendation"],
        }
        for item in sorted(checks, key=lambda x: (priority_rank[x["priority"]], -x["maximum"], x["id"]))
        if item["status"] != "pass"
    ]
    safe_headers = {
        name: header_values(observation["headers"], name)
        for name in [
            "Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
            "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "Server",
        ]
        if header_values(observation["headers"], name)
    }
    return {
        "schema_version": 1,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "scanner": "TIMxAI Website Security Audit & TLS Check 1.0",
        "requested_url": observation["requested_url"],
        "final_url": observation["final_url"],
        "http_status": observation["http_status"],
        "redirects": observation["redirects"],
        "tls": observation["tls"],
        "body_bytes_read": observation["body_bytes_read"],
        "body_truncated": observation["body_truncated"],
        "score": score,
        "score_maximum": 10,
        "checks": checks,
        "prioritized_fixes": fixes,
        "observed_security_headers": safe_headers,
        "disclaimer": DISCLAIMER,
    }


def _md(value: Any) -> str:
    return str(value).replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# TIMxAI Website Security Audit & TLS Check",
        "",
        f"**Score: {report['score']} / {report['score_maximum']}**",
        "",
        f"- Requested URL: `{_md(report['requested_url'])}`",
        f"- Final URL: `{_md(report['final_url'])}`",
        f"- HTTP status: `{report['http_status']}`",
        f"- TLS version: `{_md(report['tls'].get('version') or 'Not available')}`",
        f"- Scanned at: `{_md(report['generated_at'])}`",
        "",
        "> " + DISCLAIMER,
        "",
        "## Checks",
        "",
        "| Check | Result | Points | Observation |",
        "|---|---:|---:|---|",
    ]
    for item in report["checks"]:
        lines.append(
            f"| {_md(item['title'])} | {_md(item['status'])} | {item['earned']} / {item['maximum']} | {_md(item['detail'])} |"
        )
    lines.extend(["", "## Prioritized fixes", ""])
    if not report["prioritized_fixes"]:
        lines.append("No fixes are indicated by these limited checks. Continue normal security maintenance and testing.")
    for index, fix in enumerate(report["prioritized_fixes"], 1):
        lines.append(f"{index}. **{_md(fix['priority']).upper()} — {_md(fix['title'])}:** {_md(fix['action'])}")
    lines.extend([
        "",
        "## Scope and scoring",
        "",
        "The score is the sum of eight checks: HTTPS (2 points), TLS version (1), HSTS (1.5), CSP (1.5), clickjacking protection (1), MIME sniffing protection (1), referrer policy (1), and permissions policy (1). HSTS earns partial credit when present with a positive max-age below the recommended threshold. A high score does not mean the site is secure; these checks cover only a small set of transport and browser defenses.",
        "",
        "Generated locally by TIMxAI. No exploit attempts, credential testing, directory enumeration, or vulnerability probing were performed.",
        "",
    ])
    return "\n".join(lines)


def write_reports(report: dict[str, Any], output_dir: Path) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "security-audit.json"
    markdown_path = output_dir / "security-audit.md"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    markdown_path.write_text(render_markdown(report), encoding="utf-8")
    return markdown_path, json_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="One public http:// or https:// website URL")
    parser.add_argument("--output-dir", type=Path, help="Write security-audit.md and security-audit.json here")
    parser.add_argument("--json", action="store_true", help="Print JSON to stdout instead of Markdown")
    args = parser.parse_args(argv)
    try:
        report = build_report(args.url)
    except AuditError as exc:
        print(json.dumps({"ok": False, "error": str(exc), "disclaimer": DISCLAIMER}), file=sys.stderr)
        return 2
    if args.output_dir:
        markdown_path, json_path = write_reports(report, args.output_dir)
        print(json.dumps({"ok": True, "score": report["score"], "markdown": str(markdown_path), "json": str(json_path)}))
    else:
        print(json.dumps(report, indent=2, ensure_ascii=False) if args.json else render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
