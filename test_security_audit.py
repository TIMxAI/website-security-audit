#!/usr/bin/env python3
import unittest
from unittest.mock import patch

import security_audit as audit


def addrinfo(address, port=443):
    return [(2, 1, 6, "", (address, port))]


def observation(headers=None, final_url="https://example.com/", tls="TLSv1.3"):
    return {
        "final_url": final_url,
        "http_status": 200,
        "headers": headers or [],
        "tls": {"version": tls, "cipher": "TEST"},
    }


class UrlSafetyTests(unittest.TestCase):
    def test_adds_https_and_normalizes_host(self):
        self.assertEqual(audit.normalize_url("Example.COM"), "https://example.com/")

    def test_rejects_non_http_schemes(self):
        for value in ["file:///etc/passwd", "ftp://example.com", "gopher://example.com"]:
            with self.subTest(value=value), self.assertRaises(audit.AuditError):
                audit.normalize_url(value)

    def test_rejects_embedded_credentials(self):
        with self.assertRaises(audit.AuditError):
            audit.normalize_url("https://user:pass@example.com/")

    def test_rejects_control_characters_and_long_urls(self):
        with self.assertRaises(audit.AuditError):
            audit.normalize_url("https://example.com/\nHost: internal")
        with self.assertRaises(audit.AuditError):
            audit.normalize_url("https://example.com/" + "a" * 2100)

    def test_rejects_private_loopback_and_special_addresses(self):
        blocked = ["127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1", "0.0.0.0", "224.0.0.1", "::1"]
        for address in blocked:
            port = 443 if address != "::1" else 443
            record = [(2, 1, 6, "", (address, port))]
            if ":" in address:
                record = [(10, 1, 6, "", (address, port, 0, 0))]
            with self.subTest(address=address), patch("socket.getaddrinfo", return_value=record):
                with self.assertRaises(audit.AuditError):
                    audit.resolve_target("https://example.com/")

    def test_rejects_when_any_dns_answer_is_private(self):
        records = addrinfo("93.184.216.34") + addrinfo("10.0.0.1")
        with patch("socket.getaddrinfo", return_value=records), self.assertRaises(audit.AuditError):
            audit.resolve_target("https://example.com/")

    def test_accepts_public_dns(self):
        with patch("socket.getaddrinfo", return_value=addrinfo("93.184.216.34")):
            target = audit.resolve_target("https://example.com/a?q=1")
        self.assertEqual(target.address, "93.184.216.34")
        self.assertEqual(target.host_header, "example.com")
        self.assertEqual(target.path, "/a?q=1")


class RedirectTests(unittest.TestCase):
    def test_redirect_target_is_normalized_and_followed(self):
        responses = [
            (302, [("Location", "/next")], b"", False, {"version": "TLSv1.3", "cipher": "x"}),
            (200, [], b"ok", False, {"version": "TLSv1.3", "cipher": "x"}),
        ]
        with patch.object(audit, "fetch_once", side_effect=responses) as fetch:
            result = audit.fetch_with_redirects("https://example.com/")
        self.assertEqual(result["final_url"], "https://example.com/next")
        self.assertEqual(fetch.call_count, 2)

    def test_redirect_limit_is_enforced(self):
        response = (302, [("Location", "/again")], b"", False, {"version": None, "cipher": None})
        with patch.object(audit, "fetch_once", return_value=response), self.assertRaises(audit.AuditError):
            audit.fetch_with_redirects("https://example.com/")


class ScoringTests(unittest.TestCase):
    def test_full_score_with_all_protections(self):
        result = audit.evaluate_checks(observation([
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ("Permissions-Policy", "camera=(), microphone=()"),
        ]))
        self.assertEqual(sum(item["earned"] for item in result), 10)
        self.assertTrue(all(item["status"] == "pass" for item in result))

    def test_missing_headers_score_zero_on_http(self):
        result = audit.evaluate_checks(observation(final_url="http://example.com/", tls=None))
        self.assertEqual(sum(item["earned"] for item in result), 0)
        self.assertEqual(result[0]["priority"], "high")

    def test_short_hsts_gets_partial_credit(self):
        result = audit.evaluate_checks(observation([("Strict-Transport-Security", "max-age=60")]))
        hsts = next(item for item in result if item["id"] == "hsts")
        self.assertEqual(hsts["earned"], 0.75)
        self.assertEqual(hsts["status"], "partial")

    def test_frame_ancestors_counts_as_clickjacking_protection(self):
        result = audit.evaluate_checks(observation([("Content-Security-Policy", "frame-ancestors 'self'")]))
        item = next(item for item in result if item["id"] == "clickjacking")
        self.assertEqual(item["status"], "pass")


class RenderingTests(unittest.TestCase):
    def test_markdown_contains_score_scope_and_disclaimer(self):
        checks = audit.evaluate_checks(observation())
        report = {
            "score": sum(x["earned"] for x in checks), "score_maximum": 10,
            "requested_url": "https://example.com/", "final_url": "https://example.com/",
            "http_status": 200, "tls": {"version": "TLSv1.3"}, "generated_at": "2026-01-01T00:00:00+00:00",
            "checks": checks, "prioritized_fixes": [],
        }
        text = audit.render_markdown(report)
        self.assertIn("**Score: 3.0 / 10**", text)
        self.assertIn("Informational scan only", text)
        self.assertIn("No exploit attempts", text)


if __name__ == "__main__":
    unittest.main()
