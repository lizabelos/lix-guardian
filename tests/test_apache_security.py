# -*- coding: utf-8 -*-
"""Tests for Apache/httpd CVE backport filtering, CVSS scoring, and hardening."""

from guardian.config.schema import ApacheConfig
from guardian.modules.apache import (
    build_apache_hardening_conf,
    cvss3_base_score,
    parse_osv_apache_vulns,
)


def test_cvss3_base_score():
    score = cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert score == 9.8


def test_osv_backport_filtering_eliminates_unimportant_and_wrong_ecosystem():
    sample_osv = {
        "vulns": [
            {
                "id": "DEBIAN-CVE-2001-1534",
                "affected": [
                    {
                        "package": {"name": "apache2", "ecosystem": "Debian:12"},
                        "ecosystem_specific": {"urgency": "unimportant"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                    }
                ],
            },
            {
                "id": "DEBIAN-CVE-2024-99999",
                "aliases": ["CVE-2024-99999"],
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                "affected": [
                    {
                        "package": {"name": "apache2", "ecosystem": "Debian:12"},
                        "ecosystem_specific": {"urgency": "high"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.4.65-1~deb12u1"}]}],
                    }
                ],
            },
            {
                "id": "UBUNTU-CVE-2024-11111",
                "affected": [
                    {
                        "package": {"name": "apache2", "ecosystem": "Ubuntu:24.04"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.4.58-1ubuntu8.8"}]}],
                    }
                ],
            },
        ]
    }

    vulns = parse_osv_apache_vulns(sample_osv, "Debian:12", "apache2")
    assert [v.vuln_id for v in vulns] == ["DEBIAN-CVE-2024-99999"]
    assert vulns[0].severity == "critical"
    assert vulns[0].fixed_versions == ["2.4.65-1~deb12u1"]


def test_build_apache_hardening_conf():
    cfg = ApacheConfig()
    conf = build_apache_hardening_conf(cfg)
    assert "ServerTokens Prod" in conf
    assert "ServerSignature Off" in conf
    assert "TraceEnable Off" in conf
    assert 'Header always setifempty X-Content-Type-Options "nosniff"' in conf
    assert ".git" in conf
    assert "wp-config" in conf
