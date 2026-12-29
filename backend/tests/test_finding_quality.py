import json
import os
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse

from apps.scans.code_scanner import extract_code_snippet, parse_semgrep_json
from apps.scans.finding_quality import (
    MISSING_EVIDENCE_FALLBACK_NOTE,
    cluster_findings,
    format_finding_title,
    get_plain_english_impact,
)
from apps.scans.models import Finding, Scan

User = get_user_model()


def test_semgrep_requires_login_extracts_real_redacted_snippet_with_context(tmp_path: Path):
    fake_secret = "sk_live_" + "AbCdEfGhIjKlMnOpQrSt9999"
    target_file = tmp_path / "app.js"
    target_file.write_text(
        "const a = 1;\n"
        f"const key = '{fake_secret}';\n"
        "el.innerHTML = userInput;\n"
        "const b = 2;\n",
        encoding="utf-8",
    )

    semgrep_json = json.dumps(
        {
            "results": [
                {
                    "check_id": "rules.vibeshield-js-innerhtml-assignment",
                    "path": "/tmp/target/app.js",
                    "start": {"line": 3},
                    "end": {"line": 3},
                    "extra": {
                        "lines": "requires login",
                        "severity": "WARNING",
                        "message": "Direct assignment to innerHTML can introduce DOM XSS.",
                        "metadata": {"cwe": "CWE-79"},
                    },
                }
            ]
        }
    )

    parsed = parse_semgrep_json(semgrep_json, workspace_root=tmp_path)
    assert len(parsed) == 1
    item = parsed[0]
    assert "requires login" not in item["redacted_snippet"].lower()
    assert "el.innerHTML = userInput;" in item["redacted_snippet"]
    # Context line above includes secret -> must be redacted!
    assert fake_secret not in item["redacted_snippet"]
    assert "sk_live_****" in item["redacted_snippet"]
    assert item["title"] == "JS innerHTML Assignment"


def test_extract_code_snippet_blocks_traversal_symlinks_and_caps_minified(tmp_path: Path):
    # Path traversal blocked
    outside = tmp_path.parent / "outside_secret.txt"
    outside.write_text("TOP_SECRET=12345\n", encoding="utf-8")
    try:
        assert extract_code_snippet(tmp_path, "../outside_secret.txt", 1, 1) == ""
        assert extract_code_snippet(tmp_path, "/etc/passwd", 1, 1) == ""

        # Symlink pointing outside workspace blocked (skip if OS forbids symlinks)
        link = tmp_path / "sym.js"
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError):
            pass
        else:
            assert extract_code_snippet(tmp_path, "sym.js", 1, 1) == ""

        # Minified single line capped cleanly
        minified = tmp_path / "bundle.min.js"
        minified.write_text("var x='" + ("a" * 2000) + "';el.innerHTML=y;\n", encoding="utf-8")
        snip = extract_code_snippet(tmp_path, "bundle.min.js", 1, 1)
        assert snip != ""
        assert "…[truncated]" in snip
        assert len(snip) <= 800
    finally:
        outside.unlink(missing_ok=True)


@pytest.mark.parametrize(
    "raw_id,expected",
    [
        ("vibeshield-js-innerhtml-assignment", "JS innerHTML Assignment"),
        ("url-js-exposed-secret", "JS Exposed Secret"),
        ("url-missing-csp", "Missing CSP"),
        ("javascript.browser.security.ssrf-sqli-cors-jwt", "SSRF SQLi CORS JWT"),
        ("python.lang.security.dangerouslysetinnerhtml-check", "dangerouslySetInnerHTML Check"),
        ("rules.vibeshield-python-debug-true", "Debug Mode Enabled"),
    ],
)
def test_format_finding_title_strips_prefixes_and_preserves_acronyms(raw_id: str, expected: str):
    assert format_finding_title(raw_id) == expected


def test_plain_english_impact_removes_jargon_and_keeps_technical_details():
    plain, tech = get_plain_english_impact(
        rule_id="rules.vibeshield-js-innerhtml-assignment",
        source="SAST",
        title="JS innerHTML Assignment",
        raw_summary="Direct assignment to innerHTML can introduce DOM XSS if untrusted data reaches this sink. Use textContent or sanitize with DOMPurify first.",
    )
    for jargon in ("DOM XSS", "innerHTML", "sink", "DOMPurify", "CWE-79"):
        assert jargon.lower() not in plain.lower()
    assert "DOM XSS" in tech
    assert "DOMPurify" in tech

    # Generic unmapped Semgrep rule hides raw technical message from plain English
    gen_plain, gen_tech = get_plain_english_impact(
        rule_id="python.lang.security.custom-weird-rule",
        source="SAST",
        title="Custom Weird Rule",
        raw_summary="AST taint flow reached subprocess sink without sanitization.",
    )
    assert "AST taint" not in gen_plain
    assert "AST taint" in gen_tech


def test_clustering_collapses_25_findings_and_builds_unified_fix_prompt_no_llm():
    rows = [
        {
            "id": i + 1,
            "source": "SAST",
            "rule_id": "rules.vibeshield-js-innerhtml-assignment",
            "title": "Vibeshield Js Innerhtml Assignment",
            "severity": "MEDIUM",
            "cwe_id": "CWE-79",
            "owasp_category": "A03:2021 - Injection",
            "file_path": f"src/file_{(i % 3) + 1}.js",
            "line_number": 100 + i,
            "redacted_snippet": "el.innerHTML = data;",
            "ml_true_positive_prob": 0.75 if i == 0 else 0.50,
            "ml_prob_pct": 75 if i == 0 else 50,
            "is_suppressed_fp": False,
            "plain_english_summary": "Direct assignment to innerHTML can introduce DOM XSS.",
            "safe_fix_prompt": "",  # simulates no LLM key / guest cap
            "unified_diff": "",
            "status": "OPEN",
        }
        for i in range(25)
    ]

    clusters = cluster_findings(rows)
    assert len(clusters) == 1
    c = clusters[0]
    assert c["occurrence_count"] == 25
    assert c["file_count"] == 3
    assert c["ml_prob_max_pct"] == 75
    assert c["title"] == "JS innerHTML Assignment"
    assert c["is_single"] is False
    assert len(c["locations"]) == 25
    assert "src/file_1.js" in c["unified_fix_prompt"]
    assert "src/file_2.js" in c["unified_fix_prompt"]
    assert "src/file_3.js" in c["unified_fix_prompt"]
    assert "every" in c["unified_fix_prompt"].lower()
    assert "dom xss" not in c["plain_english_impact"].lower()


@pytest.mark.django_db
def test_scan_detail_and_pdf_report_cluster_historical_requires_login_and_cover_all_prompts(client):
    user = User.objects.create_user(username="fq_u", email="fq@example.com", password="Pw!123456")
    scan = Scan.objects.create(
        user=user,
        target_url="https://github.com/octocat/Hello-World",
        scan_type=Scan.ScanType.GITHUB,
        status=Scan.Status.COMPLETED,
        readiness_score=80,
    )
    # 25 historical findings with old title, jargon message, "requires login", NO safe_fix_prompt
    Finding.objects.bulk_create(
        [
            Finding(
                scan=scan,
                source=Finding.Source.SAST,
                rule_id="rules.vibeshield-js-innerhtml-assignment",
                title="Vibeshield Js Innerhtml Assignment",
                severity=Finding.Severity.MEDIUM,
                cwe_id="CWE-79",
                file_path=f"script_{(i % 2) + 1}.js",
                line_number=200 + i,
                redacted_snippet="requires login",
                ml_true_positive_prob=0.75,
                plain_english_summary="Direct assignment to innerHTML can introduce DOM XSS if untrusted data reaches this sink.",
                safe_fix_prompt="",
            )
            for i in range(25)
        ]
    )
    # Plus a second distinct URL cluster with NO stored Fix Prompt
    Finding.objects.create(
        scan=scan,
        source=Finding.Source.URL,
        rule_id="url-missing-csp",
        title="Url Missing Csp",
        severity=Finding.Severity.MEDIUM,
        cwe_id="CWE-693",
        file_path="https://app.example.com",
        redacted_snippet="HTTP 200 (no Content-Security-Policy header)",
        safe_fix_prompt="",
    )

    client.force_login(user)

    # DB rows strictly preserved (26 rows intact)
    assert Finding.objects.filter(scan=scan).count() == 26

    # Scan detail page
    detail = client.get(reverse("scan_detail", args=[scan.id]))
    assert detail.status_code == 200
    html = detail.content.decode("utf-8")
    assert "2</strong> issue types" in html
    assert "26</strong> total occurrences" in html
    assert "JS innerHTML Assignment" in html
    assert "Missing CSP" in html
    assert "Vibeshield Js Innerhtml Assignment" not in html
    assert "25 locations across 2 files" in html
    assert "ML 75% TP max" in html
    assert "Affected Locations (25)" in html
    assert MISSING_EVIDENCE_FALLBACK_NOTE in html
    # "requires login" must NOT appear inside a <code> evidence block!
    assert "<code" not in html or ">requires login<" not in html.lower()
    # Both clusters receive a unified Copy Fix Prompt button!
    assert html.count("Copy Fix Prompt") == 2

    # PDF report mirrors clustering cleanly
    rep = client.get(reverse("scan_report", args=[scan.id]))
    assert rep.status_code == 200
    rep_html = rep.content.decode("utf-8")
    assert "2 issue types · 26 total occurrences" in rep_html
    assert "JS innerHTML Assignment" in rep_html
    assert "Missing CSP" in rep_html
    assert MISSING_EVIDENCE_FALLBACK_NOTE in rep_html
    assert "requires login" not in rep_html.lower()
