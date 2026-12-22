"""Unit tests for src/scanner.py."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src import scanner


def _make_vuln(
    cve_id: str,
    severity: str,
    pkg: str = "openssl",
    installed: str = "1.0.0",
    fixed: str = "1.0.1",
    v3_score: float | None = None,
) -> dict:
    entry: dict = {
        "VulnerabilityID": cve_id,
        "PkgName": pkg,
        "InstalledVersion": installed,
        "FixedVersion": fixed,
        "Severity": severity,
    }
    if v3_score is not None:
        entry["CVSS"] = {"nvd": {"V3Score": v3_score}}
    return entry


class TestParseTrivyReport:
    def test_clean_image_with_null_vulnerabilities(self) -> None:
        report = {
            "SchemaVersion": 2,
            "Results": [{"Target": "alpine:3.20", "Vulnerabilities": None}],
        }
        result = scanner.parse_trivy_report("alpine:3.20", report)

        assert result.image == "alpine:3.20"
        assert result.critical_count == 0
        assert result.high_count == 0
        assert result.top_cves == ()
        assert result.error is None
        assert result.is_clean is True

    def test_clean_image_with_empty_results(self) -> None:
        result = scanner.parse_trivy_report("scratch-app:1.0", {"Results": []})
        assert result.is_clean is True
        assert result.critical_count == 0
        assert result.high_count == 0

    def test_high_and_critical_counts_and_top_3_ranking(self) -> None:
        report = {
            "Results": [
                {
                    "Target": "app:1.0 (debian)",
                    "Vulnerabilities": [
                        _make_vuln("CVE-2026-1001", "LOW", "pkg-low", v3_score=2.0),
                        _make_vuln("CVE-2026-1002", "MEDIUM", "pkg-med", v3_score=5.5),
                        _make_vuln("CVE-2026-1003", "HIGH", "libcurl4", "7.88.0", "7.88.2", 8.2),
                        _make_vuln("CVE-2026-1004", "CRITICAL", "zlib1g", "1.2.13", "1.2.14", 9.1),
                        _make_vuln("CVE-2026-1005", "CRITICAL", "openssl", "3.0.10", "3.0.15", 9.8),
                        _make_vuln("CVE-2026-1006", "HIGH", "libxml2", "2.9.10", "2.9.14", 7.5),
                        # Duplicate entry should not duplicate in top_cves
                        _make_vuln("CVE-2026-1005", "CRITICAL", "openssl", "3.0.10", "3.0.15", 9.8),
                    ],
                }
            ]
        }

        result = scanner.parse_trivy_report("app:1.0", report)

        assert result.is_clean is False
        assert result.critical_count == 3  # counts all CRITICAL entries
        assert result.high_count == 2      # counts all HIGH entries
        assert len(result.top_cves) == 3

        assert [v.cve_id for v in result.top_cves] == [
            "CVE-2026-1005",  # CRITICAL, 9.8
            "CVE-2026-1004",  # CRITICAL, 9.1
            "CVE-2026-1003",  # HIGH, 8.2
        ]
        top = result.top_cves[0]
        assert top.pkg_name == "openssl"
        assert top.installed_version == "3.0.10"
        assert top.fixed_version == "3.0.15"

    def test_v2_cvss_fallback(self) -> None:
        report = {
            "Results": [
                {
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-2001",
                            "PkgName": "legacy-lib",
                            "InstalledVersion": "0.9",
                            "FixedVersion": "1.0",
                            "Severity": "HIGH",
                            "CVSS": {"nvd": {"V2Score": 7.5}},
                        }
                    ]
                }
            ]
        }
        result = scanner.parse_trivy_report("legacy:1.0", report)
        assert result.top_cves[0].cvss_score == 7.5


class TestDiscordPayloadFormatting:
    FIXED_TS = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    def test_clean_payload_is_green(self) -> None:
        results = [
            scanner.ImageScanResult(
                image="static:1.0",
                critical_count=0,
                high_count=0,
                top_cves=(),
            )
        ]
        payload = scanner.format_discord_payload(results, timestamp=self.FIXED_TS)
        embed = payload["embeds"][0]

        assert embed["color"] == scanner.COLOR_CLEAN
        assert "CLEAN" in embed["description"]
        assert embed["timestamp"] == "2026-12-22T12:00:00Z"
        assert embed["fields"][0]["name"] == "[CLEAN] static:1.0"
        assert "No actionable vulnerabilities" in embed["fields"][0]["value"]

    def test_high_only_payload_is_amber(self) -> None:
        vuln = scanner.Vulnerability(
            cve_id="CVE-2026-3001",
            severity="HIGH",
            pkg_name="urllib3",
            installed_version="2.0.5",
            fixed_version="2.2.2",
            cvss_score=7.4,
        )
        results = [
            scanner.ImageScanResult(
                image="worker:1.2",
                critical_count=0,
                high_count=1,
                top_cves=(vuln,),
            )
        ]
        payload = scanner.format_discord_payload(results, timestamp=self.FIXED_TS)
        embed = payload["embeds"][0]

        assert embed["color"] == scanner.COLOR_HIGH
        field_value = embed["fields"][0]["value"]
        assert "CVE-2026-3001" in field_value
        assert "`urllib3`" in field_value
        assert "`2.0.5` -> `2.2.2`" in field_value

    def test_critical_payload_is_red(self) -> None:
        vuln = scanner.Vulnerability(
            cve_id="CVE-2026-4001",
            severity="CRITICAL",
            pkg_name="openssl",
            installed_version="3.0.10",
            fixed_version="3.0.15",
            cvss_score=9.8,
        )
        results = [
            scanner.ImageScanResult(
                image="api:2.0",
                critical_count=1,
                high_count=2,
                top_cves=(vuln,),
            )
        ]
        payload = scanner.format_discord_payload(results, is_demo=True, timestamp=self.FIXED_TS)
        embed = payload["embeds"][0]

        assert embed["color"] == scanner.COLOR_CRITICAL
        assert embed["title"].startswith("[DEMO] ")
        assert "Synthetic mock data" in embed["footer"]["text"]
        assert "CRITICAL: **1**" in embed["fields"][0]["value"]
        assert "HIGH: **2**" in embed["fields"][0]["value"]

    def test_error_only_payload_is_amber(self) -> None:
        results = [
            scanner.ImageScanResult(
                image="broken:latest",
                critical_count=0,
                high_count=0,
                top_cves=(),
                error="Trivy timeout",
            )
        ]
        payload = scanner.format_discord_payload(results, timestamp=self.FIXED_TS)
        embed = payload["embeds"][0]

        assert embed["color"] == scanner.COLOR_HIGH
        assert embed["fields"][0]["name"] == "[ERROR] broken:latest"
        assert "Trivy timeout" in embed["fields"][0]["value"]

    def test_embed_caps_fields_and_total_length(self) -> None:
        many_results = [
            scanner.ImageScanResult(
                image=f"service-{i}:1.0.0",
                critical_count=0,
                high_count=1,
                top_cves=(
                    scanner.Vulnerability(
                        cve_id=f"CVE-2026-{i:04d}",
                        severity="HIGH",
                        pkg_name="example-pkg-" + ("x" * 20),
                        installed_version="1.0.0",
                        fixed_version="1.0.1",
                        cvss_score=7.5,
                    ),
                ),
            )
            for i in range(30)
        ]
        payload = scanner.format_discord_payload(many_results, timestamp=self.FIXED_TS)
        embed = payload["embeds"][0]

        assert len(embed["fields"]) <= scanner.MAX_EMBED_FIELDS
        assert embed["fields"][-1]["name"] == "Additional Images"
        assert scanner._embed_char_count(embed) <= scanner.MAX_EMBED_TOTAL_LENGTH


class TestSecurityValidationAndSubprocess:
    @pytest.mark.parametrize(
        "image",
        [
            "nginx:1.25-alpine",
            "python:3.11-slim",
            "ghcr.io/example-org/service:1.2.3",
            "registry.example.com:5000/app@sha256:abcdef0123456789",
        ],
    )
    def test_validate_image_ref_accepts_valid_refs(self, image: str) -> None:
        assert scanner.validate_image_ref(image) == image

    @pytest.mark.parametrize(
        "image",
        [
            "",
            "   ",
            "--format=json",
            "-v",
            "nginx:latest; whoami",
            "image with spaces",
        ],
    )
    def test_validate_image_ref_rejects_invalid_refs(self, image: str) -> None:
        with pytest.raises(ValueError):
            scanner.validate_image_ref(image)

    @pytest.mark.parametrize(
        "url",
        [
            "",
            "http://discord.com/api/webhooks/123/abc",
            "https://evil.example.com/api/webhooks/123/abc",
            "https://discord.com/not-a-webhook/123/abc",
            "https://discord.com/api/webhooks/",
        ],
    )
    def test_validate_discord_webhook_url_rejects_unsafe_urls(self, url: str) -> None:
        with pytest.raises(ValueError):
            scanner.validate_discord_webhook_url(url)

    def test_validate_discord_webhook_url_accepts_valid_url(self) -> None:
        host, path = scanner.validate_discord_webhook_url(
            "https://discord.com/api/webhooks/123456/placeholder-token"
        )
        assert host == "discord.com"
        assert path == "/api/webhooks/123456/placeholder-token"

    def test_discover_running_images_uses_safe_arg_list_and_deduplicates(self) -> None:
        completed = MagicMock(returncode=0, stdout="nginx:1.25\napi:1.0\nnginx:1.25\n\n", stderr="")
        with (
            patch.object(scanner.shutil, "which", return_value="/usr/bin/docker"),
            patch.object(scanner.subprocess, "run", return_value=completed) as mock_run,
        ):
            images = scanner.discover_running_images()

        assert images == ["nginx:1.25", "api:1.0"]
        called_args, called_kwargs = mock_run.call_args
        assert called_args[0] == ["/usr/bin/docker", "ps", "--format", "{{.Image}}"]
        assert called_kwargs["shell"] is False

    def test_run_trivy_scan_uses_safe_arg_list(self) -> None:
        sample = {"Results": []}
        completed = MagicMock(returncode=0, stdout=json.dumps(sample), stderr="")
        with (
            patch.object(scanner.shutil, "which", return_value="/usr/bin/trivy"),
            patch.object(scanner.subprocess, "run", return_value=completed) as mock_run,
        ):
            report = scanner.run_trivy_scan("nginx:1.25-alpine")

        assert report == sample
        called_args, called_kwargs = mock_run.call_args
        assert called_args[0] == [
            "/usr/bin/trivy",
            "image",
            "--format",
            "json",
            "--severity",
            "HIGH,CRITICAL",
            "--ignore-unfixed",
            "nginx:1.25-alpine",
        ]
        assert called_kwargs["shell"] is False

    def test_send_discord_webhook_posts_json_and_hides_token_on_error(self) -> None:
        fake_response = MagicMock(status=204)
        fake_conn = MagicMock()
        fake_conn.getresponse.return_value = fake_response

        with patch.object(scanner.http.client, "HTTPSConnection", return_value=fake_conn) as mock_cls:
            status = scanner.send_discord_webhook(
                "https://discord.com/api/webhooks/111/secret-token",
                {"embeds": []},
            )

        assert status == 204
        mock_cls.assert_called_once_with("discord.com", port=443, timeout=scanner.DEFAULT_WEBHOOK_TIMEOUT)
        fake_conn.request.assert_called_once()
        fake_conn.close.assert_called_once()

        fake_response.status = 403
        with patch.object(scanner.http.client, "HTTPSConnection", return_value=fake_conn):
            with pytest.raises(RuntimeError) as exc_info:
                scanner.send_discord_webhook(
                    "https://discord.com/api/webhooks/111/secret-token",
                    {"embeds": []},
                )
        assert "403" in str(exc_info.value)
        assert "secret-token" not in str(exc_info.value)


class TestEnvLoaderAndCLI:
    def test_load_env_file_parses_values_without_overriding(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        env_file = tmp_path / ".env"
        env_file.write_text(
            "# comment line\n"
            "\n"
            "TEST_NEW_VAR='value-one'\n"
            'TEST_EXISTING_VAR="from-file"\n',
            encoding="utf-8",
        )
        monkeypatch.delenv("TEST_NEW_VAR", raising=False)
        monkeypatch.setenv("TEST_EXISTING_VAR", "from-env")

        scanner.load_env_file(env_file)

        assert scanner.os.environ["TEST_NEW_VAR"] == "value-one"
        assert scanner.os.environ["TEST_EXISTING_VAR"] == "from-env"

    def test_demo_mode_runs_without_docker_or_webhook(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with (
            patch.object(scanner.subprocess, "run") as mock_run,
            patch.object(scanner, "send_discord_webhook") as mock_send,
        ):
            exit_code = scanner.main(["--demo"])

        assert exit_code == 0
        mock_run.assert_not_called()
        mock_send.assert_not_called()

        captured = capsys.readouterr().out
        assert "[DEMO]" in captured
        assert "demo-api:1.4.2" in captured
        assert "demo-static:1.0.0" in captured
        assert '"color": 15158332' in captured

    def test_demo_mode_fail_on_critical_returns_one(self) -> None:
        assert scanner.main(["--demo", "--fail-on-critical"]) == 1
