"""Automated Container Vulnerability Management scanner.

Discovers running Docker container images (or accepts an explicit list), scans
each image with Trivy for actionable HIGH and CRITICAL CVEs, summarizes the
findings, and optionally delivers a color-coded embed report to a Discord
webhook configured via ``.env``.

Security notes:
    - All external commands run via argument lists (``shell=False``).
    - Image references are validated to block option injection.
    - Webhook URLs are strictly restricted to HTTPS Discord webhook endpoints.
    - Zero third-party runtime dependencies are required.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import re
import shutil
# Required for docker/trivy CLI invocation with shell=False and validated arguments.
import subprocess  # nosec B404
import sys
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

COLOR_CLEAN = 0x2ECC71     # Green
COLOR_HIGH = 0xF39C12      # Amber
COLOR_CRITICAL = 0xE74C3C  # Red

ALLOWED_SEVERITIES = ("CRITICAL", "HIGH")
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1}
MAX_TOP_CVES = 3
MAX_EMBED_FIELDS = 25
MAX_FIELD_VALUE_LENGTH = 1024
MAX_EMBED_TOTAL_LENGTH = 6000
DEFAULT_SUBPROCESS_TIMEOUT = 300
DEFAULT_WEBHOOK_TIMEOUT = 10

ALLOWED_DISCORD_HOSTS = frozenset(
    {
        "discord.com",
        "discordapp.com",
        "ptb.discord.com",
        "canary.discord.com",
    }
)

# Restricts image references to standard OCI characters and blocks leading '-'.
_IMAGE_REF_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")


@dataclass(frozen=True)
class Vulnerability:
    """Represents a single actionable vulnerability finding."""

    cve_id: str
    severity: str
    pkg_name: str
    installed_version: str
    fixed_version: str
    cvss_score: float | None = None

    def format_line(self) -> str:
        """Render a concise single-line summary for terminal or Discord output."""
        score_text = f", CVSS {self.cvss_score:.1f}" if self.cvss_score is not None else ""
        return (
            f"- **{self.cve_id}** `{self.pkg_name}`: "
            f"`{self.installed_version}` -> `{self.fixed_version}` "
            f"({self.severity}{score_text})"
        )


@dataclass(frozen=True)
class ImageScanResult:
    """Aggregated vulnerability summary for a single container image."""

    image: str
    critical_count: int
    high_count: int
    top_cves: tuple[Vulnerability, ...]
    error: str | None = None

    @property
    def is_clean(self) -> bool:
        """Return True when the scan succeeded with zero HIGH/CRITICAL findings."""
        return self.error is None and self.critical_count == 0 and self.high_count == 0


def validate_image_ref(image: str) -> str:
    """Validate a Docker/OCI image reference to prevent option injection."""
    cleaned = image.strip()
    if not _IMAGE_REF_PATTERN.fullmatch(cleaned):
        raise ValueError(f"Invalid container image reference: {image!r}")
    return cleaned


def load_env_file(env_path: Path = Path(".env")) -> dict[str, str]:
    """Load simple KEY=VALUE entries from a .env file without overriding os.environ."""
    loaded: dict[str, str] = {}
    if not env_path.is_file():
        return loaded

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        loaded[key] = value
        os.environ.setdefault(key, value)
    return loaded


def validate_discord_webhook_url(webhook_url: str) -> tuple[str, str]:
    """Validate a Discord webhook URL and return ``(hostname, path)``.

    Only HTTPS URLs targeting known Discord hostnames and ``/api/webhooks/``
    paths are permitted.
    """
    if not webhook_url or not webhook_url.strip():
        raise ValueError("DISCORD_WEBHOOK_URL is empty.")

    parsed = urlparse(webhook_url.strip())
    hostname = (parsed.hostname or "").lower()
    if parsed.scheme != "https":
        raise ValueError("Discord webhook URL must use HTTPS.")
    if hostname not in ALLOWED_DISCORD_HOSTS:
        raise ValueError(f"Disallowed webhook host: {hostname!r}")
    if not parsed.path.startswith("/api/webhooks/") or len(parsed.path) <= len("/api/webhooks/"):
        raise ValueError("Webhook URL path must start with '/api/webhooks/'.")
    return hostname, parsed.path


def discover_running_images(timeout: int = 30) -> list[str]:
    """Discover unique container images currently running via ``docker ps``."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        raise RuntimeError("Docker CLI ('docker') was not found on PATH.")

    cmd = [docker_bin, "ps", "--format", "{{.Image}}"]
    # Safe: absolute executable path, constant arguments, shell=False.
    completed = subprocess.run(  # nosec B603
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    if completed.returncode != 0:
        stderr = completed.stderr.strip() or "unknown docker error"
        raise RuntimeError(f"Failed to list running Docker containers: {stderr}")

    seen: set[str] = set()
    images: list[str] = []
    for line in completed.stdout.splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        validated = validate_image_ref(candidate)
        if validated not in seen:
            seen.add(validated)
            images.append(validated)
    return images


def run_trivy_scan(image: str, timeout: int = DEFAULT_SUBPROCESS_TIMEOUT) -> dict[str, Any]:
    """Execute Trivy against a container image and return parsed JSON output."""
    validated_image = validate_image_ref(image)
    trivy_bin = shutil.which("trivy")
    if not trivy_bin:
        raise RuntimeError("Trivy CLI ('trivy') was not found on PATH.")

    cmd = [
        trivy_bin,
        "image",
        "--format",
        "json",
        "--severity",
        "HIGH,CRITICAL",
        "--ignore-unfixed",
        validated_image,
    ]
    # Safe: validated image reference, absolute binary path, shell=False.
    completed = subprocess.run(  # nosec B603
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    if completed.returncode != 0:
        stderr = completed.stderr.strip() or "unknown trivy error"
        raise RuntimeError(f"Trivy scan failed for {validated_image}: {stderr}")

    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Trivy returned invalid JSON for {validated_image}: {exc}") from exc

    if not isinstance(payload, dict):
        raise RuntimeError(f"Unexpected Trivy JSON root type for {validated_image}.")
    return payload


def _extract_cvss_score(raw_vuln: Mapping[str, Any]) -> float | None:
    """Extract the highest CVSS V3 (or fallback V2) score from a Trivy entry."""
    cvss_data = raw_vuln.get("CVSS")
    if not isinstance(cvss_data, Mapping):
        return None

    v3_scores: list[float] = []
    v2_scores: list[float] = []
    for vendor_metrics in cvss_data.values():
        if not isinstance(vendor_metrics, Mapping):
            continue
        v3 = vendor_metrics.get("V3Score")
        v2 = vendor_metrics.get("V2Score")
        if isinstance(v3, (int, float)):
            v3_scores.append(float(v3))
        elif isinstance(v2, (int, float)):
            v2_scores.append(float(v2))

    if v3_scores:
        return max(v3_scores)
    if v2_scores:
        return max(v2_scores)
    return None


def parse_trivy_report(
    image: str,
    report: Mapping[str, Any],
    top_n: int = MAX_TOP_CVES,
) -> ImageScanResult:
    """Parse a Trivy JSON report into severity counts and top actionable CVEs."""
    critical_count = 0
    high_count = 0
    findings: list[Vulnerability] = []
    seen_keys: set[tuple[str, str, str, str]] = set()

    results = report.get("Results") or []
    for target in results:
        if not isinstance(target, Mapping):
            continue
        vulnerabilities = target.get("Vulnerabilities") or []
        for raw in vulnerabilities:
            if not isinstance(raw, Mapping):
                continue
            severity = str(raw.get("Severity", "")).upper()
            if severity not in ALLOWED_SEVERITIES:
                continue

            if severity == "CRITICAL":
                critical_count += 1
            elif severity == "HIGH":
                high_count += 1

            cve_id = str(raw.get("VulnerabilityID") or "UNKNOWN").strip()
            pkg_name = str(raw.get("PkgName") or "unknown").strip()
            installed = str(raw.get("InstalledVersion") or "unknown").strip()
            fixed = str(raw.get("FixedVersion") or "unfixed").strip()
            dedup_key = (cve_id, pkg_name, installed, fixed)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            findings.append(
                Vulnerability(
                    cve_id=cve_id,
                    severity=severity,
                    pkg_name=pkg_name,
                    installed_version=installed,
                    fixed_version=fixed,
                    cvss_score=_extract_cvss_score(raw),
                )
            )

    findings.sort(
        key=lambda vuln: (
            SEVERITY_RANK.get(vuln.severity, 99),
            -(vuln.cvss_score if vuln.cvss_score is not None else -1.0),
            vuln.cve_id,
            vuln.pkg_name,
        )
    )

    return ImageScanResult(
        image=image,
        critical_count=critical_count,
        high_count=high_count,
        top_cves=tuple(findings[: max(0, top_n)]),
    )


def _select_embed_color(total_critical: int, total_high: int, failed_count: int) -> int:
    """Choose Discord embed color based on highest observed severity."""
    if total_critical > 0:
        return COLOR_CRITICAL
    if total_high > 0 or failed_count > 0:
        return COLOR_HIGH
    return COLOR_CLEAN


def _truncate(text: str, limit: int) -> str:
    """Truncate text cleanly to fit Discord API length constraints."""
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3] + "..."


def format_discord_payload(
    results: Sequence[ImageScanResult],
    *,
    is_demo: bool = False,
    timestamp: datetime | None = None,
) -> dict[str, Any]:
    """Build a color-coded Discord webhook embed payload for scan results."""
    ts = timestamp or datetime.now(timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)

    total_critical = sum(r.critical_count for r in results)
    total_high = sum(r.high_count for r in results)
    failed_count = sum(1 for r in results if r.error is not None)
    clean_count = sum(1 for r in results if r.is_clean)

    color = _select_embed_color(total_critical, total_high, failed_count)
    if total_critical > 0:
        status_label = "ACTION REQUIRED — Critical CVEs Detected"
    elif total_high > 0:
        status_label = "WARNING — High CVEs Detected"
    elif failed_count > 0:
        status_label = "WARNING — Scan Errors Encountered"
    else:
        status_label = "CLEAN — No Actionable HIGH/CRITICAL CVEs"

    title_prefix = "[DEMO] " if is_demo else ""
    title = f"{title_prefix}Container Vulnerability Scan Summary"
    description_lines = [
        f"**Status:** {status_label}",
        (
            f"**Images Scanned:** {len(results)} "
            f"(Clean: {clean_count}, Errors: {failed_count})"
        ),
        f"**Actionable Findings:** `{total_critical}` CRITICAL | `{total_high}` HIGH",
        "**SLA Targets:** Critical `<= 48h` | High `<= 14d`",
    ]
    description = "\n".join(description_lines)

    fields: list[dict[str, Any]] = []
    max_image_fields = MAX_EMBED_FIELDS - 1 if len(results) > MAX_EMBED_FIELDS else len(results)
    for result in results[:max_image_fields]:
        if result.error is not None:
            field_name = _truncate(f"[ERROR] {result.image}", 256)
            field_value = _truncate(f"Scan error: {result.error}", MAX_FIELD_VALUE_LENGTH)
        elif result.is_clean:
            field_name = _truncate(f"[CLEAN] {result.image}", 256)
            field_value = "0 CRITICAL | 0 HIGH — No actionable vulnerabilities found."
        else:
            tag = "[CRITICAL]" if result.critical_count > 0 else "[HIGH]"
            field_name = _truncate(f"{tag} {result.image}", 256)
            lines = [f"CRITICAL: **{result.critical_count}** | HIGH: **{result.high_count}**"]
            if result.top_cves:
                lines.append("Top actionable CVEs:")
                lines.extend(vuln.format_line() for vuln in result.top_cves)
            field_value = _truncate("\n".join(lines), MAX_FIELD_VALUE_LENGTH)
        fields.append({"name": field_name, "value": field_value, "inline": False})

    remaining = len(results) - max_image_fields
    if remaining > 0:
        fields.append(
            {
                "name": "Additional Images",
                "value": f"...and {remaining} more image(s) omitted to stay within Discord embed limits.",
                "inline": False,
            }
        )

    footer_text = "atlas-container-vuln-scanner (Trivy HIGH/CRITICAL, ignore-unfixed)"
    if is_demo:
        footer_text += " | Synthetic mock data"

    embed: dict[str, Any] = {
        "title": _truncate(title, 256),
        "description": _truncate(description, 4096),
        "color": color,
        "fields": fields,
        "footer": {"text": _truncate(footer_text, 2048)},
        "timestamp": ts.isoformat().replace("+00:00", "Z"),
    }

    # Trim trailing fields if total embed characters exceed Discord's 6000-char limit.
    while _embed_char_count(embed) > MAX_EMBED_TOTAL_LENGTH and embed["fields"]:
        embed["fields"].pop()

    return {
        "username": "Atlas Vuln Scanner",
        "embeds": [embed],
    }


def _embed_char_count(embed: Mapping[str, Any]) -> int:
    """Estimate character count counted against Discord's 6000-char embed cap."""
    total = len(str(embed.get("title", "")))
    total += len(str(embed.get("description", "")))
    total += len(str(embed.get("footer", {}).get("text", "")))
    for field in embed.get("fields", []):
        total += len(str(field.get("name", ""))) + len(str(field.get("value", "")))
    return total


def send_discord_webhook(
    webhook_url: str,
    payload: Mapping[str, Any],
    timeout: int = DEFAULT_WEBHOOK_TIMEOUT,
) -> int:
    """Send a JSON embed payload to a validated HTTPS Discord webhook URL."""
    hostname, path = validate_discord_webhook_url(webhook_url)
    body = json.dumps(payload).encode("utf-8")

    conn = http.client.HTTPSConnection(hostname, port=443, timeout=timeout)
    try:
        conn.request(
            "POST",
            path,
            body=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "atlas-container-vuln-scanner/1.0",
            },
        )
        response = conn.getresponse()
        response.read()
        status = response.status
    finally:
        conn.close()

    if status not in (200, 204):
        raise RuntimeError(f"Discord webhook returned unexpected HTTP status {status}.")
    return status


def build_mock_trivy_reports() -> dict[str, dict[str, Any]]:
    """Return synthetic Trivy JSON reports for ``--demo`` mode."""
    return {
        "demo-api:1.4.2": {
            "SchemaVersion": 2,
            "ArtifactName": "demo-api:1.4.2",
            "Results": [
                {
                    "Target": "demo-api:1.4.2 (debian 12.7)",
                    "Class": "os-pkgs",
                    "Type": "debian",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-0001",
                            "PkgName": "openssl",
                            "InstalledVersion": "3.0.13-1",
                            "FixedVersion": "3.0.15-1",
                            "Severity": "CRITICAL",
                            "CVSS": {"nvd": {"V3Score": 9.8}},
                        },
                        {
                            "VulnerabilityID": "CVE-2026-0002",
                            "PkgName": "libcurl4",
                            "InstalledVersion": "7.88.1-10",
                            "FixedVersion": "7.88.1-12",
                            "Severity": "HIGH",
                            "CVSS": {"nvd": {"V3Score": 8.1}},
                        },
                        {
                            "VulnerabilityID": "CVE-2026-0003",
                            "PkgName": "zlib1g",
                            "InstalledVersion": "1:1.2.13-1",
                            "FixedVersion": "1:1.2.13-3",
                            "Severity": "CRITICAL",
                            "CVSS": {"nvd": {"V3Score": 9.1}},
                        },
                        {
                            "VulnerabilityID": "CVE-2026-0004",
                            "PkgName": "libxml2",
                            "InstalledVersion": "2.9.14-1",
                            "FixedVersion": "2.9.14-3",
                            "Severity": "HIGH",
                            "CVSS": {"nvd": {"V3Score": 7.5}},
                        },
                    ],
                }
            ],
        },
        "demo-worker:2.1.0": {
            "SchemaVersion": 2,
            "ArtifactName": "demo-worker:2.1.0",
            "Results": [
                {
                    "Target": "Python",
                    "Class": "lang-pkgs",
                    "Type": "python-pkg",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-0005",
                            "PkgName": "cryptography",
                            "InstalledVersion": "42.0.0",
                            "FixedVersion": "42.0.8",
                            "Severity": "HIGH",
                            "CVSS": {"ghsa": {"V3Score": 7.8}},
                        },
                        {
                            "VulnerabilityID": "CVE-2026-0006",
                            "PkgName": "urllib3",
                            "InstalledVersion": "2.0.5",
                            "FixedVersion": "2.2.2",
                            "Severity": "HIGH",
                            "CVSS": {"nvd": {"V3Score": 7.4}},
                        },
                    ],
                }
            ],
        },
        "demo-static:1.0.0": {
            "SchemaVersion": 2,
            "ArtifactName": "demo-static:1.0.0",
            "Results": [
                {
                    "Target": "demo-static:1.0.0 (alpine 3.20)",
                    "Class": "os-pkgs",
                    "Type": "alpine",
                    "Vulnerabilities": None,
                }
            ],
        },
    }


def scan_images(images: Sequence[str]) -> list[ImageScanResult]:
    """Scan a list of container images with Trivy and collect parsed results."""
    results: list[ImageScanResult] = []
    for image in images:
        try:
            validated = validate_image_ref(image)
            raw_report = run_trivy_scan(validated)
            results.append(parse_trivy_report(validated, raw_report))
        except (ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
            results.append(
                ImageScanResult(
                    image=image,
                    critical_count=0,
                    high_count=0,
                    top_cves=(),
                    error=str(exc),
                )
            )
    return results


def render_console_report(results: Sequence[ImageScanResult], *, is_demo: bool = False) -> str:
    """Render a concise human-readable report for stdout."""
    header = (
        "=== [DEMO] Container Vulnerability Scan Report (Synthetic Mock Data) ==="
        if is_demo
        else "=== Container Vulnerability Scan Report ==="
    )
    lines = [header]
    total_critical = sum(r.critical_count for r in results)
    total_high = sum(r.high_count for r in results)

    for result in results:
        if result.error is not None:
            lines.append(f"\n[ERROR] {result.image}: {result.error}")
            continue
        if result.is_clean:
            lines.append(f"\n[CLEAN] {result.image}: 0 CRITICAL, 0 HIGH")
            continue
        status = "CRITICAL" if result.critical_count > 0 else "HIGH"
        lines.append(
            f"\n[{status}] {result.image}: "
            f"{result.critical_count} CRITICAL, {result.high_count} HIGH"
        )
        for vuln in result.top_cves:
            lines.append(f"  {vuln.format_line()}")

    lines.append(
        f"\nSummary: {len(results)} image(s) | "
        f"{total_critical} CRITICAL | {total_high} HIGH"
    )
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="atlas-container-vuln-scanner",
        description=(
            "Scan running Docker container images (or an explicit list) with Trivy "
            "for actionable HIGH/CRITICAL CVEs and send a color-coded Discord embed."
        ),
    )
    parser.add_argument(
        "--images",
        nargs="+",
        metavar="IMAGE",
        help="Explicit list of container images to scan instead of running 'docker ps'.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run with synthetic mock Trivy JSON data (no Docker or webhook required).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run scans and print the Discord embed payload without sending it.",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=Path(".env"),
        help="Path to a .env file containing DISCORD_WEBHOOK_URL (default: .env).",
    )
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Exit with status code 1 if any CRITICAL vulnerability is found.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for the container vulnerability scanner."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.demo:
        mock_reports = build_mock_trivy_reports()
        results = [parse_trivy_report(img, data) for img, data in mock_reports.items()]
        payload = format_discord_payload(results, is_demo=True)
        print(render_console_report(results, is_demo=True))
        print("\n--- Discord Embed Payload Preview ---")
        print(json.dumps(payload, indent=2))
        if args.fail_on_critical and any(r.critical_count > 0 for r in results):
            return 1
        return 0

    load_env_file(args.env_file)

    try:
        images = [validate_image_ref(img) for img in args.images] if args.images else discover_running_images()
    except (ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if not images:
        print("No running container images discovered.")
        return 0

    results = scan_images(images)
    payload = format_discord_payload(results, is_demo=False)
    print(render_console_report(results, is_demo=False))

    if args.dry_run:
        print("\n--- Discord Embed Payload Preview (dry-run) ---")
        print(json.dumps(payload, indent=2))
    else:
        webhook_url = os.environ.get("DISCORD_WEBHOOK_URL", "")
        if not webhook_url:
            print(
                "Error: DISCORD_WEBHOOK_URL is not set. Configure .env or use --dry-run / --demo.",
                file=sys.stderr,
            )
            return 2
        try:
            send_discord_webhook(webhook_url, payload)
            print("Discord notification sent successfully.")
        except (ValueError, RuntimeError, OSError) as exc:
            print(f"Error sending Discord webhook: {exc}", file=sys.stderr)
            return 2

    if args.fail_on_critical and any(r.critical_count > 0 for r in results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
