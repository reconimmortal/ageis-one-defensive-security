"""AEGIS ONE — DOM-D SCA (Software Composition Analysis) Service.

Inspects locally available Python dependency manifests for known
vulnerability patterns. Does not scan live environments, install
packages, or modify dependency files.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


class ScaFinding(BaseModel):
    """SCA finding for a dependency."""

    package_name: str
    installed_version: str
    source_file: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    finding_type: str
    evidence: str
    recommendation: str


class ScaReport(BaseModel):
    """Software Composition Analysis report."""

    tenant_id: str
    files_inspected: int
    total_dependencies: int
    findings_count: int
    findings_by_severity: dict[str, int]
    findings: list[ScaFinding]
    posture_score: int = Field(ge=0, le=100)


# Known packages with historical CVEs or security concerns

# Define a literal type for allowed severity levels

Severity = Literal["critical", "high", "medium", "low", "info"]

_SEVERITY_MAP: dict[str, Severity] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}

def _normalize_severity(value: str) -> Severity:
    """Validate and normalize a severity string.

    Returns a ``Severity`` literal if ``value`` is one of the allowed levels.
    Raises ``ValueError`` for any other input.
    """
    try:
        return _SEVERITY_MAP[value]
    except KeyError as exc:
        raise ValueError(f"Invalid severity: {value}") from exc


_KNOWN_CONCERNS: dict[str, tuple[str, str, str]] = {
    "pyjwt": (
        "medium",
        "PyJWT versions <2.4.0 had algorithm confusion vulnerabilities (CVE-2022-29217).",
        "Ensure PyJWT >= 2.4.0 and enforce explicit algorithm allow-lists.",
    ),
    "cryptography": (
        "info",
        "cryptography requires regular updates for OpenSSL vulnerability patches.",
        "Keep cryptography updated to the latest stable release.",
    ),
    "pycparser": (
        "info",
        "pycparser is a transitive dependency; ensure it matches cryptography requirements.",
        "No direct action needed if cryptography is current.",
    ),
    "python-jose": (
        "medium",
        "python-jose has had algorithm confusion and key handling concerns.",
        "Consider migrating to PyJWT or authlib for JWT handling.",
    ),
}

_VERSION_RE = re.compile(r"^([a-zA-Z0-9_.-]+)==([^\s;#]+)")


def _parse_requirements(content: str, source_file: str) -> list[tuple[str, str, str]]:
    """Parse requirements-style content into (name, version, source) tuples."""
    deps: list[tuple[str, str, str]] = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        match = _VERSION_RE.match(line)
        if match:
            deps.append((match.group(1).lower(), match.group(2), source_file))
    return deps


def analyze_dependencies(
    manifest_paths: list[str],
    tenant_id: str,
    project_root: str | None = None,
) -> ScaReport:
    """Analyze dependency manifests for security concerns. Read-only."""
    all_deps: list[tuple[str, str, str]] = []
    files_inspected = 0

    for manifest_path in manifest_paths:
        path = Path(manifest_path)
        if not path.is_file():
            continue
        files_inspected += 1
        content = path.read_text(encoding="utf-8", errors="replace")
        all_deps.extend(_parse_requirements(content, str(path)))

    findings: list[ScaFinding] = []
    seen_packages: set[str] = set()
    severity_counts: dict[str, int] = {}




    for pkg_name, version, source in all_deps:
        if pkg_name in seen_packages:
            # Duplicate pin finding
            findings.append(
                ScaFinding(
                    package_name=pkg_name,
                    installed_version=version,
                    source_file=source,
                    severity="low",
                    finding_type="duplicate_pin",
                    evidence=f"Package '{pkg_name}' appears in multiple manifests or has duplicate pins.",
                    recommendation="Consolidate dependency declarations to a single source of truth.",
                )
            )
            severity_counts["low"] = severity_counts.get("low", 0) + 1
        seen_packages.add(pkg_name)

        if pkg_name in _KNOWN_CONCERNS:
            severity, evidence, recommendation = _KNOWN_CONCERNS[pkg_name]
            findings.append(
                ScaFinding(
                    package_name=pkg_name,
                    installed_version=version,
                    source_file=source,
                    severity=_normalize_severity(severity),
                    finding_type="known_concern",
                    evidence=evidence,
                    recommendation=recommendation,
                )
            )
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        if "==" not in f"{pkg_name}=={version}":
            findings.append(
                ScaFinding(
                    package_name=pkg_name,
                    installed_version=version,
                    source_file=source,
                    severity="medium",
                    finding_type="unpinned_version",
                    evidence=f"Package '{pkg_name}' does not have a pinned version.",
                    recommendation="Pin all dependencies to exact versions for reproducible builds.",
                )
            )
            severity_counts["medium"] = severity_counts.get("medium", 0) + 1

    penalty = (
        severity_counts.get("critical", 0) * 20
        + severity_counts.get("high", 0) * 12
        + severity_counts.get("medium", 0) * 5
        + severity_counts.get("low", 0) * 2
        + severity_counts.get("info", 0) * 0
    )
    posture_score = max(0, 100 - penalty)

    return ScaReport(
        tenant_id=tenant_id,
        files_inspected=files_inspected,
        total_dependencies=len(all_deps),
        findings_count=len(findings),
        findings_by_severity=severity_counts,
        findings=findings,
        posture_score=posture_score,
    )
