"""AEGIS ONE — DOM-D Local SCA Dependency Posture Service.

Read-only inspection of local Python dependency manifests (requirements*.txt).
Does not make external network calls or install/modify packages.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["high", "medium", "low", "info"]


class SCAPostureFinding(BaseModel):
    """Objective finding from local dependency manifest inspection."""

    rule_id: str
    severity: Severity
    package: str
    evidence: str
    rationale: str


class SCAPostureReport(BaseModel):
    """Aggregated local SCA dependency posture report."""

    tenant_id: str
    manifest_name: str
    total_packages: int
    pinned_packages: int
    unpinned_packages: int
    posture_score: int = Field(ge=0, le=100)
    findings: list[SCAPostureFinding]


def analyze_requirements_posture(
    manifest_path: Path,
    tenant_id: str,
) -> SCAPostureReport:
    """Inspect a local requirements/lockfile for pinning and duplicate hygiene."""
    if not manifest_path.exists() or not manifest_path.is_file():
        raise FileNotFoundError(f"Manifest not found: {manifest_path.name}")

    lines = manifest_path.read_text(encoding="utf-8").splitlines()
    findings: list[SCAPostureFinding] = []
    seen: dict[str, int] = {}
    total = 0
    pinned = 0
    unpinned = 0

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        total += 1
        pkg_name = (
            line.split("==")[0]
            .split(">=")[0]
            .split("<=")[0]
            .split("~=")[0]
            .split("!=")[0]
            .split("[")[0]
            .strip()
            .lower()
        )
        seen[pkg_name] = seen.get(pkg_name, 0) + 1
        if seen[pkg_name] == 2:
            findings.append(
                SCAPostureFinding(
                    rule_id="SCA-POSTURE-002",
                    severity="low",
                    package=pkg_name,
                    evidence=f"Duplicate entry for package '{pkg_name}' in {manifest_path.name}.",
                    rationale="Duplicate dependency entries can cause non-deterministic resolution.",
                )
            )

        if "==" in line:
            pinned += 1
        else:
            unpinned += 1
            findings.append(
                SCAPostureFinding(
                    rule_id="SCA-POSTURE-001",
                    severity="medium",
                    package=pkg_name,
                    evidence=f"Unpinned requirement: '{line}'.",
                    rationale="Exact version pinning (==) prevents supply-chain drift.",
                )
            )

    penalty = sum(8 if f.severity == "medium" else 2 for f in findings)
    score = max(0, 100 - penalty)

    return SCAPostureReport(
        tenant_id=tenant_id,
        manifest_name=manifest_path.name,
        total_packages=total,
        pinned_packages=pinned,
        unpinned_packages=unpinned,
        posture_score=score,
        findings=findings,
    )
