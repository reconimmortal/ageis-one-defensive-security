"""
AEGIS ONE — Phase 9 Outcome & Evidence Service
Records execution outcomes, analyst feedback, and produces signed CSV/HTML dossiers.

Safety invariants:
- NEVER auto-closes SIEM incidents (advisory only)
- CSV exports use sanitize_csv_cell() to neutralize formula injection (=, +, -, @, \t, \r)
- All dossier exports are HMAC-SHA256 signed
- Strict tenant_id isolation on all queries
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import html
import io
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional
from uuid import uuid4

from sqlalchemy import select

from backend.app.core.config import settings
from backend.app.db.models.orchestration_orm import OrchExecutionOutcome
from backend.app.db.session import AsyncSessionLocal
from backend.app.models.orchestration import ExecutionOutcome, ExecutionRun, RunStatus, StepStatus
from backend.app.services.controlled_executor import controlled_executor
from backend.app.services.network_report_service import sanitize_csv_cell

logger = logging.getLogger(__name__)


def _sign_dossier(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    secret_raw = (
        settings.AEGIS_SECRET_KEY.get_secret_value()
        if hasattr(settings.AEGIS_SECRET_KEY, "get_secret_value")
        else str(settings.AEGIS_SECRET_KEY)
    )
    return hmac.new(
        secret_raw.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


class OutcomeService:
    """Manages orchestration execution outcomes, analyst feedback, and signed evidence exports."""

    async def record_outcome(
        self,
        run_id: str,
        tenant_id: str,
        actor_email: str,
        analyst_feedback: Optional[str] = None,
        analyst_notes: Optional[str] = None,
        evidence_links: Optional[List[str]] = None,
    ) -> ExecutionOutcome:
        """Record an execution outcome from a completed or dry-run ExecutionRun."""
        run: ExecutionRun = await controlled_executor.get_run(run_id, tenant_id)

        succeeded = sum(1 for a in run.step_attempts if a.status == StepStatus.SUCCEEDED)
        failed = sum(1 for a in run.step_attempts if a.status == StepStatus.FAILED)
        skipped = sum(1 for a in run.step_attempts if a.status == StepStatus.SKIPPED)
        timed_out = sum(1 for a in run.step_attempts if a.status == StepStatus.TIMED_OUT_UNKNOWN)

        outcome_id = str(uuid4())
        now = datetime.utcnow()
        links = evidence_links or []

        dossier_payload = {
            "outcome_id": outcome_id,
            "tenant_id": tenant_id,
            "run_id": run_id,
            "playbook_id": run.playbook_id,
            "overall_status": run.status.value,
            "steps_succeeded": succeeded,
            "steps_failed": failed,
            "steps_timed_out": timed_out,
        }
        dossier_digest = _sign_dossier(dossier_payload)

        async with AsyncSessionLocal() as session:
            async with session.begin():
                row = OrchExecutionOutcome(
                    outcome_id=outcome_id,
                    tenant_id=tenant_id,
                    run_id=run_id,
                    playbook_id=run.playbook_id,
                    overall_status=run.status.value,
                    steps_succeeded=succeeded,
                    steps_failed=failed,
                    steps_skipped=skipped,
                    steps_timed_out=timed_out,
                    analyst_feedback=analyst_feedback,
                    analyst_notes=analyst_notes,
                    evidence_links_json=json.dumps(links),
                    dossier_digest=dossier_digest,
                    recorded_at=now,
                    recorded_by=actor_email,
                )
                session.add(row)

        logger.info(
            "orchestration_outcome_recorded", extra={"outcome_id": outcome_id, "run_id": run_id, "tenant": tenant_id}
        )
        return self._row_to_model(row)

    async def get_outcome(self, run_id: str, tenant_id: str) -> Optional[ExecutionOutcome]:
        """Fetch outcome for a run — tenant-isolated."""
        async with AsyncSessionLocal() as session:
            res = await session.execute(
                select(OrchExecutionOutcome)
                .where(
                    OrchExecutionOutcome.run_id == run_id,
                    OrchExecutionOutcome.tenant_id == tenant_id,
                )
                .order_by(OrchExecutionOutcome.recorded_at.desc())
                .limit(1)
            )
            row = res.scalar_one_or_none()
        return self._row_to_model(row) if row else None

    async def list_outcomes(self, tenant_id: str, limit: int = 50) -> List[ExecutionOutcome]:
        """List outcomes for a tenant."""
        async with AsyncSessionLocal() as session:
            res = await session.execute(
                select(OrchExecutionOutcome)
                .where(OrchExecutionOutcome.tenant_id == tenant_id)
                .order_by(OrchExecutionOutcome.recorded_at.desc())
                .limit(limit)
            )
            rows = res.scalars().all()
        return [self._row_to_model(r) for r in rows]

    async def add_analyst_feedback(
        self,
        run_id: str,
        tenant_id: str,
        feedback: str,
        notes: Optional[str],
        actor_email: str,
    ) -> ExecutionOutcome:
        """Update analyst feedback on an existing outcome (or create one if missing)."""
        existing = await self.get_outcome(run_id, tenant_id)
        if existing is None:
            return await self.record_outcome(
                run_id=run_id,
                tenant_id=tenant_id,
                actor_email=actor_email,
                analyst_feedback=feedback,
                analyst_notes=notes,
            )

        async with AsyncSessionLocal() as session:
            async with session.begin():
                res = await session.execute(
                    select(OrchExecutionOutcome).where(
                        OrchExecutionOutcome.outcome_id == existing.outcome_id,
                        OrchExecutionOutcome.tenant_id == tenant_id,
                    )
                )
                row = res.scalar_one()
                row.analyst_feedback = feedback
                if notes is not None:
                    row.analyst_notes = notes
        return await self.get_outcome(run_id, tenant_id)  # type: ignore

    async def generate_report(self, run_id: str, tenant_id: str) -> Dict:
        """Generate a signed evidence dossier for a run."""
        run = await controlled_executor.get_run(run_id, tenant_id)
        outcome = await self.get_outcome(run_id, tenant_id)

        dossier = {
            "report_type": "AEGIS_ORCHESTRATION_DOSSIER",
            "tenant_id": tenant_id,
            "run_id": run.run_id,
            "playbook_id": run.playbook_id,
            "playbook_version": run.playbook_version,
            "trigger_id": run.trigger_id,
            "approval_id": run.approval_id,
            "plan_digest": run.plan_digest,
            "status": run.status.value,
            "is_dry_run": run.is_dry_run,
            "execution_mode": run.execution_mode,
            "initiated_by": run.initiated_by,
            "steps": [
                {
                    "step_id": s.step_id,
                    "action_type": s.action_type.value,
                    "status": s.status.value,
                    "is_mutating": s.is_mutating,
                    "result_summary": s.result_summary,
                    "error_detail": s.error_detail,
                }
                for s in run.step_attempts
            ],
            "outcome": outcome.model_dump() if outcome else None,
            "generated_at": datetime.utcnow().isoformat(),
        }
        dossier["hmac_signature"] = _sign_dossier(dossier)
        return dossier

    async def export_csv(self, tenant_id: str) -> str:
        """Export tenant outcomes as formula-safe CSV."""
        outcomes = await self.list_outcomes(tenant_id, limit=500)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "outcome_id",
                "run_id",
                "playbook_id",
                "overall_status",
                "steps_succeeded",
                "steps_failed",
                "steps_timed_out",
                "analyst_feedback",
                "analyst_notes",
                "dossier_digest",
                "recorded_at",
            ]
        )
        for o in outcomes:
            writer.writerow(
                [
                    sanitize_csv_cell(o.outcome_id),
                    sanitize_csv_cell(o.run_id),
                    sanitize_csv_cell(o.playbook_id),
                    sanitize_csv_cell(o.overall_status.value),
                    o.steps_succeeded,
                    o.steps_failed,
                    o.steps_timed_out,
                    sanitize_csv_cell(o.analyst_feedback or ""),
                    sanitize_csv_cell(o.analyst_notes or ""),
                    sanitize_csv_cell(o.dossier_digest or ""),
                    sanitize_csv_cell(o.recorded_at.isoformat()),
                ]
            )
        return buf.getvalue()

    async def export_html(self, run_id: str, tenant_id: str) -> str:
        """Export an HTML-escaped printable dossier for a run."""
        dossier = await self.generate_report(run_id, tenant_id)
        rows_html = "".join(
            f"<tr><td>{html.escape(str(s['step_id']))}</td>"
            f"<td>{html.escape(str(s['action_type']))}</td>"
            f"<td>{html.escape(str(s['status']))}</td>"
            f"<td>{html.escape(str(s.get('result_summary') or s.get('error_detail') or ''))}</td></tr>"
            for s in dossier["steps"]
        )
        return (
            "<!DOCTYPE html><html><head><meta charset='utf-8'>"
            f"<title>AEGIS ONE Orchestration Dossier — {html.escape(run_id)}</title></head>"
            "<body>"
            f"<h1>AEGIS ONE Orchestration Evidence Dossier</h1>"
            f"<p><strong>Run ID:</strong> {html.escape(dossier['run_id'])}</p>"
            f"<p><strong>Tenant:</strong> {html.escape(dossier['tenant_id'])}</p>"
            f"<p><strong>Status:</strong> {html.escape(dossier['status'])} ({html.escape(dossier['execution_mode'])})</p>"
            f"<p><strong>Plan Digest:</strong> <code>{html.escape(dossier['plan_digest'])}</code></p>"
            f"<p><strong>HMAC Signature:</strong> <code>{html.escape(dossier['hmac_signature'])}</code></p>"
            "<table border='1' cellpadding='6'><thead><tr><th>Step</th><th>Action</th><th>Status</th><th>Detail</th></tr></thead>"
            f"<tbody>{rows_html}</tbody></table>"
            "</body></html>"
        )

    def _row_to_model(self, row: OrchExecutionOutcome) -> ExecutionOutcome:
        try:
            links = json.loads(row.evidence_links_json or "[]")
        except Exception:
            links = []
        return ExecutionOutcome(
            outcome_id=row.outcome_id,
            tenant_id=row.tenant_id,
            run_id=row.run_id,
            playbook_id=row.playbook_id,
            overall_status=RunStatus(row.overall_status),
            steps_succeeded=row.steps_succeeded,
            steps_failed=row.steps_failed,
            steps_skipped=row.steps_skipped,
            steps_timed_out=row.steps_timed_out,
            analyst_feedback=row.analyst_feedback,
            analyst_notes=row.analyst_notes,
            evidence_links=links,
            dossier_digest=row.dossier_digest,
            recorded_at=row.recorded_at,
            recorded_by=row.recorded_by,
        )


outcome_service = OutcomeService()
