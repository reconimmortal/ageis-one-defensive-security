"""AEGIS ONE — Administrative CLI (Phase 10.1B).

Provides explicit one-time Platform Owner bootstrap (D-07/D-08) and bounded
session/revocation garbage collection (D-06), separate from schema migrations.

Usage:
    python -m backend.app.cli bootstrap_admin
    python -m backend.app.cli gc_sessions
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from datetime import datetime, timezone
from typing import Optional

from backend.app.core.config import settings
from backend.app.services.iam_service import IAMService, iam_service


async def run_bootstrap_admin(
    service: Optional[IAMService] = None,
    email: Optional[str] = None,
    password: Optional[str] = None,
) -> int:
    """Execute one-time Platform Owner bootstrap from secure configuration."""
    svc = service or iam_service
    admin_email = email or settings.AEGIS_BOOTSTRAP_ADMIN_EMAIL or os.environ.get("AEGIS_BOOTSTRAP_ADMIN_EMAIL")
    admin_password = (
        password
        or (
            settings.AEGIS_BOOTSTRAP_ADMIN_PASSWORD.get_secret_value()
            if settings.AEGIS_BOOTSTRAP_ADMIN_PASSWORD
            else None
        )
        or os.environ.get("AEGIS_BOOTSTRAP_ADMIN_PASSWORD")
    )

    if not admin_email or not admin_password:
        print(
            "ERROR: AEGIS_BOOTSTRAP_ADMIN_EMAIL and AEGIS_BOOTSTRAP_ADMIN_PASSWORD must be set.",
            file=sys.stderr,
        )
        return 1

    ok, msg, user = await svc.bootstrap_admin(email=admin_email, password=admin_password)
    if not ok or user is None:
        print(f"ERROR: {msg}", file=sys.stderr)
        return 1

    print(
        f"BOOTSTRAP_ADMIN_CREATED email={user.email} user_id={user.id} "
        f"tenant_id={user.tenant_id} timestamp={datetime.now(timezone.utc).isoformat()}"
    )
    return 0


async def run_gc_sessions(
    service: Optional[IAMService] = None,
    batch_limit: int = 1000,
) -> int:
    """Execute bounded cleanup of expired sessions and revoked tokens."""
    svc = service or iam_service
    deleted_sessions, deleted_revoked = await svc.gc_expired_records(batch_limit=batch_limit)
    print(f"GC_COMPLETE deleted_sessions={deleted_sessions} deleted_revoked_tokens={deleted_revoked}")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(description="AEGIS ONE Administrative CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("bootstrap_admin", help="One-time Platform Owner bootstrap (D-08)")
    gc_parser = subparsers.add_parser("gc_sessions", help="Bounded cleanup of expired sessions/tokens (D-06)")
    gc_parser.add_argument("--limit", type=int, default=1000, help="Max rows per table to delete")

    args = parser.parse_args(argv)
    if args.command == "bootstrap_admin":
        return asyncio.run(run_bootstrap_admin())
    if args.command == "gc_sessions":
        return asyncio.run(run_gc_sessions(batch_limit=args.limit))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
