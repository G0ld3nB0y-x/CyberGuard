"""Sends scan jobs to the isolated scanner worker and receives results back."""
import logging
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from fastapi import BackgroundTasks

from app.core.config import get_settings

log = logging.getLogger("cyberguard.scans")
inline_executor = None  # dev/tests only: callable(job) -> result


@contextmanager
def session_scope() -> Iterator:
    from app.db.session import get_db
    gen = get_db()
    db = next(gen)
    try:
        yield db
    finally:
        gen.close()


def _inline_exec(job: dict) -> dict:
    if inline_executor is not None:
        return inline_executor(job)
    from cg_scanner.runner import execute  # only importable in dev checkouts, never in the backend image
    return execute(job)


def run_inline(scan_id: str, job: dict) -> None:
    from app.models import Scan
    from app.services.scan_results import fail_scan, finalize_scan
    with session_scope() as db:
        try:
            result = _inline_exec(job)
        except Exception:
            log.exception("inline scan failed")
            scan = db.get(Scan, uuid.UUID(scan_id))
            if scan:
                fail_scan(db, scan, "Erreur pendant l'analyse")
            return
        finalize_scan(db, scan_id, result)


def dispatch(scan_id: str, job: dict, background: BackgroundTasks) -> None:
    s = get_settings()
    if s.scan_execution_mode == "inline":
        if s.is_production:
            raise RuntimeError("inline scan execution is refused in production")
        background.add_task(run_inline, scan_id, job)
        return
    from app.worker import celery_app
    celery_app.send_task(
        "scanner.execute", args=[job], queue="scanner", expires=s.scan_job_ttl_minutes * 60,
        link=celery_app.signature("scan.finalize", args=(scan_id,), queue="app"),
        link_error=celery_app.signature("scan.fail", args=(scan_id, "Le worker d'analyse a échoué"), queue="app", immutable=True),
    )
