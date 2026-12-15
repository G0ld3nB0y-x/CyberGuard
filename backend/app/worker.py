"""Application-side Celery worker (queue 'app'). It has database access; the scanner worker does NOT:
it only receives a job description through the broker and returns a result that is validated here."""
from celery import Celery

from app.core.config import get_settings

celery_app = Celery("cyberguard", broker=get_settings().redis_url)
celery_app.conf.update(task_serializer="json", accept_content=["json"], result_serializer="json",
                       task_default_queue="app", broker_connection_retry_on_startup=True)


@celery_app.task(name="scan.finalize")
def finalize(result: dict, scan_id: str) -> None:
    from app.services.dispatch import session_scope
    from app.services.scan_results import finalize_scan
    with session_scope() as db:
        finalize_scan(db, scan_id, result)


@celery_app.task(name="scan.fail")
def fail(scan_id: str, message: str) -> None:
    import uuid

    from app.models import Scan
    from app.services.dispatch import session_scope
    from app.services.scan_results import fail_scan
    with session_scope() as db:
        scan = db.get(Scan, uuid.UUID(scan_id))
        if scan is not None:
            fail_scan(db, scan, message)
