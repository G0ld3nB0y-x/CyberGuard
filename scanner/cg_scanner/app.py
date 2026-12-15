import os

from celery import Celery

from .runner import execute

celery = Celery("cg_scanner", broker=os.environ["REDIS_URL"])
celery.conf.update(
    task_default_queue="scanner", task_serializer="json", accept_content=["json"], result_serializer="json",
    task_acks_late=True, worker_prefetch_multiplier=1, broker_connection_retry_on_startup=True,
)


@celery.task(name="scanner.execute", soft_time_limit=1500, time_limit=1560)
def run(job: dict) -> dict:
    return execute(job)
