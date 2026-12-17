"""Celery application for the SecureCheck audit worker."""
from __future__ import annotations

from celery import Celery

from ..core.config import get_settings


def create_celery() -> Celery:
    s = get_settings()
    app = Celery("securecheck", broker=s.redis_url, include=["securecheck.worker.tasks"])
    app.conf.update(
        task_default_queue="audits",
        task_acks_late=True,
        task_reject_on_worker_lost=True,
        worker_prefetch_multiplier=1,
        task_ignore_result=True,
        task_always_eager=s.celery_task_always_eager,
        task_eager_propagates=True,
        broker_connection_retry_on_startup=True,
        broker_transport_options={"visibility_timeout": 3600},
        timezone="UTC",
        enable_utc=True,
        task_soft_time_limit=600,
        task_time_limit=660,
    )
    return app


celery_app = create_celery()


@celery_app.on_after_configure.connect
def _recover_on_worker_startup(sender, **kwargs):  # pragma: no cover - needs a live broker/worker
    from .tasks import recover_stale_jobs

    try:
        recover_stale_jobs()
    except Exception as exc:  # database may not be ready yet; worker_started signal retries
        print(f"securecheck: stale job recovery deferred: {type(exc).__name__}")


@celery_app.on_after_finalize.connect
def _recover_after_finalize(sender, **kwargs):  # pragma: no cover
    from .tasks import recover_stale_jobs

    try:
        recover_stale_jobs()
    except Exception as exc:
        print(f"securecheck: stale job recovery deferred: {type(exc).__name__}")
