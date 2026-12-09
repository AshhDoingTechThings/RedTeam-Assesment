"""Celery application. Two isolated worker pools:

* ``orchestrator`` queue - control-plane workers (DB access, no scanners installed)
* ``scans`` queue - scanner workers (tools installed, NO database access, egress-filtered network). They only
  receive signed job envelopes and return serialized results.

Start (development):
    celery -A redteam.workers.tasks worker -Q orchestrator -n control@%h
    celery -A redteam.workers.tasks worker -Q scans -n scanner@%h --concurrency 2
    celery -A redteam.workers.tasks beat
"""
from __future__ import annotations

import logging
from datetime import timedelta

from celery import Celery
from sqlalchemy import select

from redteam.config import get_settings

log = logging.getLogger(__name__)
settings = get_settings()

app = Celery("redteam", broker=settings.redis_url or "memory://", backend=settings.redis_url or "cache+memory://")
app.conf.update(
    task_serializer="json", accept_content=["json"], result_serializer="json",
    task_acks_late=True, task_reject_on_worker_lost=True, worker_prefetch_multiplier=1,
    task_routes={"redteam.workers.tasks.execute_scan_job": {"queue": "scans"},
                 "redteam.workers.tasks.run_assessment": {"queue": "orchestrator"},
                 "redteam.workers.tasks.resume_assessment": {"queue": "orchestrator"},
                 "redteam.workers.tasks.dispatch_due_monitoring": {"queue": "orchestrator"},
                 "redteam.workers.tasks.recover_stalled_assessments": {"queue": "orchestrator"}},
    task_time_limit=4 * 3600, task_soft_time_limit=4 * 3600 - 60, result_expires=86400,
    beat_schedule={
        "monitoring": {"task": "redteam.workers.tasks.dispatch_due_monitoring", "schedule": timedelta(minutes=5)},
        "recovery": {"task": "redteam.workers.tasks.recover_stalled_assessments", "schedule": timedelta(minutes=15)},
    },
)


@app.task(name="redteam.workers.tasks.execute_scan_job")
def execute_scan_job(envelope: dict) -> dict:
    from redteam.workers.jobs import execute_job

    return execute_job(envelope)


@app.task(name="redteam.workers.tasks.run_assessment")
def run_assessment(assessment_id: str) -> str:
    from redteam.orchestrator.graph import Orchestrator

    Orchestrator().start(assessment_id)
    return assessment_id


@app.task(name="redteam.workers.tasks.resume_assessment")
def resume_assessment(assessment_id: str) -> str:
    from redteam.orchestrator.graph import Orchestrator

    Orchestrator().resume(assessment_id)
    return assessment_id


@app.task(name="redteam.workers.tasks.dispatch_due_monitoring")
def dispatch_due_monitoring() -> int:
    from redteam.services.monitoring import launch_due_schedules

    return launch_due_schedules()


@app.task(name="redteam.workers.tasks.recover_stalled_assessments")
def recover_stalled_assessments() -> int:
    """Job recovery: assessments left 'running' with no task activity for an hour (worker crash) are resumed."""
    from redteam.db.base import system_session, utcnow
    from redteam.db.models import AgentTask, Assessment, AssessmentStatus, TaskStatus

    cutoff = utcnow() - timedelta(hours=1)
    resumed = 0
    with system_session() as db:
        for a in db.execute(select(Assessment).where(Assessment.status == AssessmentStatus.running,
                                                     Assessment.updated_at < cutoff)).scalars():
            for t in db.execute(select(AgentTask).where(AgentTask.assessment_id == a.id,
                                                        AgentTask.status == TaskStatus.running)).scalars():
                t.status = TaskStatus.approved  # re-run interrupted task
            resumed += 1
            resume_assessment.delay(str(a.id))
    return resumed
