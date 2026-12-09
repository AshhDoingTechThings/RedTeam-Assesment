"""Continuous monitoring: periodically launches assessments from saved schedules while the underlying
authorization is still valid. Expired or revoked authorizations disable the schedule (never auto-renewed)."""
from __future__ import annotations

import logging
from datetime import timedelta

from sqlalchemy import select

from redteam.audit.log import record as audit
from redteam.db.base import system_session, utcnow
from redteam.db.models import Assessment, AssessmentStatus, Authorization, MonitoringSchedule, Notification
from redteam.services.assessments import AssessmentError, create_assessment, enqueue

log = logging.getLogger(__name__)


def launch_due_schedules() -> int:
    launched: list = []
    with system_session() as db:
        due = db.execute(select(MonitoringSchedule).where(MonitoringSchedule.enabled.is_(True),
                                                          MonitoringSchedule.next_run_at <= utcnow())).scalars().all()
        for s in due:
            if s.last_assessment_id:
                last = db.get(Assessment, s.last_assessment_id)
                if last and last.status in (AssessmentStatus.queued, AssessmentStatus.running,
                                            AssessmentStatus.awaiting_approval):
                    continue  # never overlap runs of the same schedule
            auth = db.get(Authorization, s.authorization_id)
            try:
                a = create_assessment(db, auth=auth, name=f"{s.name} ({utcnow():%Y-%m-%d %H:%M})",
                                      objective="Continuous monitoring run", categories=s.categories,
                                      identity_ids=s.identity_ids, user_id=s.created_by)
            except AssessmentError as exc:
                s.enabled = False
                db.add(Notification(org_id=s.org_id, kind="monitoring_disabled",
                                    title=f"Monitoring '{s.name}' disabled", body=str(exc)))
                audit(db, org_id=s.org_id, actor_type="system", actor_id="monitoring", action="monitoring.disabled",
                      resource_type="monitoring_schedule", resource_id=s.id, details={"reason": str(exc)})
                continue
            s.last_assessment_id = a.id
            s.next_run_at = utcnow() + timedelta(hours=max(1, s.interval_hours))
            audit(db, org_id=s.org_id, actor_type="system", actor_id="monitoring", action="monitoring.launched",
                  resource_type="assessment", resource_id=a.id, details={"schedule": str(s.id)})
            launched.append(a.id)
    for aid in launched:
        enqueue(aid)
    return len(launched)
