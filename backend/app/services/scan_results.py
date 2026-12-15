import uuid

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.tenant import set_tenant
from app.models import Finding, Scan, ScanTarget
from app.schemas.scanner import ScannerResult, TargetIn
from app.services.audit import audit
from app.services.diff import diff_results
from app.services.scoring import record_snapshot

TERMINAL = ("completed", "partial", "failed", "cancelled")
SEVERITIES = ("critical", "high", "medium", "low", "info")


def fail_scan(db: Session, scan: Scan, message: str) -> None:
    if scan.status in TERMINAL:
        return
    set_tenant(db, scan.organization_id)
    now = utcnow()
    scan.status, scan.error, scan.finished_at = "failed", message[:300], now
    for t in db.scalars(select(ScanTarget).where(ScanTarget.scan_id == scan.id, ScanTarget.status == "pending")):
        t.status, t.error, t.finished_at = "failed", message[:300], now
    audit(db, "scan.failed", actor_id=scan.requested_by, org_id=scan.organization_id, target_type="scan",
          target_id=scan.id, details={"error": message[:200]})
    db.commit()


def _upsert_findings(db: Session, scan: Scan, t: ScanTarget, tr: TargetIn, now, counts: dict) -> None:
    existing = {f.finding_key: f for f in db.scalars(select(Finding).where(
        Finding.organization_id == scan.organization_id, Finding.asset_id == t.asset_id))}
    seen: set[str] = set()
    for f in tr.findings:
        key = f"{f.check_id}|{f.discriminator}"[:200]
        seen.add(key)
        row = existing.get(key)
        if row is None:
            row = Finding(organization_id=scan.organization_id, asset_id=t.asset_id, finding_key=key, check_id=f.check_id,
                          category=f.category, status="open", first_detected_at=now, occurrences=0,
                          title=f.title, severity=f.severity, confidence=f.confidence, description=f.description,
                          impact=f.impact, remediation=f.remediation, last_seen_at=now, last_verified_at=now)
            db.add(row)
            db.flush()
            audit(db, "finding.detected", actor_id=None, org_id=scan.organization_id, target_type="finding",
                  target_id=row.id, details={"severity": f.severity, "check": f.check_id, "asset_id": str(t.asset_id)})
        elif row.status == "resolved":
            row.status, row.resolved_at, row.status_note = "open", None, "Réapparu lors d'une nouvelle analyse"
            audit(db, "finding.reopened", actor_id=None, org_id=scan.organization_id, target_type="finding", target_id=row.id)
        row.scan_id, row.last_seen_at, row.last_verified_at = scan.id, now, now
        row.occurrences = (row.occurrences or 0) + 1
        row.title, row.severity, row.confidence = f.title, f.severity, f.confidence
        row.description, row.impact, row.remediation = f.description, f.impact, f.remediation
        row.evidence, row.references = f.evidence, f.references
        if row.status in ("open", "in_progress"):
            counts[f.severity] += 1
    # Auto-resolve ONLY what this scan was really able to re-check (category completed) and did not reproduce.
    # Accepted-risk / false-positive decisions made by humans are never overridden.
    for key, row in existing.items():
        if key in seen or row.category not in tr.ran or row.status not in ("open", "in_progress"):
            continue
        row.status, row.resolved_at, row.last_verified_at = "resolved", now, now
        row.status_note = "Corrigé : non reproduit lors de l'analyse suivante"
        audit(db, "finding.auto_resolved", actor_id=None, org_id=scan.organization_id, target_type="finding", target_id=row.id)


def finalize_scan(db: Session, scan_id: str, raw: dict) -> None:
    """Ingest a scanner result. Idempotent, and runs under the tenant's row-level security."""
    try:
        scan = db.get(Scan, uuid.UUID(scan_id))
    except ValueError:
        return
    if scan is None or scan.status in TERMINAL:
        return
    set_tenant(db, scan.organization_id)
    try:
        result = ScannerResult.model_validate(raw)
        if result.scan_id != str(scan.id):
            raise ValueError("scan id mismatch")
    except (ValidationError, ValueError, TypeError):
        fail_scan(db, scan, "Résultat d'analyse invalide")
        return
    now = utcnow()
    targets = {str(t.id): t for t in db.scalars(select(ScanTarget).where(ScanTarget.scan_id == scan.id))}
    counts = dict.fromkeys(SEVERITIES, 0)
    for tr in result.targets:
        t = targets.get(tr.target_id)
        if t is None or t.status != "pending":
            continue  # unknown / already-processed targets are ignored, never trusted
        prev = db.scalar(select(ScanTarget).where(
            ScanTarget.asset_id == t.asset_id, ScanTarget.id != t.id, ScanTarget.status.in_(["completed", "partial"]))
            .order_by(ScanTarget.finished_at.desc()).limit(1))
        t.status, t.error, t.notes, t.ran, t.results, t.finished_at = tr.status, tr.error, tr.notes, tr.ran, tr.results, now
        t.diff = (diff_results(prev.results, tr.results) or None) if prev and tr.status != "failed" else None
        if tr.status != "failed":
            _upsert_findings(db, scan, t, tr, now, counts)
    for t in targets.values():
        if t.status == "pending":
            t.status, t.error, t.finished_at = "failed", "Aucun résultat reçu pour cette cible", now
    statuses = {t.status for t in targets.values()}
    scan.status = "completed" if statuses == {"completed"} else "failed" if statuses == {"failed"} else "partial"
    scan.finished_at, scan.summary = now, counts
    if scan.status in ("completed", "partial"):
        record_snapshot(db, scan.organization_id, scan.id)
    audit(db, "scan.completed", actor_id=scan.requested_by, org_id=scan.organization_id, target_type="scan",
          target_id=scan.id, details={"status": scan.status, "findings": counts})
    db.commit()
