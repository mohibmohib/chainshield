import uuid

from app.analysis.orchestrator import execute_scan
from app.db.session import SessionLocal
from app.services.storage_service import StorageService
from app.workers.celery_app import celery_app


@celery_app.task(name="chainshield.run_scan")
def run_scan_task(scan_id_str: str) -> str:
    """Celery background task executing an isolated smart contract scan."""
    scan_id = uuid.UUID(scan_id_str)
    db = SessionLocal()
    try:
        scan = execute_scan(db, scan_id, StorageService())
        return scan.status.value
    finally:
        db.close()
