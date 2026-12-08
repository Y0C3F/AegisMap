"""Report generation and download endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.config import EXPORTS_DIR
from backend.app.core.security import get_current_user, record_audit_log, require_roles
from backend.app.core.validation import sanitize_filename
from backend.app.database.database import get_db
from backend.app.database.models import Report, User
from backend.app.reporting.excel_report import write_excel_report
from backend.app.reporting.json_report import (
    REPORT_TEMPLATES,
    build_report_dataset,
    write_csv_report,
    write_json_report,
)
from backend.app.reporting.pdf_report import write_pdf_report

router = APIRouter(prefix="/api/reports", tags=["Reports"])


class GenerateReportRequest(BaseModel):
    report_type: str = Field(default="executive_summary")
    format: str = Field(default="pdf", pattern="^(pdf|xlsx|csv|json)$")
    scope: str = Field(default="All Authorized Subnets", max_length=160)
    demo: bool = Field(default=False)


@router.get("/templates")
def list_report_templates(_user: User = Depends(get_current_user)) -> dict[str, str]:
    """Return available report templates."""
    return REPORT_TEMPLATES


@router.get("")
def list_reports(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List generated reports stored in the database."""
    rows = db.query(Report).order_by(Report.created_at.desc()).all()
    return [
        {
            "id": r.id,
            "title": r.title,
            "report_type": r.report_type,
            "format": r.format,
            "scope": r.scope,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/generate")
def generate_report(
    payload: GenerateReportRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Generate a PDF, Excel, CSV, or JSON report and store its metadata."""
    if payload.report_type not in REPORT_TEMPLATES:
        raise HTTPException(status_code=400, detail="Unsupported report template.")

    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    dataset = build_report_dataset(
        db,
        report_type=payload.report_type,
        scope=payload.scope,
        include_demo=payload.demo,
    )
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    base_name = sanitize_filename(f"netmapper_{payload.report_type}_{ts}")
    out_path = EXPORTS_DIR / f"{base_name}.{payload.format}"

    if payload.format == "pdf":
        write_pdf_report(dataset, out_path)
    elif payload.format == "xlsx":
        write_excel_report(dataset, out_path)
    elif payload.format == "csv":
        write_csv_report(dataset, out_path)
    else:
        write_json_report(dataset, out_path)

    report = Report(
        title=dataset["title"],
        report_type=payload.report_type,
        format=payload.format,
        scope=payload.scope,
        file_path=str(out_path),
        generated_by=current_user.id,
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    record_audit_log(
        db,
        action="report.generated",
        resource_type="report",
        resource_id=report.id,
        details={"type": payload.report_type, "format": payload.format},
        user=current_user,
        request=request,
    )

    return {
        "id": report.id,
        "title": report.title,
        "report_type": report.report_type,
        "format": report.format,
        "scope": report.scope,
        "created_at": report.created_at.isoformat(),
    }


@router.get("/{report_id}/download")
def download_report(
    report_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> FileResponse:
    """Download a previously generated report file."""
    report = db.query(Report).filter(Report.id == report_id).first()
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    path = Path(report.file_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Report file missing on disk.")
    return FileResponse(path=str(path), filename=path.name)
