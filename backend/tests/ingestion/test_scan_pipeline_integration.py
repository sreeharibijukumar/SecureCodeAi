"""End-to-end integration tests: intake -> privacy gateway -> workspace -> anomaly -> DB & API."""

from __future__ import annotations

import io
import sys
import types
import zipfile
from pathlib import Path

from fastapi import BackgroundTasks
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.requests import Request

from app.core.config import settings
from app.core.database import Base
from app.core.enums import DecisionAction, Role, ScanStatus
from app.core.exceptions import IngestionError
from app.schemas.finding import FindingListOut, FindingOut
from app.schemas.scan import FileContentOut, GithubScanIn, ScanDetailOut, ScanFileOut, ScanOptionsIn, ScanOut, SnippetScanIn
from app.services.ingestion import intake as intake_service
from app.services.ingestion.workspace import Workspace


def _install_teammate_stubs() -> None:
    """Stub unimplemented/broken teammate modules solely to unblock ORM & scans router loading."""
    if "app.models.audit" not in sys.modules:
        mod_audit = types.ModuleType("app.models.audit")
        mod_audit.AuditEvent = type("AuditEvent", (), {})
        sys.modules["app.models.audit"] = mod_audit

    for mod_name, cls_names in (
        ("app.models.chat", ("ChatMessage", "ChatSession")),
        ("app.models.patch", ("Patch",)),
        ("app.models.report", ("Report",)),
        ("app.models.verification", ("Verification",)),
    ):
        if mod_name not in sys.modules:
            m = types.ModuleType(mod_name)
            for cls_name in cls_names:
                setattr(m, cls_name, type(cls_name, (), {}))
            sys.modules[mod_name] = m

    if "app.services.audit_service" not in sys.modules:
        mod_audit_svc = types.ModuleType("app.services.audit_service")
        mod_audit_svc.record = lambda *args, **kwargs: None
        sys.modules["app.services.audit_service"] = mod_audit_svc

    if "app.utils.rate_limit" not in sys.modules:
        mod_rl = types.ModuleType("app.utils.rate_limit")
        mod_rl.scan_limiter = object()
        mod_rl.login_limiter = object()
        mod_rl.register_limiter = object()
        mod_rl.rate_limit_dependency = lambda *args, **kwargs: (lambda: None)
        sys.modules["app.utils.rate_limit"] = mod_rl


_install_teammate_stubs()

from app.models.finding import Finding  # noqa: E402
from app.models.project import Project  # noqa: E402
from app.models.scan import Scan  # noqa: E402
from app.models.scan_file import ScanFile  # noqa: E402
from app.models.user import User  # noqa: E402
from app.services.scan_pipeline import apply_decision, delete_workspace, prepare_scan, run_analysis  # noqa: E402


def _setup_in_memory_db():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(
        bind=engine,
        tables=[
            User.__table__,
            Project.__table__,
            Scan.__table__,
            ScanFile.__table__,
            Finding.__table__,
        ],
    )
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def test_full_zip_ingestion_privacy_and_anomaly_pipeline(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "storage_dir", tmp_path)
    SessionFactory = _setup_in_memory_db()

    secret_token = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    clean_py = (
        "def add_numbers(a: int, b: int) -> int:\n"
        "    return a + b\n"
    ).encode("utf-8")
    suspicious_py = (
        "import subprocess, base64, socket\n"
        f'GITHUB_TOKEN = "{secret_token}"\n'
        'PAYLOAD = "aGVsbG8td29ybGQtc3VwZXItbG9uZy1lbmNvZGVkLXBheWxvYWQtMTIzNDU2Nzg5MA=="\n'
        "def run_payload():\n"
        "    eval(base64.b64decode(PAYLOAD))\n"
        "    subprocess.Popen('sh', shell=True)\n"
        "    socket.create_connection(('127.0.0.1', 9001))\n"
    ).encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("pkg/clean.py", clean_py)
        zf.writestr("pkg/suspicious.py", suspicious_py)
        zf.writestr("README.md", b"# Docs\n")

    with SessionFactory() as db:
        user = User(email="dev@example.com", username="dev", hashed_password="x", role=Role.DEVELOPER.value)
        db.add(user)
        db.flush()
        project = Project(owner_id=user.id, name="TestProject")
        db.add(project)
        db.commit()

        ingested = intake_service.from_zip(buf.getvalue(), "repo.zip")
        options = ScanOptionsIn(sensitive_action="ask", ai_mode="none", allow_cloud=False)
        scan = prepare_scan(db, user=user, project=project, intake=ingested, options=options.model_dump(mode="json"))

        assert scan.status == ScanStatus.SANITIZING.value
        assert scan.redactions_total >= 1
        assert scan.files_analyzed == 2
        assert scan.files_excluded == 1

        ws = Workspace(scan.id)
        assert secret_token in ws.read_original("pkg/suspicious.py")
        assert secret_token not in ws.read_sanitized("pkg/suspicious.py")

        scan_id = scan.id

    run_analysis(scan_id, session_factory=SessionFactory)

    with SessionFactory() as db:
        scan = db.get(Scan, scan_id)
        assert scan is not None
        assert scan.status == ScanStatus.COMPLETED.value
        assert "anomaly_iforest" in scan.engines_used
        assert "anomaly_analysis" in scan.privacy_summary
        assert scan.privacy_summary["anomaly_analysis"]["files_scored"] == 2
        assert scan.privacy_summary["anomaly_analysis"]["anomalies_detected"] >= 1

        findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan_id)))
        assert len(findings) >= 1
        assert all(f.detection_source == "Anomaly" for f in findings)
        assert all(secret_token not in f.code_snippet for f in findings)
        assert all(f.needs_review is True for f in findings)

        detail = ScanDetailOut.model_validate(scan)
        assert detail.redactions_total >= 1
        scan_files = list(db.scalars(select(ScanFile).where(ScanFile.scan_id == scan_id)))
        file_outs = [ScanFileOut.model_validate(sf) for sf in scan_files]
        assert {fo.status for fo in file_outs} == {"analyzed", "redacted", "excluded"}

        delete_workspace(db, scan)
        assert scan.workspace_deleted is True
        assert not Workspace(scan_id).exists()


def test_sensitive_config_decision_flow_redact_then_analyze(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "storage_dir", tmp_path)
    SessionFactory = _setup_in_memory_db()
    db_secret = "postgresql://svc:VerySecretPass99@db.local:5432/app"

    with SessionFactory() as db:
        user = User(email="dev2@example.com", username="dev2", hashed_password="x", role=Role.DEVELOPER.value)
        db.add(user)
        db.flush()
        project = Project(owner_id=user.id, name="EnvProject")
        db.add(project)
        db.commit()

        ingested = intake_service.from_uploads(
            [
                ("main.py", b"def ok():\n    return 1\n"),
                (".env", f"DATABASE_URL={db_secret}\n".encode("utf-8")),
            ]
        )
        scan = prepare_scan(
            db,
            user=user,
            project=project,
            intake=ingested,
            options=ScanOptionsIn(sensitive_action="ask").model_dump(mode="json"),
        )
        assert scan.status == ScanStatus.AWAITING_DECISION.value

        should_run = apply_decision(db, scan, DecisionAction.REDACT)
        assert should_run is True
        assert scan.status == ScanStatus.SANITIZING.value
        assert scan.redactions_total >= 1
        assert db_secret not in Workspace(scan.id).read_sanitized(".env")
        scan_id = scan.id

    run_analysis(scan_id, session_factory=SessionFactory)
    with SessionFactory() as db:
        scan = db.get(Scan, scan_id)
        assert scan is not None
        assert scan.status == ScanStatus.COMPLETED.value


def test_scans_router_api_contract_end_to_end(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "storage_dir", tmp_path)
    SessionFactory = _setup_in_memory_db()

    import app.services.scan_pipeline as sp
    from app.routers import findings as findings_router
    from app.routers import scans as scans_router

    monkeypatch.setattr(sp, "SessionLocal", SessionFactory)

    with SessionFactory() as db:
        user = User(email="api@example.com", username="apidev", hashed_password="x", role=Role.DEVELOPER.value)
        db.add(user)
        db.flush()
        project = Project(owner_id=user.id, name="ApiProject")
        db.add(project)
        db.commit()
        user_id, project_id = user.id, project.id

    fake_request = Request({"type": "http", "method": "POST", "path": "/api/scans/snippet", "headers": []})
    secret_val = "gsk_" + "AbCdEfGhIjKlMnOpQrStUvWxYz987654"
    snippet_body = SnippetScanIn(
        project_id=project_id,
        code=(
            "import subprocess, base64\n"
            f'API_KEY = "{secret_val}"\n'
            'BLOB = "aGVsbG8td29ybGQtc3VwZXItbG9uZy1lbmNvZGVkLXBheWxvYWQtMTIzNDU2Nzg5MA=="\n'
            "eval(base64.b64decode(BLOB))\n"
            "subprocess.Popen('id', shell=True)\n"
        ),
        language="python",
        filename="agent.py",
    )

    with SessionFactory() as db:
        current_user = db.get(User, user_id)
        bg = BackgroundTasks()
        scan = scans_router.scan_snippet(
            body=snippet_body,
            request=fake_request,
            background=bg,
            user=current_user,
            db=db,
        )
        scan_out = ScanOut.model_validate(scan)
        scan_id = scan_out.id
        # Execute scheduled background tasks as FastAPI does after response
        for task in bg.tasks:
            task.func(*task.args, **task.kwargs)

    with SessionFactory() as db:
        scan = db.get(Scan, scan_id)
        assert scan is not None
        assert scan.status == ScanStatus.COMPLETED.value
        assert scan.redactions_total >= 1

        # Sanitized file endpoint never exposes raw secret
        san_out: FileContentOut = scans_router.sanitized_file(path="agent.py", scan=scan, db=db)
        assert secret_val not in san_out.content
        assert "[REDACTED_" in san_out.content

        # Scan detail & findings endpoints surface anomaly results without leaking raw secret
        detail_out: ScanDetailOut = scans_router.get_scan(scan=scan, db=db)
        assert "anomaly_analysis" in detail_out.privacy_summary

        findings_out: FindingListOut = findings_router.list_findings(
            sort="severity", limit=100, offset=0, scan=scan, db=db
        )
        assert findings_out.total >= 1
        item = FindingOut.model_validate(findings_out.items[0])
        assert item.detection_source == "Anomaly"
        assert secret_val not in item.code_snippet

        # Invalid GitHub URL rejected via router contract with 400
        with pytest.raises(IngestionError):
            scans_router.scan_github(
                body=GithubScanIn(project_id=project_id, url="https://evil.example.com/org/repo"),
                request=fake_request,
                background=BackgroundTasks(),
                user=db.get(User, user_id),
                db=db,
            )
