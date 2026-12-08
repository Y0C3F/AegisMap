"""Database initialization and bootstrap migrations."""

from __future__ import annotations

from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from backend.app.config import settings
from backend.app.core.logging import get_logger
from backend.app.core.security import hash_password
from backend.app.database.database import Base, engine as default_engine
from backend.app.database.models import Role, Scan, User

logger = get_logger("aegismap.migrations")

DEFAULT_ROLES = [
    ("admin", "Full administrative access including user, scope, scan, and report management."),
    ("analyst", "Can run authorized scans, classify devices, and generate reports."),
    ("viewer", "Read-only access to topology, devices, scan history, and reports."),
]


def init_db(engine_override: Engine | None = None) -> None:
    """Create all database tables, seed default roles/admin, and clean stale running scans."""
    target_engine = engine_override or default_engine
    Base.metadata.create_all(bind=target_engine)

    local_session_factory = sessionmaker(
        autocommit=False, autoflush=False, bind=target_engine, future=True
    )
    db: Session = local_session_factory()
    try:
        role_map: dict[str, Role] = {}
        for role_name, description in DEFAULT_ROLES:
            role = db.query(Role).filter(Role.name == role_name).first()
            if role is None:
                role = Role(name=role_name, description=description)
                db.add(role)
                db.flush()
            role_map[role_name] = role

        existing_user = db.query(User).first()
        if existing_user is None:
            admin_user = User(
                username=settings.DEFAULT_ADMIN_USERNAME,
                email="admin@aegismap.local",
                password_hash=hash_password(settings.DEFAULT_ADMIN_PASSWORD),
                role_id=role_map["admin"].id,
                is_active=True,
            )
            db.add(admin_user)
            logger.info("Bootstrapped default admin user '%s'.", settings.DEFAULT_ADMIN_USERNAME)

        # Recover any scans left in 'running'/'pending' state from a previous server restart
        stale_scans = db.query(Scan).filter(Scan.status.in_(["running", "pending"])).all()
        for s in stale_scans:
            s.status = "interrupted"
            s.error_message = "Server restarted before scan finished."

        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
