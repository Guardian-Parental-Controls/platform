"""Persisted metadata for device file browser jobs.

File contents never live in the database. Download/preview and upload staging
files are kept in a short-lived server-side transfer directory and removed when
the job is canceled or expires.
"""

from datetime import datetime, timezone

from src.models.core import db


def _utcnow():
    return datetime.now(timezone.utc)


class FileJob(db.Model):
    __tablename__ = 'file_job'

    id = db.Column(db.String(36), primary_key=True)
    system_id = db.Column(
        db.String(50),
        db.ForeignKey('agent_device.system_id', ondelete='CASCADE'),
        nullable=False,
        index=True,
    )
    parent_id = db.Column(
        db.Integer,
        db.ForeignKey('parent_account.id', ondelete='SET NULL'),
        nullable=True,
        index=True,
    )
    operation = db.Column(db.String(20), nullable=False)
    status = db.Column(db.String(20), nullable=False, default='queued')
    request_json = db.Column(db.JSON, nullable=False, default=dict)
    result_json = db.Column(db.JSON, nullable=True)
    error_code = db.Column(db.String(64), nullable=True)
    error_message = db.Column(db.String(512), nullable=True)
    progress_current = db.Column(db.BigInteger, nullable=False, default=0)
    progress_total = db.Column(db.BigInteger, nullable=True)
    cancel_requested = db.Column(db.Boolean, nullable=False, default=False)
    token_hash = db.Column(db.String(64), unique=True, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at = db.Column(db.DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=True, index=True)

    device = db.relationship('AgentDevice', lazy=True)
