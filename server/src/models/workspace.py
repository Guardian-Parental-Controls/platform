"""Control-plane records for Guardian Workspaces.

The child workspace is untrusted. These rows are owned by the Guardian server
and are only exposed through authenticated parent views or workspace-scoped
supervisor credentials. Audit rows have no update or delete API.
"""

from datetime import datetime, timezone

from src.models.core import db


def _utcnow():
    return datetime.now(timezone.utc)


class Workspace(db.Model):
    __tablename__ = 'workspace'

    id = db.Column(db.Integer, primary_key=True)
    public_id = db.Column(db.String(48), unique=True, nullable=False, index=True)
    household_id = db.Column(db.Integer, db.ForeignKey('household.id', ondelete='SET NULL'), nullable=True, index=True)
    managed_user_id = db.Column(db.Integer, db.ForeignKey('managed_user.id', ondelete='CASCADE'), nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False)
    profile_key = db.Column(db.String(32), nullable=False)
    profile_version = db.Column(db.String(32), nullable=False)

    # Observed state is reported by the supervisor. Desired state is declarative.
    state = db.Column(db.String(20), nullable=False, default='requested')
    state_detail = db.Column(db.String(255), nullable=True)
    desired_state = db.Column(db.String(20), nullable=False, default='running')
    desired_revision = db.Column(db.Integer, nullable=False, default=1)
    pending_action = db.Column(db.String(32), nullable=True)

    supervisor_id = db.Column(db.String(80), nullable=True)
    supervisor_token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    supervisor_key_id = db.Column(db.String(64), nullable=True)
    supervisor_public_key = db.Column(db.Text, nullable=True)
    supervisor_last_seen_at = db.Column(db.DateTime(timezone=True), nullable=True)
    supervisor_revision_ack = db.Column(db.Integer, nullable=True)
    supervisor_resources_json = db.Column(db.JSON, nullable=True)

    last_audit_sequence = db.Column(db.Integer, nullable=False, default=0)
    last_batch_hash = db.Column(db.String(64), nullable=True)

    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)
    deleted_at = db.Column(db.DateTime(timezone=True), nullable=True)

    managed_user = db.relationship('ManagedUser', lazy='joined')
    policies = db.relationship('WorkspacePolicyVersion', back_populates='workspace', cascade='all, delete-orphan', lazy=True)
    package_decisions = db.relationship('WorkspacePackageDecision', back_populates='workspace', cascade='all, delete-orphan', lazy=True)
    inventory = db.relationship('WorkspacePackageInventory', back_populates='workspace', cascade='all, delete-orphan', lazy=True)
    network_grants = db.relationship('WorkspaceNetworkGrant', back_populates='workspace', cascade='all, delete-orphan', lazy=True)
    reviews = db.relationship('WorkspaceReview', back_populates='workspace', cascade='all, delete-orphan', lazy=True)
    audit_events = db.relationship('WorkspaceAuditEvent', back_populates='workspace', cascade='all, delete-orphan', lazy=True)
    audit_batches = db.relationship('WorkspaceAuditBatch', back_populates='workspace', cascade='all, delete-orphan', lazy=True)
    snapshots = db.relationship('WorkspaceSnapshot', back_populates='workspace', cascade='all, delete-orphan', lazy=True)
    backup_actions = db.relationship('WorkspaceBackupAction', back_populates='workspace', cascade='all, delete-orphan', lazy=True)
    display_sessions = db.relationship('WorkspaceDisplaySession', back_populates='workspace', cascade='all, delete-orphan', lazy=True)
    security_lab = db.relationship('WorkspaceSecurityLab', back_populates='workspace', uselist=False, cascade='all, delete-orphan', lazy=True)


class WorkspacePolicyVersion(db.Model):
    __tablename__ = 'workspace_policy_version'
    __table_args__ = (
        db.UniqueConstraint('workspace_id', 'version', name='uq_workspace_policy_version'),
    )

    id = db.Column(db.Integer, primary_key=True)
    workspace_id = db.Column(db.Integer, db.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False, index=True)
    version = db.Column(db.Integer, nullable=False)
    settings_json = db.Column(db.JSON, nullable=False, default=dict)
    overrides_json = db.Column(db.JSON, nullable=True)
    note = db.Column(db.String(240), nullable=True)
    source = db.Column(db.String(20), nullable=False, default='parent')
    rolled_back_from_version = db.Column(db.Integer, nullable=True)
    created_by = db.Column(db.String(80), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    workspace = db.relationship('Workspace', back_populates='policies')


class WorkspacePackageDecision(db.Model):
    __tablename__ = 'workspace_package_decision'
    __table_args__ = (
        db.UniqueConstraint('workspace_id', 'request_id', name='uq_workspace_package_request'),
    )

    id = db.Column(db.Integer, primary_key=True)
    workspace_id = db.Column(db.Integer, db.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False, index=True)
    request_id = db.Column(db.String(80), nullable=False)
    ecosystem = db.Column(db.String(16), nullable=False)
    name = db.Column(db.String(160), nullable=False)
    version = db.Column(db.String(80), nullable=False)
    source = db.Column(db.String(200), nullable=True)
    source_verified = db.Column(db.Boolean, nullable=False, default=False)
    artifact_digest = db.Column(db.String(80), nullable=True)
    scan_status = db.Column(db.String(20), nullable=False, default='completed')
    cached = db.Column(db.Boolean, nullable=False, default=False)
    verdict = db.Column(db.String(24), nullable=False)
    reason_code = db.Column(db.String(48), nullable=False)
    explanation = db.Column(db.Text, nullable=False)
    findings_json = db.Column(db.JSON, nullable=False, default=dict)
    remediation_json = db.Column(db.JSON, nullable=True)
    policy_version = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    workspace = db.relationship('Workspace', back_populates='package_decisions')


class WorkspacePackageInventory(db.Model):
    __tablename__ = 'workspace_package_inventory'
    __table_args__ = (
        db.UniqueConstraint('workspace_id', 'ecosystem', 'name', name='uq_workspace_package_inventory'),
    )

    id = db.Column(db.Integer, primary_key=True)
    workspace_id = db.Column(db.Integer, db.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False, index=True)
    ecosystem = db.Column(db.String(16), nullable=False)
    name = db.Column(db.String(160), nullable=False)
    version = db.Column(db.String(80), nullable=False)
    artifact_digest = db.Column(db.String(80), nullable=True)
    status = db.Column(db.String(24), nullable=False, default='checked')
    last_decision_id = db.Column(db.Integer, db.ForeignKey('workspace_package_decision.id', ondelete='SET NULL'), nullable=True)
    installed_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    workspace = db.relationship('Workspace', back_populates='inventory')
    last_decision = db.relationship('WorkspacePackageDecision', lazy='joined')


class WorkspaceNetworkGrant(db.Model):
    __tablename__ = 'workspace_network_grant'

    id = db.Column(db.Integer, primary_key=True)
    workspace_id = db.Column(db.Integer, db.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False, index=True)
    project_name = db.Column(db.String(80), nullable=False)
    destinations_json = db.Column(db.JSON, nullable=False, default=list)
    protocols_json = db.Column(db.JSON, nullable=False, default=list)
    rate_limit_rpm = db.Column(db.Integer, nullable=False, default=30)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    status = db.Column(db.String(20), nullable=False, default='pending')
    note = db.Column(db.String(240), nullable=True)
    review_id = db.Column(db.Integer, db.ForeignKey('workspace_review.id', ondelete='SET NULL'), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)

    workspace = db.relationship('Workspace', back_populates='network_grants')


class WorkspaceReview(db.Model):
    __tablename__ = 'workspace_review'
    __table_args__ = (
        db.UniqueConstraint('workspace_id', 'request_id', name='uq_workspace_review_request'),
    )

    id = db.Column(db.Integer, primary_key=True)
    workspace_id = db.Column(db.Integer, db.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False, index=True)
    request_id = db.Column(db.String(80), nullable=False)
    action_type = db.Column(db.String(32), nullable=False)
    project_name = db.Column(db.String(80), nullable=False)
    target = db.Column(db.String(255), nullable=True)
    description = db.Column(db.Text, nullable=True)
    requested_by = db.Column(db.String(20), nullable=False, default='child')
    snapshot_digest = db.Column(db.String(64), nullable=True)
    status = db.Column(db.String(32), nullable=False)
    outcome = db.Column(db.String(16), nullable=False, default='blocked')
    summary = db.Column(db.Text, nullable=False)
    findings_json = db.Column(db.JSON, nullable=False, default=list)
    context_json = db.Column(db.JSON, nullable=False, default=dict)
    policy_version = db.Column(db.Integer, nullable=True)
    analyzer_version = db.Column(db.String(24), nullable=False, default='static-mvp-1')
    resolved_at = db.Column(db.DateTime(timezone=True), nullable=True)
    resolved_by = db.Column(db.String(80), nullable=True)
    resolution_note = db.Column(db.String(500), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    workspace = db.relationship('Workspace', back_populates='reviews')
    annotations = db.relationship('WorkspaceReviewAnnotation', back_populates='review', cascade='all, delete-orphan', lazy=True)


class WorkspaceReviewAnnotation(db.Model):
    __tablename__ = 'workspace_review_annotation'

    id = db.Column(db.Integer, primary_key=True)
    review_id = db.Column(db.Integer, db.ForeignKey('workspace_review.id', ondelete='CASCADE'), nullable=False, index=True)
    author = db.Column(db.String(20), nullable=False, default='child')
    body = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    review = db.relationship('WorkspaceReview', back_populates='annotations')


class WorkspaceAuditBatch(db.Model):
    __tablename__ = 'workspace_audit_batch'
    __table_args__ = (
        db.UniqueConstraint('workspace_id', 'batch_id', name='uq_workspace_audit_batch'),
    )

    id = db.Column(db.Integer, primary_key=True)
    workspace_id = db.Column(db.Integer, db.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False, index=True)
    batch_id = db.Column(db.String(80), nullable=False)
    key_id = db.Column(db.String(64), nullable=False)
    start_sequence = db.Column(db.Integer, nullable=False)
    end_sequence = db.Column(db.Integer, nullable=False)
    prev_hash = db.Column(db.String(64), nullable=False)
    hash = db.Column(db.String(64), nullable=False)
    signature = db.Column(db.Text, nullable=False)
    event_count = db.Column(db.Integer, nullable=False)
    received_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    workspace = db.relationship('Workspace', back_populates='audit_batches')


class WorkspaceAuditEvent(db.Model):
    __tablename__ = 'workspace_audit_event'
    __table_args__ = (
        db.UniqueConstraint('workspace_id', 'sequence', name='uq_workspace_audit_sequence'),
        db.Index('ix_workspace_audit_event_workspace_time', 'workspace_id', 'occurred_at'),
    )

    id = db.Column(db.Integer, primary_key=True)
    workspace_id = db.Column(db.Integer, db.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False)
    event_id = db.Column(db.String(80), unique=True, nullable=False, index=True)
    origin = db.Column(db.String(16), nullable=False, default='supervisor')
    sequence = db.Column(db.Integer, nullable=True)
    batch_id = db.Column(db.String(80), nullable=True)
    event_type = db.Column(db.String(48), nullable=False)
    actor = db.Column(db.String(40), nullable=False)
    action = db.Column(db.String(80), nullable=False)
    target = db.Column(db.String(255), nullable=True)
    outcome = db.Column(db.String(40), nullable=False)
    policy_version = db.Column(db.Integer, nullable=True)
    rule_id = db.Column(db.String(80), nullable=True)
    data_json = db.Column(db.JSON, nullable=False, default=dict)
    occurred_at = db.Column(db.DateTime(timezone=True), nullable=False)
    recorded_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    prev_hash = db.Column(db.String(64), nullable=True)
    hash = db.Column(db.String(64), nullable=True)
    clock_skew_seconds = db.Column(db.Integer, nullable=True)

    workspace = db.relationship('Workspace', back_populates='audit_events')


class WorkspacePolicyLayer(db.Model):
    __tablename__ = 'workspace_policy_layer'
    __table_args__ = (
        db.UniqueConstraint('household_id', 'scope', 'target_id', name='uq_workspace_policy_layer_scope'),
    )

    id = db.Column(db.Integer, primary_key=True)
    household_id = db.Column(db.Integer, db.ForeignKey('household.id', ondelete='CASCADE'), nullable=False, index=True)
    scope = db.Column(db.String(16), nullable=False)
    target_id = db.Column(db.Integer, nullable=False)
    settings_json = db.Column(db.JSON, nullable=False, default=dict)
    version = db.Column(db.Integer, nullable=False, default=1)
    note = db.Column(db.String(240), nullable=True)
    updated_by = db.Column(db.String(80), nullable=False, default='parent')
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class WorkspaceSnapshot(db.Model):
    __tablename__ = 'workspace_snapshot'
    __table_args__ = (
        db.UniqueConstraint('workspace_id', 'file_name', name='uq_workspace_snapshot_file'),
    )

    id = db.Column(db.Integer, primary_key=True)
    workspace_id = db.Column(db.Integer, db.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False, index=True)
    request_id = db.Column(db.String(80), nullable=True, index=True)
    reason = db.Column(db.String(32), nullable=False, default='manual')
    file_name = db.Column(db.String(255), nullable=False)
    sha256 = db.Column(db.String(64), nullable=False)
    bytes = db.Column(db.Integer, nullable=False)
    source_bytes = db.Column(db.Integer, nullable=False)
    files = db.Column(db.Integer, nullable=False)
    created_by = db.Column(db.String(80), nullable=False, default='supervisor')
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    workspace = db.relationship('Workspace', back_populates='snapshots')


class WorkspaceBackupAction(db.Model):
    __tablename__ = 'workspace_backup_action'

    id = db.Column(db.Integer, primary_key=True)
    workspace_id = db.Column(db.Integer, db.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False, index=True)
    request_id = db.Column(db.String(80), unique=True, nullable=False, index=True)
    kind = db.Column(db.String(16), nullable=False)
    snapshot_id = db.Column(db.Integer, db.ForeignKey('workspace_snapshot.id', ondelete='SET NULL'), nullable=True)
    requested_by = db.Column(db.String(80), nullable=False, default='parent')
    note = db.Column(db.String(240), nullable=True)
    status = db.Column(db.String(16), nullable=False, default='pending')
    detail = db.Column(db.String(255), nullable=True)
    result_json = db.Column(db.JSON, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    workspace = db.relationship('Workspace', back_populates='backup_actions')
    snapshot = db.relationship('WorkspaceSnapshot', lazy='joined')


class WorkspaceDisplaySession(db.Model):
    __tablename__ = 'workspace_display_session'

    id = db.Column(db.Integer, primary_key=True)
    workspace_id = db.Column(db.Integer, db.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False, index=True)
    session_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    status = db.Column(db.String(16), nullable=False, default='pending')
    issued_by = db.Column(db.String(80), nullable=False, default='parent')
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    activated_at = db.Column(db.DateTime(timezone=True), nullable=True)
    used_at = db.Column(db.DateTime(timezone=True), nullable=True)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    workspace = db.relationship('Workspace', back_populates='display_sessions')


class WorkspaceSecurityLab(db.Model):
    __tablename__ = 'workspace_security_lab'

    id = db.Column(db.Integer, primary_key=True)
    workspace_id = db.Column(db.Integer, db.ForeignKey('workspace.id', ondelete='CASCADE'), unique=True, nullable=False, index=True)
    lab_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    status = db.Column(db.String(24), nullable=False, default='pending_runtime')
    targets_json = db.Column(db.JSON, nullable=False, default=list)
    confirmation_json = db.Column(db.JSON, nullable=False, default=dict)
    created_by = db.Column(db.String(80), nullable=False, default='parent')
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    workspace = db.relationship('Workspace', back_populates='security_lab')
