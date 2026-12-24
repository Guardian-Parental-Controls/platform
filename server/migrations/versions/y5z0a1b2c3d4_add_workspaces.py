"""Add Guardian Workspaces control-plane tables.

Revision ID: y5z0a1b2c3d4
Revises: x4y9z0a1b2c3
"""

from alembic import op
import sqlalchemy as sa

revision = 'y5z0a1b2c3d4'
down_revision = 'x4y9z0a1b2c3'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'workspace',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('public_id', sa.String(length=48), nullable=False),
        sa.Column('household_id', sa.Integer(), sa.ForeignKey('household.id', ondelete='SET NULL'), nullable=True),
        sa.Column('managed_user_id', sa.Integer(), sa.ForeignKey('managed_user.id', ondelete='CASCADE'), nullable=False),
        sa.Column('name', sa.String(length=80), nullable=False),
        sa.Column('profile_key', sa.String(length=32), nullable=False),
        sa.Column('profile_version', sa.String(length=32), nullable=False),
        sa.Column('state', sa.String(length=20), nullable=False, server_default='requested'),
        sa.Column('state_detail', sa.String(length=255), nullable=True),
        sa.Column('desired_state', sa.String(length=20), nullable=False, server_default='running'),
        sa.Column('desired_revision', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('pending_action', sa.String(length=32), nullable=True),
        sa.Column('supervisor_id', sa.String(length=80), nullable=True),
        sa.Column('supervisor_token_hash', sa.String(length=64), nullable=False),
        sa.Column('supervisor_key_id', sa.String(length=64), nullable=True),
        sa.Column('supervisor_public_key', sa.Text(), nullable=True),
        sa.Column('supervisor_last_seen_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('supervisor_revision_ack', sa.Integer(), nullable=True),
        sa.Column('supervisor_resources_json', sa.JSON(), nullable=True),
        sa.Column('last_audit_sequence', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('last_batch_hash', sa.String(length=64), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('deleted_at', sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(op.f('ix_workspace_public_id'), 'workspace', ['public_id'], unique=True)
    op.create_index(op.f('ix_workspace_household_id'), 'workspace', ['household_id'], unique=False)
    op.create_index(op.f('ix_workspace_managed_user_id'), 'workspace', ['managed_user_id'], unique=False)
    op.create_index(op.f('ix_workspace_supervisor_token_hash'), 'workspace', ['supervisor_token_hash'], unique=True)

    op.create_table(
        'workspace_policy_version',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('workspace_id', sa.Integer(), sa.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('settings_json', sa.JSON(), nullable=False),
        sa.Column('note', sa.String(length=240), nullable=True),
        sa.Column('source', sa.String(length=20), nullable=False, server_default='parent'),
        sa.Column('rolled_back_from_version', sa.Integer(), nullable=True),
        sa.Column('created_by', sa.String(length=80), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint('workspace_id', 'version', name='uq_workspace_policy_version'),
    )
    op.create_index(op.f('ix_workspace_policy_version_workspace_id'), 'workspace_policy_version', ['workspace_id'], unique=False)

    op.create_table(
        'workspace_package_decision',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('workspace_id', sa.Integer(), sa.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False),
        sa.Column('request_id', sa.String(length=80), nullable=False),
        sa.Column('ecosystem', sa.String(length=16), nullable=False),
        sa.Column('name', sa.String(length=160), nullable=False),
        sa.Column('version', sa.String(length=80), nullable=False),
        sa.Column('source', sa.String(length=200), nullable=True),
        sa.Column('source_verified', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('artifact_digest', sa.String(length=80), nullable=True),
        sa.Column('scan_status', sa.String(length=20), nullable=False, server_default='completed'),
        sa.Column('cached', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('verdict', sa.String(length=24), nullable=False),
        sa.Column('reason_code', sa.String(length=48), nullable=False),
        sa.Column('explanation', sa.Text(), nullable=False),
        sa.Column('findings_json', sa.JSON(), nullable=False),
        sa.Column('remediation_json', sa.JSON(), nullable=True),
        sa.Column('policy_version', sa.Integer(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint('workspace_id', 'request_id', name='uq_workspace_package_request'),
    )
    op.create_index(op.f('ix_workspace_package_decision_workspace_id'), 'workspace_package_decision', ['workspace_id'], unique=False)

    op.create_table(
        'workspace_package_inventory',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('workspace_id', sa.Integer(), sa.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False),
        sa.Column('ecosystem', sa.String(length=16), nullable=False),
        sa.Column('name', sa.String(length=160), nullable=False),
        sa.Column('version', sa.String(length=80), nullable=False),
        sa.Column('artifact_digest', sa.String(length=80), nullable=True),
        sa.Column('status', sa.String(length=24), nullable=False, server_default='checked'),
        sa.Column('last_decision_id', sa.Integer(), sa.ForeignKey('workspace_package_decision.id', ondelete='SET NULL'), nullable=True),
        sa.Column('installed_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint('workspace_id', 'ecosystem', 'name', name='uq_workspace_package_inventory'),
    )
    op.create_index(op.f('ix_workspace_package_inventory_workspace_id'), 'workspace_package_inventory', ['workspace_id'], unique=False)

    op.create_table(
        'workspace_review',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('workspace_id', sa.Integer(), sa.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False),
        sa.Column('request_id', sa.String(length=80), nullable=False),
        sa.Column('action_type', sa.String(length=32), nullable=False),
        sa.Column('project_name', sa.String(length=80), nullable=False),
        sa.Column('target', sa.String(length=255), nullable=True),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('requested_by', sa.String(length=20), nullable=False, server_default='child'),
        sa.Column('snapshot_digest', sa.String(length=64), nullable=True),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('outcome', sa.String(length=16), nullable=False, server_default='blocked'),
        sa.Column('summary', sa.Text(), nullable=False),
        sa.Column('findings_json', sa.JSON(), nullable=False),
        sa.Column('context_json', sa.JSON(), nullable=False),
        sa.Column('policy_version', sa.Integer(), nullable=True),
        sa.Column('analyzer_version', sa.String(length=24), nullable=False, server_default='static-mvp-1'),
        sa.Column('resolved_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('resolved_by', sa.String(length=80), nullable=True),
        sa.Column('resolution_note', sa.String(length=500), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint('workspace_id', 'request_id', name='uq_workspace_review_request'),
    )
    op.create_index(op.f('ix_workspace_review_workspace_id'), 'workspace_review', ['workspace_id'], unique=False)

    op.create_table(
        'workspace_network_grant',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('workspace_id', sa.Integer(), sa.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False),
        sa.Column('project_name', sa.String(length=80), nullable=False),
        sa.Column('destinations_json', sa.JSON(), nullable=False),
        sa.Column('protocols_json', sa.JSON(), nullable=False),
        sa.Column('rate_limit_rpm', sa.Integer(), nullable=False, server_default='30'),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False, server_default='pending'),
        sa.Column('note', sa.String(length=240), nullable=True),
        sa.Column('review_id', sa.Integer(), sa.ForeignKey('workspace_review.id', ondelete='SET NULL'), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(op.f('ix_workspace_network_grant_workspace_id'), 'workspace_network_grant', ['workspace_id'], unique=False)

    op.create_table(
        'workspace_review_annotation',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('review_id', sa.Integer(), sa.ForeignKey('workspace_review.id', ondelete='CASCADE'), nullable=False),
        sa.Column('author', sa.String(length=20), nullable=False, server_default='child'),
        sa.Column('body', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(op.f('ix_workspace_review_annotation_review_id'), 'workspace_review_annotation', ['review_id'], unique=False)

    op.create_table(
        'workspace_audit_batch',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('workspace_id', sa.Integer(), sa.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False),
        sa.Column('batch_id', sa.String(length=80), nullable=False),
        sa.Column('key_id', sa.String(length=64), nullable=False),
        sa.Column('start_sequence', sa.Integer(), nullable=False),
        sa.Column('end_sequence', sa.Integer(), nullable=False),
        sa.Column('prev_hash', sa.String(length=64), nullable=False),
        sa.Column('hash', sa.String(length=64), nullable=False),
        sa.Column('signature', sa.Text(), nullable=False),
        sa.Column('event_count', sa.Integer(), nullable=False),
        sa.Column('received_at', sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint('workspace_id', 'batch_id', name='uq_workspace_audit_batch'),
    )
    op.create_index(op.f('ix_workspace_audit_batch_workspace_id'), 'workspace_audit_batch', ['workspace_id'], unique=False)

    op.create_table(
        'workspace_audit_event',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('workspace_id', sa.Integer(), sa.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False),
        sa.Column('event_id', sa.String(length=80), nullable=False),
        sa.Column('origin', sa.String(length=16), nullable=False, server_default='supervisor'),
        sa.Column('sequence', sa.Integer(), nullable=True),
        sa.Column('batch_id', sa.String(length=80), nullable=True),
        sa.Column('event_type', sa.String(length=48), nullable=False),
        sa.Column('actor', sa.String(length=40), nullable=False),
        sa.Column('action', sa.String(length=80), nullable=False),
        sa.Column('target', sa.String(length=255), nullable=True),
        sa.Column('outcome', sa.String(length=40), nullable=False),
        sa.Column('policy_version', sa.Integer(), nullable=True),
        sa.Column('rule_id', sa.String(length=80), nullable=True),
        sa.Column('data_json', sa.JSON(), nullable=False),
        sa.Column('occurred_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('recorded_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('prev_hash', sa.String(length=64), nullable=True),
        sa.Column('hash', sa.String(length=64), nullable=True),
        sa.Column('clock_skew_seconds', sa.Integer(), nullable=True),
        sa.UniqueConstraint('workspace_id', 'sequence', name='uq_workspace_audit_sequence'),
    )
    op.create_index(op.f('ix_workspace_audit_event_event_id'), 'workspace_audit_event', ['event_id'], unique=True)
    op.create_index('ix_workspace_audit_event_workspace_time', 'workspace_audit_event', ['workspace_id', 'occurred_at'], unique=False)


def downgrade():
    op.drop_index('ix_workspace_audit_event_workspace_time', table_name='workspace_audit_event')
    op.drop_index(op.f('ix_workspace_audit_event_event_id'), table_name='workspace_audit_event')
    op.drop_table('workspace_audit_event')
    op.drop_index(op.f('ix_workspace_audit_batch_workspace_id'), table_name='workspace_audit_batch')
    op.drop_table('workspace_audit_batch')
    op.drop_index(op.f('ix_workspace_review_annotation_review_id'), table_name='workspace_review_annotation')
    op.drop_table('workspace_review_annotation')
    op.drop_index(op.f('ix_workspace_network_grant_workspace_id'), table_name='workspace_network_grant')
    op.drop_table('workspace_network_grant')
    op.drop_index(op.f('ix_workspace_review_workspace_id'), table_name='workspace_review')
    op.drop_table('workspace_review')
    op.drop_index(op.f('ix_workspace_package_inventory_workspace_id'), table_name='workspace_package_inventory')
    op.drop_table('workspace_package_inventory')
    op.drop_index(op.f('ix_workspace_package_decision_workspace_id'), table_name='workspace_package_decision')
    op.drop_table('workspace_package_decision')
    op.drop_index(op.f('ix_workspace_policy_version_workspace_id'), table_name='workspace_policy_version')
    op.drop_table('workspace_policy_version')
    op.drop_index(op.f('ix_workspace_supervisor_token_hash'), table_name='workspace')
    op.drop_index(op.f('ix_workspace_managed_user_id'), table_name='workspace')
    op.drop_index(op.f('ix_workspace_household_id'), table_name='workspace')
    op.drop_index(op.f('ix_workspace_public_id'), table_name='workspace')
    op.drop_table('workspace')
