"""Add workspace policy layers, backups, display sessions and security lab.

Revision ID: z6a1b2c3d4e5
Revises: y5z0a1b2c3d4
"""

from alembic import op
import sqlalchemy as sa

revision = 'z6a1b2c3d4e5'
down_revision = 'y5z0a1b2c3d4'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('workspace_policy_version', sa.Column('overrides_json', sa.JSON(), nullable=True))

    op.create_table(
        'workspace_policy_layer',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('household_id', sa.Integer(), sa.ForeignKey('household.id', ondelete='CASCADE'), nullable=False),
        sa.Column('scope', sa.String(length=16), nullable=False),
        sa.Column('target_id', sa.Integer(), nullable=False),
        sa.Column('settings_json', sa.JSON(), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('note', sa.String(length=240), nullable=True),
        sa.Column('updated_by', sa.String(length=80), nullable=False, server_default='parent'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint('household_id', 'scope', 'target_id', name='uq_workspace_policy_layer_scope'),
    )
    op.create_index(op.f('ix_workspace_policy_layer_household_id'), 'workspace_policy_layer', ['household_id'], unique=False)

    op.create_table(
        'workspace_snapshot',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('workspace_id', sa.Integer(), sa.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False),
        sa.Column('request_id', sa.String(length=80), nullable=True),
        sa.Column('reason', sa.String(length=32), nullable=False, server_default='manual'),
        sa.Column('file_name', sa.String(length=255), nullable=False),
        sa.Column('sha256', sa.String(length=64), nullable=False),
        sa.Column('bytes', sa.Integer(), nullable=False),
        sa.Column('source_bytes', sa.Integer(), nullable=False),
        sa.Column('files', sa.Integer(), nullable=False),
        sa.Column('created_by', sa.String(length=80), nullable=False, server_default='supervisor'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint('workspace_id', 'file_name', name='uq_workspace_snapshot_file'),
    )
    op.create_index(op.f('ix_workspace_snapshot_workspace_id'), 'workspace_snapshot', ['workspace_id'], unique=False)
    op.create_index(op.f('ix_workspace_snapshot_request_id'), 'workspace_snapshot', ['request_id'], unique=False)

    op.create_table(
        'workspace_backup_action',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('workspace_id', sa.Integer(), sa.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False),
        sa.Column('request_id', sa.String(length=80), nullable=False),
        sa.Column('kind', sa.String(length=16), nullable=False),
        sa.Column('snapshot_id', sa.Integer(), sa.ForeignKey('workspace_snapshot.id', ondelete='SET NULL'), nullable=True),
        sa.Column('requested_by', sa.String(length=80), nullable=False, server_default='parent'),
        sa.Column('note', sa.String(length=240), nullable=True),
        sa.Column('status', sa.String(length=16), nullable=False, server_default='pending'),
        sa.Column('detail', sa.String(length=255), nullable=True),
        sa.Column('result_json', sa.JSON(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(op.f('ix_workspace_backup_action_workspace_id'), 'workspace_backup_action', ['workspace_id'], unique=False)
    op.create_index(op.f('ix_workspace_backup_action_request_id'), 'workspace_backup_action', ['request_id'], unique=True)

    op.create_table(
        'workspace_display_session',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('workspace_id', sa.Integer(), sa.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False),
        sa.Column('session_id', sa.String(length=64), nullable=False),
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False, server_default='pending'),
        sa.Column('issued_by', sa.String(length=80), nullable=False, server_default='parent'),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('activated_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(op.f('ix_workspace_display_session_workspace_id'), 'workspace_display_session', ['workspace_id'], unique=False)
    op.create_index(op.f('ix_workspace_display_session_session_id'), 'workspace_display_session', ['session_id'], unique=True)
    op.create_index(op.f('ix_workspace_display_session_token_hash'), 'workspace_display_session', ['token_hash'], unique=True)

    op.create_table(
        'workspace_security_lab',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('workspace_id', sa.Integer(), sa.ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False),
        sa.Column('lab_id', sa.String(length=64), nullable=False),
        sa.Column('status', sa.String(length=24), nullable=False, server_default='pending_runtime'),
        sa.Column('targets_json', sa.JSON(), nullable=False),
        sa.Column('confirmation_json', sa.JSON(), nullable=False),
        sa.Column('created_by', sa.String(length=80), nullable=False, server_default='parent'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(op.f('ix_workspace_security_lab_workspace_id'), 'workspace_security_lab', ['workspace_id'], unique=True)
    op.create_index(op.f('ix_workspace_security_lab_lab_id'), 'workspace_security_lab', ['lab_id'], unique=True)


def downgrade():
    op.drop_index(op.f('ix_workspace_security_lab_lab_id'), table_name='workspace_security_lab')
    op.drop_index(op.f('ix_workspace_security_lab_workspace_id'), table_name='workspace_security_lab')
    op.drop_table('workspace_security_lab')
    op.drop_index(op.f('ix_workspace_display_session_token_hash'), table_name='workspace_display_session')
    op.drop_index(op.f('ix_workspace_display_session_session_id'), table_name='workspace_display_session')
    op.drop_index(op.f('ix_workspace_display_session_workspace_id'), table_name='workspace_display_session')
    op.drop_table('workspace_display_session')
    op.drop_index(op.f('ix_workspace_backup_action_request_id'), table_name='workspace_backup_action')
    op.drop_index(op.f('ix_workspace_backup_action_workspace_id'), table_name='workspace_backup_action')
    op.drop_table('workspace_backup_action')
    op.drop_index(op.f('ix_workspace_snapshot_request_id'), table_name='workspace_snapshot')
    op.drop_index(op.f('ix_workspace_snapshot_workspace_id'), table_name='workspace_snapshot')
    op.drop_table('workspace_snapshot')
    op.drop_index(op.f('ix_workspace_policy_layer_household_id'), table_name='workspace_policy_layer')
    op.drop_table('workspace_policy_layer')
    op.drop_column('workspace_policy_version', 'overrides_json')
