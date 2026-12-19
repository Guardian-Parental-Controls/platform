"""add file browser job metadata

Revision ID: v2w7x8y9z0a1
Revises: u1v6w7x8y9z0
Create Date: 2026-12-19 15:00:00.000000
"""
from alembic import op
import sqlalchemy as sa

revision = 'v2w7x8y9z0a1'
down_revision = 'u1v6w7x8y9z0'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'file_job',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('system_id', sa.String(length=50), nullable=False),
        sa.Column('parent_id', sa.Integer(), nullable=True),
        sa.Column('operation', sa.String(length=20), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('request_json', sa.JSON(), nullable=False),
        sa.Column('result_json', sa.JSON(), nullable=True),
        sa.Column('error_code', sa.String(length=64), nullable=True),
        sa.Column('error_message', sa.String(length=512), nullable=True),
        sa.Column('progress_current', sa.BigInteger(), nullable=False),
        sa.Column('progress_total', sa.BigInteger(), nullable=True),
        sa.Column('cancel_requested', sa.Boolean(), nullable=False),
        sa.Column('token_hash', sa.String(length=64), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['parent_id'], ['parent_account.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['system_id'], ['agent_device.system_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('token_hash'),
    )
    op.create_index('ix_file_job_system_id', 'file_job', ['system_id'])
    op.create_index('ix_file_job_parent_id', 'file_job', ['parent_id'])
    op.create_index('ix_file_job_expires_at', 'file_job', ['expires_at'])


def downgrade():
    op.drop_index('ix_file_job_expires_at', table_name='file_job')
    op.drop_index('ix_file_job_parent_id', table_name='file_job')
    op.drop_index('ix_file_job_system_id', table_name='file_job')
    op.drop_table('file_job')
