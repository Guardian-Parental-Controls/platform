"""add Linux network isolation and portable app controls

Revision ID: w3x8y9z0a1b2
Revises: v2w7x8y9z0a1
Create Date: 2026-12-19 18:00:00.000000
"""
from alembic import op
import sqlalchemy as sa

revision = 'w3x8y9z0a1b2'
down_revision = 'v2w7x8y9z0a1'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        'mapping_linux_device_policy',
        sa.Column(
            'direct_network_access_disabled',
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )
    op.add_column(
        'mapping_linux_device_policy',
        sa.Column(
            'smb_access_disabled',
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )
    op.add_column(
        'mapping_linux_device_policy',
        sa.Column(
            'appimage_execution_disabled',
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )
    op.add_column(
        'mapping_linux_device_policy',
        sa.Column(
            'portable_app_execution_disabled',
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )


def downgrade():
    op.drop_column('mapping_linux_device_policy', 'portable_app_execution_disabled')
    op.drop_column('mapping_linux_device_policy', 'appimage_execution_disabled')
    op.drop_column('mapping_linux_device_policy', 'smb_access_disabled')
    op.drop_column('mapping_linux_device_policy', 'direct_network_access_disabled')
