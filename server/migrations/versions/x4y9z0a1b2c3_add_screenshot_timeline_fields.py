"""add screenshot thumbnail fields and timeline index

Revision ID: x4y9z0a1b2c3
Revises: w3x8y9z0a1b2
Create Date: 2026-12-23 12:00:00.000000
"""
from alembic import op
import sqlalchemy as sa


revision = 'x4y9z0a1b2c3'
down_revision = 'w3x8y9z0a1b2'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        'device_screenshot',
        sa.Column('thumbnail_data', sa.LargeBinary(), nullable=True),
    )
    op.add_column(
        'device_screenshot',
        sa.Column('thumbnail_mime_type', sa.String(length=64), nullable=True),
    )
    op.drop_index('device_screenshot_system_captured_idx', table_name='device_screenshot')
    op.create_index(
        'device_screenshot_system_captured_id_idx',
        'device_screenshot',
        ['system_id', 'captured_at', 'id'],
        unique=False,
    )


def downgrade():
    op.drop_index('device_screenshot_system_captured_id_idx', table_name='device_screenshot')
    op.create_index(
        'device_screenshot_system_captured_idx',
        'device_screenshot',
        ['system_id', 'captured_at'],
        unique=False,
    )
    op.drop_column('device_screenshot', 'thumbnail_mime_type')
    op.drop_column('device_screenshot', 'thumbnail_data')
