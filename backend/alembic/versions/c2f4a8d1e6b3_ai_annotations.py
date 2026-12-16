"""ai annotations

Revision ID: c2f4a8d1e6b3
Revises: a7a1dba56c1b
Create Date: 2026-12-16 10:00:00.000000

Adds the table that holds AI-generated advice (triage, fix suggestions, diff
narratives). It only ever references scans and findings; it adds no column to
either, so AI assist cannot alter a scanner result even in principle.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = 'c2f4a8d1e6b3'
down_revision: Union[str, None] = 'a7a1dba56c1b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('ai_annotations',
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('org_id', sa.String(), nullable=False),
    sa.Column('scan_id', sa.String(), nullable=False),
    sa.Column('finding_id', sa.String(), nullable=True),
    sa.Column('feature', sa.String(length=32), nullable=False),
    sa.Column('model', sa.String(length=128), nullable=False),
    sa.Column('payload', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('input_tokens', sa.Integer(), nullable=False),
    sa.Column('output_tokens', sa.Integer(), nullable=False),
    sa.Column('created_by_id', sa.String(), nullable=True),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.ForeignKeyConstraint(['created_by_id'], ['users.id'], ),
    sa.ForeignKeyConstraint(['finding_id'], ['findings.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['org_id'], ['organisations.id'], ),
    sa.ForeignKeyConstraint(['scan_id'], ['scans.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_ai_annotations_created_at'), 'ai_annotations', ['created_at'], unique=False)
    op.create_index(op.f('ix_ai_annotations_feature'), 'ai_annotations', ['feature'], unique=False)
    op.create_index(op.f('ix_ai_annotations_finding_id'), 'ai_annotations', ['finding_id'], unique=False)
    op.create_index(op.f('ix_ai_annotations_org_id'), 'ai_annotations', ['org_id'], unique=False)
    op.create_index(op.f('ix_ai_annotations_scan_id'), 'ai_annotations', ['scan_id'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_ai_annotations_scan_id'), table_name='ai_annotations')
    op.drop_index(op.f('ix_ai_annotations_org_id'), table_name='ai_annotations')
    op.drop_index(op.f('ix_ai_annotations_finding_id'), table_name='ai_annotations')
    op.drop_index(op.f('ix_ai_annotations_feature'), table_name='ai_annotations')
    op.drop_index(op.f('ix_ai_annotations_created_at'), table_name='ai_annotations')
    op.drop_table('ai_annotations')
