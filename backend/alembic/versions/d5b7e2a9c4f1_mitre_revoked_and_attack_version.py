"""mitre techniques: revoked flag, replacement id, ATT&CK version

Revision ID: d5b7e2a9c4f1
Revises: c2f4a8d1e6b3
Create Date: 2026-12-19 12:00:00.000000

The sync now keeps revoked techniques (flagged, with the ID that replaced
them) instead of dropping them, and records which ATT&CK release each row came
from. Existing rows are current techniques, so is_revoked backfills to false.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'd5b7e2a9c4f1'
down_revision: Union[str, None] = 'c2f4a8d1e6b3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Added with a server default so existing rows get a value, which is then
    # dropped to match the model (the application supplies the default).
    op.add_column('mitre_techniques',
                  sa.Column('is_revoked', sa.Boolean(), nullable=False, server_default=sa.false()))
    op.alter_column('mitre_techniques', 'is_revoked', server_default=None)
    op.add_column('mitre_techniques', sa.Column('revoked_by', sa.String(length=16), nullable=True))
    op.add_column('mitre_techniques', sa.Column('attack_version', sa.String(length=16), nullable=True))


def downgrade() -> None:
    op.drop_column('mitre_techniques', 'attack_version')
    op.drop_column('mitre_techniques', 'revoked_by')
    op.drop_column('mitre_techniques', 'is_revoked')
