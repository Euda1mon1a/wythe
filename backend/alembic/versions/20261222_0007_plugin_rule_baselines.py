"""Let gate baselines name rules that an installed plugin declares (#174)."""

from __future__ import annotations

from alembic import op
from app.db.schema_upgrades import allow_plugin_rule_baselines, require_builtin_rule_baselines

revision = "20261222_0007"
down_revision = "20261112_0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    allow_plugin_rule_baselines(op.get_bind())


def downgrade() -> None:
    """Refuses, changing nothing, while a baseline names a rule that is not built in."""
    require_builtin_rule_baselines(op.get_bind())
