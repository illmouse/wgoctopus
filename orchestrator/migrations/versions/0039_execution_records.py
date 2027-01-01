"""Preserve the historical execution-record schema and revision identity.

The current candidate has no application consumer for these tables. They and
their SQLite triggers remain because 0040 depends on this revision and existing
test databases may already have applied it; do not rewrite migration history."""

import sqlalchemy as sa
from alembic import op

revision = "0039_execution_records"
down_revision = "0038_handoff_management_user"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "execution_intents",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("payload", sa.JSON(none_as_null=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "execution_attempts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("intent_id", sa.String(36), sa.ForeignKey("execution_intents.id"), nullable=False),
        sa.Column("manager_attempt_id", sa.String(36), sa.ForeignKey("operations.attempt_id"), unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_execution_attempts_intent_id", "execution_attempts", ["intent_id"])
    op.create_table(
        "execution_step_results",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("attempt_id", sa.String(36), sa.ForeignKey("execution_attempts.id"), nullable=False),
        sa.Column("step_key", sa.String(), nullable=False),
        sa.Column("result", sa.JSON(none_as_null=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("attempt_id", "step_key", name="uq_execution_step"),
    )
    for table in ("execution_intents", "execution_attempts", "execution_step_results"):
        for action in ("UPDATE", "DELETE"):
            op.execute(
                f"CREATE TRIGGER {table}_no_{action.lower()} BEFORE {action} ON {table} "
                "BEGIN SELECT RAISE(ABORT, 'execution records are immutable'); END"
            )


    # REPLACE can silently delete a conflicting row without DELETE triggers.
    for table, conflict in (
        ("execution_intents", "id = NEW.id"),
        ("execution_attempts", "id = NEW.id OR manager_attempt_id = NEW.manager_attempt_id"),
        ("execution_step_results", "id = NEW.id OR (attempt_id = NEW.attempt_id AND step_key = NEW.step_key)"),
    ):
        op.execute(
            f"CREATE TRIGGER {table}_no_replace BEFORE INSERT ON {table} "
            f"WHEN EXISTS (SELECT 1 FROM {table} WHERE {conflict}) "
            "BEGIN SELECT RAISE(ABORT, 'execution records are immutable'); END"
        )


    # REPLACE can delete a parent without firing DELETE triggers.
    op.execute(
        "CREATE TRIGGER operations_no_replace_correlated BEFORE INSERT ON operations "
        "WHEN EXISTS (SELECT 1 FROM operations o JOIN execution_attempts a "
        "ON a.manager_attempt_id = o.attempt_id "
        "WHERE o.id = NEW.id OR o.attempt_id = NEW.attempt_id) "
        "BEGIN SELECT RAISE(ABORT, 'correlated operation identity is immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER operations_no_reidentify_correlated BEFORE UPDATE OF id, attempt_id ON operations "
        "WHEN (OLD.id IS NOT NEW.id OR OLD.attempt_id IS NOT NEW.attempt_id) "
        "AND EXISTS (SELECT 1 FROM execution_attempts WHERE manager_attempt_id = OLD.attempt_id) "
        "BEGIN SELECT RAISE(ABORT, 'correlated operation identity is immutable'); END"
    )

    op.execute(
        "CREATE TRIGGER operations_no_update_replace_correlated BEFORE UPDATE OF id, attempt_id ON operations "
        "WHEN EXISTS (SELECT 1 FROM operations o JOIN execution_attempts a "
        "ON a.manager_attempt_id = o.attempt_id "
        "WHERE o.id IS NOT OLD.id AND (o.id = NEW.id OR o.attempt_id = NEW.attempt_id)) "
        "BEGIN SELECT RAISE(ABORT, 'correlated operation identity is immutable'); END"
    )


def downgrade():
    op.execute("DROP TRIGGER operations_no_update_replace_correlated")
    op.execute("DROP TRIGGER operations_no_reidentify_correlated")
    op.execute("DROP TRIGGER operations_no_replace_correlated")
    op.drop_table("execution_step_results")
    op.drop_index("ix_execution_attempts_intent_id", table_name="execution_attempts")
    op.drop_table("execution_attempts")
    op.drop_table("execution_intents")
