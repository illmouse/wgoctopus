"""Merge instance-specific requests and revision quarantine histories."""

revision = "0041_merge_request_quarantine"
down_revision = ("0039_request_instance", "0040_revision_quarantine")
branch_labels = None
depends_on = None

def upgrade():
    pass

def downgrade():
    pass
