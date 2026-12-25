# Repository agent guidance

For frontend work, follow [the Tabler frontend workflow](docs/tabler-frontend-workflow.md), the [repo-owned agent policy](docs/frontend-agent-policy.md), and linked authoritative UI guidance. Local `.opencode/` files in this checkout are untracked and are not assumed available on a clean clone. Portable copies and cross-system setup notes are under ignored `.dev/tabler-workflow/`.

For the current progress snapshot, roadmap status, and continuation instructions, start with [the handoff](docs/handoff-2026-12-12.md).

For coordinated releases, follow [the release process](docs/release.md).

Before implementation, investigate the relevant evidence, architecture, and call paths. Compare plausible architectural options and their tradeoffs, then record the selected approach and why.

Create a concrete, independently executable milestone plan before making changes. For each milestone, specify affected paths, interfaces, steps, and acceptance criteria. Update the plan when assumptions change.

Between milestones, run only basic syntax and logic checks; do not rerun full test suites after each edit. Run targeted tests at milestone boundaries and the full suite at the final/integration milestone. Briefly report the evidence and results.

Designated test environments are authorized for necessary tests, including disruptive or destructive scenarios, without additional confirmation, snapshots, backups, or safety substitutes. Keep all activity within the designated test boundaries; do not affect production, other nodes, or VPNs. Production activity requires separate explicit approval.
