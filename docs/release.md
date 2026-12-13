# Release process

The orchestrator, bot and agent share one SemVer release. Tags are `vX.Y.Z` or a SemVer prerelease such as `v0.2.0-rc.1`. Build metadata is not accepted because container tags cannot represent `+`. Stable releases use `latest`; prereleases never do. A stable changelog section must include all changes since the previous stable release, including changes in any prereleases.

## Prepare

1. Update both `bot/pyproject.toml` and `orchestrator/pyproject.toml` to the release's `X.Y.Z` base version. The agent version is embedded from the tag at image build time.
2. Add a dated `## [X.Y.Z] - YYYY-MM-DD` (or `## [X.Y.Z-rc.1] - YYYY-MM-DD`) section in `CHANGELOG.md`, using Keep a Changelog categories and complete user-facing notes. Check upgrade and breaking-change notes.
3. Run `python3 scripts/release.py validate vX.Y.Z` and `python3 -m unittest discover -s scripts/tests -v`, plus the component CI tests. Review the full notes and changes.
4. Check the upstream and remote state, then make an explicit release commit containing version and changelog changes. Obtain explicit approval before pushing the commit and annotated tag. The tag must point to the release commit.

## Publication

Push the specific annotated tag only after approval. `.github/workflows/release.yml` validates the version, tests all components, builds and publishes all three `ghcr.io/illmouse/wgoctopus-*:<tag>` images, and creates a GitHub release only after every build succeeds. It extracts release notes from the tagged changelog and attaches `release-manifest.json`, which maps each component to an immutable `image@sha256:...` and records the source commit. Promote those digests through the separate GitOps process. Stable releases also move the three `latest` tags; prereleases do not. Publication runs are serialized, but GitHub concurrency retains only one pending run: a newer queued run can cancel the previous pending run. Push only one release tag at a time and wait for its terminal result before pushing another. If a pending run is cancelled, inspect registry/release state and rerun that tag before proceeding. Validation rejects an existing release and rejects a stable version that is not newer than every published stable release; API errors stop publication.

The existing branch/PR image workflows continue independently. The release workflow is GitHub Actions-specific: the current Git remote is Gitea, so GitHub repository mirroring/tag delivery and GHCR package permissions must be established before relying on it. `GITHUB_TOKEN` must be allowed to write the `illmouse` packages and create releases. No deployment is performed by this workflow.

## Failure recovery

Image publication and `latest` updates are not atomic across registries or components. A failed run can leave version or latest tags partially updated; do not promote them. Inspect the failed job and registry, then rerun the same workflow after correcting transient infrastructure/permissions. A successful existing release is never overwritten; use a new version for subsequent changes. If source changes are necessary, create a new release commit and version/tag rather than moving an existing tag. Compare the attached digests before GitOps promotion.

## 0.1.1 schema upgrade and rollback

Migration `0031_client_parameters` adds client defaults and peer overrides.
Back up the database before upgrading. Downgrading drops these columns and
loses their data; rolling back to 0.1.0 requires restoring a compatible
pre-upgrade database backup, or accepting that loss. Previously imported
instances must be reimported to recover legacy values. wg-easy migration is
IPv4-only; inspect its warnings before cutover.
