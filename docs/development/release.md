# Public release checklist

The `release-check` and `arm64-validation` workflows are manually runnable qualification gates. Neither publishes images, tags, or releases. A maintainer reviews the exact commit, license and upstream notices, security limitations, dependency audits, browser screenshots, registry provenance, jurisdiction wording, and Docker evidence before creating a release outside these workflows. Do not advertise ARM64 support until `arm64-validation` has passed on a real ARM64 runner.

Release artifacts must not contain `.env`, databases, encrypted backups, browser profiles, or real personal information. Screenshots use only synthetic data. Keep the bundled upstream revision and provenance pinned in `backend/engine.py` and `THIRD_PARTY_NOTICES.md`. Update the changelog and security advisories before tagging. Confirm the release does not claim legal compliance, removal effectiveness, or automatic form submission.

The private development repository contains operational history and is **not** a public Git source. Use `scripts/build_release.py` to create the allowlisted source archive and `scripts/prepare_public_repo.py` to initialize or update the curated public repository on top of existing public history; do not mirror or push private history. The archive deliberately excludes private deployment runbooks and historic engineering reports.
