# Changelog

## Unreleased — Sentinel AI 3.3 to 4.3 (`feat/sentinel-3.3-to-4.3`)
- **M3.3 Security Doctor:** Deterministic scored host checks (`pass`/`fail`/`unknown`/`inaccessible`/`unsupported`/`stale`), coverage tracking, recurrence detection, justified dismissals, and Guided Remediation Centre (`/app/[orgId]/doctor`).
- **M3.4 Desktop App (Tauri v2):** Scaffolded `apps/desktop/` with allowlisted Python agent IPC bridge (no shell plugin), strict CSP, OS keyring token storage, and Mode A (Hosted) / Mode B (Local) disclosures (`B15` documents missing Rust/signing).
- **M3.5 Supply Chain & GitHub Security:** Lockfile SBOM extractor (`package-lock.json`, `pnpm-lock.yaml`, `requirements.txt`, `go.mod`, `pom.xml`), historical scan diffs, SHA-pinned least-privilege CI workflow, and approval-gated remediation PR proposals (auto-merge disabled).
- **M3.6 Cross-Platform Compatibility:** Added Linux/Windows `collect_active_connections`, unit tests for degraded modes, and 10-capability matrix (`B13`).
- **M3.7 Product Hardening:** Fixed `B17` credential revocation `COMMIT`-before-`204` ordering; added `SECURITY.md`, `PRIVACY.md`, `CONTRIBUTING.md`, `docs/THREAT_MODEL.md`, and deterministic release manifest builder.

## 3.2.0 & PDF Redesign (`main` @ `6f83457`)
- Merged Milestone 3.2 persistent endpoint monitoring (opt-in user-session `launchd`/`systemd --user`/Windows templates, local notifications, credential rotation, M2 profiling).
- Merged executive, project, endpoint, and incident vector PDF report redesign (`pdfkit`).

## 3.1.0 (`main` @ `839b978`)
- UI/UX design-system refinement, `AppShell` workspace metadata hydration, and 4-path Guided Onboarding checklist.
