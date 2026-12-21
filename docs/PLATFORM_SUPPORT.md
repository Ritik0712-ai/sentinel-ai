# Sentinel AI 3.0 — Platform Support Matrix & Open-Source License Proposal

## Verified vs Unverified Operating Systems

| Platform | Architecture | Installer | Native Agent Collectors | Verification Status |
|---|---|---|---|---|
| **macOS** | Apple Silicon (`arm64`) — tested on MacBook Air M2 (`Mac14,2`, 8 GB RAM, macOS 27.0.1, Python 3.14.6) | `scripts/install-local.sh` | `collectors/macos.py` (ports, processes, Firewall/FileVault/Gatekeeper, Homebrew inventory, FIM) | **Verified locally** (`test_agent.py` 4/4 pass; full cycle 5.77s, 26.9 MB peak RSS, non-root, zero third-party Python deps required) |
| **macOS** | Intel (`x86_64`) | `scripts/install-local.sh` | `collectors/macos.py` | Compatible by design — **not independently tested on Intel hardware** |
| **Linux (Ubuntu)** | `x86_64` / `arm64` | `scripts/install-local.sh` | `collectors/linux.py` (`ss`, `ps`, `ufw`/`dpkg`, FIM) | Implemented — **requires independent verification on a real Ubuntu host** |
| **Windows 11** | `x86_64` / `arm64` | `scripts/install-local.ps1` | `collectors/windows.py` | Documented scaffold (`platform_verified: False`) — **requires independent verification on Windows 11** |

## Honest Capability Boundaries
- Sentinel AI 3.0 is an application- and endpoint-security monitoring, detection, vulnerability management, and AI-assisted investigation platform.
- It does **not** claim enterprise-grade antivirus, kernel-level real-time process blocking, or complete malware protection.
- Periodic process snapshots are explicitly labeled `periodic_snapshot` and cannot observe ultra-short-lived processes between polling intervals.

## Proposed Open-Source License (Pending Owner Approval)
No `LICENSE` file has been created automatically. For a local-first, security-focused open-source platform, we recommend **Apache License 2.0** (explicit patent grant + permissive commercial and self-hosted adoption) or **MIT License** (minimal permissive terms). Once approved by the repository owner, add the chosen `LICENSE` file at the repository root.
