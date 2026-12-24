# Sentinel AI 3.0 — Platform Support Matrix & Open-Source License Proposal

## Verified vs Unverified Operating Systems

| Platform | Architecture | Installer | Native Agent Collectors | Verification Status |
|---|---|---|---|---|
| **macOS** | Apple Silicon (`arm64`) — tested on MacBook Air M2 (`Mac14,2`, 8 GB RAM, macOS 27.0.1, Python 3.14.6) | `scripts/install-local.sh` | `collectors/macos.py`, `notify.py`, `service_manager.py` (ports, TCP conns, processes, Firewall/FileVault/Gatekeeper, Homebrew inventory, FIM, local notifications, opt-in `launchd` LaunchAgent) | **Verified locally** (v3.2.0: `test_agent.py` **9/9 pass in 2.79s**; M2 benchmark: `155–169ms` steady-state, `0.028%` est. CPU at 60s, `29.31 MB` peak RSS, `1.02 KB` disk / 6 cycles, offline buffer `10` -> flush `15`, `SIGTERM` `616ms`; persistent `launchd` login activation NOT auto-installed) |
| **macOS** | Intel (`x86_64`) | `scripts/install-local.sh` | `collectors/macos.py` | Compatible by design — **not independently tested on Intel hardware** |
| **Linux (Ubuntu)** | `x86_64` / `arm64` | `scripts/install-local.sh` | `collectors/linux.py` (`ss`, `ps`, `ufw`/`dpkg`, FIM, `systemd --user` template) | Implemented — **requires independent verification on a real Ubuntu host** |
| **Windows 11** | `x86_64` / `arm64` | `scripts/install-local.ps1` | `collectors/windows.py` (per-user `LogonTrigger` Task XML template) | Documented scaffold (`platform_verified: False`) — **requires independent verification on Windows 11** |

## Background Monitoring Scope (Login Session vs Pre-Login)
- Sentinel AI's opt-in OS background service (`service-install --authorize`) installs a **logged-in user session service only**:
  - macOS: `~/Library/LaunchAgents/ai.sentinel.agent.plist` (`KeepAlive.SuccessfulExit=false`, `ThrottleInterval=30`, `Nice=10`)
  - Linux: `~/.config/systemd/user/sentinel-agent.service` (`Restart=on-failure`, `RestartSec=30s`, `NoNewPrivileges=true`)
  - Windows: per-user `LogonTrigger` Task XML (`LeastPrivilege`, `RestartOnFailure`)
- **Pre-login / boot-time system daemons are NOT installed** and never require root/administrator privileges by default.
- Continuous multi-hour battery drain testing remains pending; short burst measurements on MacBook Air M2 recorded `0.102s` CPU across 6 real cycles (`0.028%` estimated at 60s interval).

## Honest Capability Boundaries
- Sentinel AI 3.0 is an application- and endpoint-security monitoring, detection, vulnerability management, and AI-assisted investigation platform.
- It does **not** claim enterprise-grade antivirus, kernel-level real-time process blocking, or complete malware protection.
- Periodic process snapshots are explicitly labeled `periodic_snapshot` and cannot observe ultra-short-lived processes between polling intervals.

## Open-Source License
Sentinel AI is licensed under the **Apache License 2.0** (see [LICENSE](../LICENSE)).
