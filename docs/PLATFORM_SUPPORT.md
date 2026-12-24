# Sentinel AI — Cross-Platform Support & Capability Matrix

## Operating System Verification Status

| Platform | Architecture | Installer | Verification Status |
|---|---|---|---|
| **macOS** | Apple Silicon (`arm64`) — tested on MacBook Air M2 (`Mac14,2`, 8 GB RAM, macOS 27.0.1) | `scripts/install-local.sh` | **Verified locally** (M2 live telemetry, `test_agent.py`, M2 benchmark: `155–169ms` steady-state, `29.31 MB` peak RSS, `SIGTERM` `616ms`) |
| **macOS** | Intel (`x86_64`) | `scripts/install-local.sh` | Compatible by design — **Unverified on native Intel hardware** |
| **Ubuntu Linux** | `x86_64` / `arm64` | `scripts/install-local.sh` | Code-complete & unit-tested — **Unverified on native Ubuntu host (`B13`)** |
| **Windows 11** | `x86_64` / `arm64` | `scripts/install-local.ps1` | Scaffold & unit-tested (`platform_verified: False`) — **Unverified on native Windows 11 host (`B13`)** |

## 10-Capability Cross-Platform Matrix

| # | Capability | macOS Apple Silicon | macOS Intel | Ubuntu Linux (`B13`) | Windows 11 (`B13`) |
|---|---|---|---|---|---|
| 1 | **Port collection** | Verified (`lsof` non-root; root sockets need elevation) | Unverified | Implemented (`ss -tulnH`, PIDs need elevation) | Implemented (`psutil.net_connections`, unverified) |
| 2 | **Network connections** | Verified (ESTABLISHED TCP snapshot) | Unverified | Implemented (`ss -tunpH`, unverified) | Implemented (`psutil`, unverified) |
| 3 | **Process monitoring** | Verified (`periodic_snapshot`, no raw cmdlines) | Unverified | Implemented (`ps`, periodic snapshot only) | Implemented (`psutil`, periodic snapshot only) |
| 4 | **Software inventory** | Verified (Homebrew packages) | Unverified | Implemented (`dpkg-query`) | Degraded (`[]` pending native verification) |
| 5 | **File integrity (FIM)** | Verified (SHA-256 authorized paths) | Unverified | Shared cross-platform FIM module | Shared cross-platform FIM module |
| 6 | **Security configuration** | Verified (FileVault/Gatekeeper; firewall read may need elevation) | Unverified | Implemented (`ufw status`, may need elevation) | Degraded (Defender/BitLocker pending verification) |
| 7 | **Authentication events** | Optional adapter schema (`native_auth` M4.2; no root `log stream` enabled by default) | Unverified | Schema-supported (`native_auth`) | Schema-supported (`sysmon` / Event Log) |
| 8 | **Background operation** | Opt-in `launchd` LaunchAgent template (`user_login_session`; NOT auto-installed) | Unverified | Opt-in `systemd --user` template | Opt-in `LogonTrigger` Task XML template |
| 9 | **Desktop notifications** | Verified (`osascript` unit-tested, quiet hours + cooldown) | Unverified | `notify-send` template | PowerShell toast template |
| 10 | **Install / uninstall** | Verified (`scripts/install-local.sh`, clean `uninstall`) | Unverified | Shared shell installer (unverified on Ubuntu) | `scripts/install-local.ps1` (unverified on Windows) |

## Background Monitoring Scope (Login Session vs Pre-Login)
- Opt-in OS background services (`service-install --authorize`) run strictly as **logged-in user session services** (`NoNewPrivileges=true` / `LeastPrivilege`).
- **Pre-login / boot-time system daemons are NOT installed** and root/administrator privileges are never required by default.

## Honest Limitations & License
- Never claim Ubuntu Linux, Windows 11, or macOS Intel are verified based on mocks or static review alone (`B13`).
- Sentinel AI is **not** an antivirus product, kernel-level EDR, or real-time process blocker.
- Licensed under **Apache-2.0** (see [LICENSE](../LICENSE)).
