# Sentinel AI 3.0 — Local-First Privacy Guarantees

1. **Local by default:** Local installations bind the web dashboard (`127.0.0.1:3000`), API (`127.0.0.1:4000`), and PostgreSQL database (`127.0.0.1:54329`) exclusively to loopback. No telemetry leaves your machine unless you explicitly point the agent at a remote HTTPS server you control or trigger an online OSV advisory lookup.
2. **Strict non-collection policy:** The endpoint agent and ingestion schema explicitly prohibit collecting:
   - Passwords, API tokens, cookies, or private keys
   - Unsanitized process command lines or environment variables
   - Private file contents (FIM computes SHA-256 hashes locally and never uploads file contents)
   - Keystrokes or browser histories
3. **Authorized-path FIM only:** File Integrity Monitoring does not recursively scan home or personal directories by default; only explicitly added directories are hashed (`followlinks=False`, max 500 files/dir, max 50 MB/file).
4. **Minimal external metadata:** Optional OSV vulnerability checks transmit only installed package names and version strings to `https://api.osv.dev/v1/querybatch` — never hostnames, usernames, IP addresses, or file paths.
