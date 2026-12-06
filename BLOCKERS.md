# Blockers and open decisions
| ID | Item | Effect | Resolution / authority |
|---|---|---|---|
| B01 | RESOLVED: remote origin set, main pushed (git credential helper works). `gh` keyring token is invalid (gh api/PR ops unavailable) | gh CLI only | Owner may run `gh auth login`; not needed for git push |
| B02 | Hardware: 8 GB RAM, 690 GB free disk; Ollama v0.40.21 installed at ~/.local/bin/ollama, but `ollama pull` fails inside sandbox proxy (`x509: registry.ollama.ai certificate is not trusted`) | Live Ollama inference/embeddings benchmark blocked in sandbox | Owner runs `ollama serve` & `ollama pull qwen2.5:1.5b && ollama pull all-minilm` outside sandbox proxy, then `node scripts/verify-ollama.mjs` |
| B03 | Free hosted continuous worker/DB/AI capacity not established | Always-on SaaS availability and original SLO not guaranteed | M8 verify provider terms/caps; otherwise local or bounded demo only |
| B04 | External email sender/domain not verified | Public signup/reset email delivery unverified | Mailpit local; hosted demo restricted until sender verified at zero cost |
| B05 | Customer-grade managed KMS, regional compliance, independent security review and staffing not verified at ₹0 | Real sensitive customer launch blocked | Owner obtains suitable no-cost arrangements and legal/security validation; otherwise do not launch |
| B06 | Name/package trademark clearance | Public commercial branding pending | Owner reviews before launch |
| B07 | Exact versions and free provider eligibility unknown in actual accounts | Pinning/provisioning pending | M0 verify, record and fail closed on billing |
| B08 | RESOLVED via local Playwright Chromium (`scripts/browser-e2e.mjs` passed 8/8 steps); host `chrome_devtools` MCP still needs npm cache chown if used | Host MCP only | Optional: `sudo chown -R 501:20 "/Volumes/RitikSSD/DeveloperCaches/npm"` |
| B09 | Google OAuth needs authorised free OAuth credentials | OAuth sign-in not built/verified | Owner supplies client ID/secret via env when desired |
| B10 | MITIGATED in code (`TRUSTED_PROXY=false` default; only trusts x-forwarded-for when `TRUSTED_PROXY=true`) | Hosted demo must enable only behind verified proxy | Set `TRUSTED_PROXY=true` only behind verified reverse proxy |

Block affected task only. Record concrete failing operation, evidence, workaround and next check; remove only when verified. No payment workaround.