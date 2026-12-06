# Blockers and open decisions
| ID | Item | Effect | Resolution / authority |
|---|---|---|---|
| B01 | RESOLVED: remote origin set, main pushed (git credential helper works). `gh` keyring token is invalid (gh api/PR ops unavailable) | gh CLI only | Owner may run `gh auth login`; not needed for git push |
| B02 | Hardware: 8 GB RAM, 690 GB free disk; Ollama NOT installed (M4 must benchmark a small licensed model, ≤3B-class) | Model and throughput selection pending | M0 benchmark; choose smaller licensed model if needed |
| B03 | Free hosted continuous worker/DB/AI capacity not established | Always-on SaaS availability and original SLO not guaranteed | M8 verify provider terms/caps; otherwise local or bounded demo only |
| B04 | External email sender/domain not verified | Public signup/reset email delivery unverified | Mailpit local; hosted demo restricted until sender verified at zero cost |
| B05 | Customer-grade managed KMS, regional compliance, independent security review and staffing not verified at ₹0 | Real sensitive customer launch blocked | Owner obtains suitable no-cost arrangements and legal/security validation; otherwise do not launch |
| B06 | Name/package trademark clearance | Public commercial branding pending | Owner reviews before launch |
| B07 | Exact versions and free provider eligibility unknown in actual accounts | Pinning/provisioning pending | M0 verify, record and fail closed on billing |

Block affected task only. Record concrete failing operation, evidence, workaround and next check; remove only when verified. No payment workaround.
