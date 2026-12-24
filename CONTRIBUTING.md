# Contributing to Sentinel AI

Thank you for contributing! Sentinel AI is licensed under **Apache-2.0**.

## Ground Rules
1. **Zero mandatory paid dependencies:** Contributions must work with free, open-source tools and local PostgreSQL/Ollama without requiring billing or paid APIs.
2. **Security-first:** Every new database table must enable and force PostgreSQL RLS (`core.current_org()`) with explicit grants to `sentinel_app`. Every new Fastify route must declare `config: { access: "<capability>" }`.
3. **Honest claims & testing:** Never fabricate test results, benchmarks, or platform verification status. Label unverified OS collectors clearly.
4. **No secrets or raw telemetry:** Run secret checks before committing and never commit `.env` or `.secrets/` files.

## Local Verification Commands
```bash
pnpm build && pnpm typecheck && pnpm test
python3 -m unittest discover -s agents/sentinel-agent -p "test_*.py"
node apps/desktop/scripts/validate-bridge.test.mjs
MAIL_PROVIDER=mailpit pnpm --filter @sentinel/api test:int
pnpm audit --prod --audit-level=critical
```
