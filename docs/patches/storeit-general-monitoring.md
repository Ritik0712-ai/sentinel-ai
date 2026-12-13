# Reviewable Upgrade Patch — StoreIt (Java / Spring Boot)

> **Important:** This is a **reviewable patch guide only**. The external StoreIt repository and deployment have **not** been modified. Apply only after explicit owner review.

## What Changes
1. **Removes mandatory `SENTINEL_TEST_EMAIL`** so StoreIt monitors all users across authentication, authorisation, and metadata-only DLP file operations without pre-registering users in Sentinel AI.
2. **Adds keyed `HmacSHA256` actor pseudonymisation** (`SENTINEL_ACTOR_HMAC_KEY` + `SENTINEL_APP_NAMESPACE=storeit`).
3. **Adds `SentinelSecurityFilter` (`OncePerRequestFilter`)** capturing `401`, `403`, `429`, `5xx`, and `/admin` probing asynchronously on a bounded thread pool.
4. **Adds metadata-only DLP hooks** for `resource.downloaded`, `resource.bulk_export`, `resource.public_shared`, and `resource.deleted` (never transmitting private file bytes, signed download URLs, or auth tokens).

## 1. Environment Variables
```dotenv
SENTINEL_INGEST_URL=https://sentinel-ai-api-13do.onrender.com/api/v1/ingest/events
SENTINEL_INGEST_KEY=<existing_storeit_snt_live_key>
SENTINEL_MODE=STAGING
SENTINEL_APP_NAMESPACE=storeit
SENTINEL_ACTOR_HMAC_KEY=<generate_with_openssl_rand_hex_32>
# Optional ONLY in TEST mode:
# SENTINEL_TEST_ALLOWLIST=synthetic1@example.test,synthetic2@example.test
```

## 2. HTTP Filter (`SentinelSecurityFilter.java`)
```java
@Component
public class SentinelSecurityFilter extends OncePerRequestFilter {
  private final SentinelTelemetryService sentinel;

  public SentinelSecurityFilter(SentinelTelemetryService sentinel) {
    this.sentinel = sentinel;
  }

  @Override
  protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
      throws ServletException, IOException {
    try {
      chain.doFilter(req, res);
    } finally {
      int code = res.getStatus();
      String path = req.getRequestURI();
      boolean isAdmin = path.startsWith("/admin") || path.startsWith("/api/admin");
      if (code == 401 || code == 403 || code == 429 || code >= 500) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String rawActor = (auth != null && auth.isAuthenticated() && !"anonymousUser".equals(auth.getName()))
            ? auth.getName() : null;
        String type = code == 429 ? "api.rate_limit_exceeded"
            : code >= 500 ? "api.error_spike"
            : isAdmin ? "api.restricted_endpoint_access"
            : code == 403 ? "authorization.denied" : "authentication.failure";
        sentinel.emit(type, "failure", rawActor, "http_endpoint", path,
            Map.of("method", req.getMethod(), "status_code", code, "admin_route", isAdmin));
      }
    }
  }
}
```

## 3. Metadata-Only File & Sharing DLP Hooks
Call `sentinel.emit(...)` inside `FileController` / `ShareService` using **only metadata**:
- **Download:** `sentinel.emit("resource.downloaded", "success", userId, "file", file.getId(), Map.of("classification", file.getSensitivity(), "bytes", file.getSizeBytes()))`
- **Public Share:** `sentinel.emit("resource.public_shared", "success", userId, "file", file.getId(), Map.of("classification", file.getSensitivity(), "visibility", "public_link"))`
- **Delete:** `sentinel.emit("resource.deleted", "success", userId, "file", file.getId(), Map.of("classification", file.getSensitivity(), "item_count", 1))`
- **Bulk Export:** `sentinel.emit("resource.bulk_export", "success", userId, "folder", folderId, Map.of("file_count", count, "bytes", totalBytes))`
