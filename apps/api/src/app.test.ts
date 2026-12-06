import { describe, it, expect } from "vitest";
import { buildApp } from "./app.js";
describe("health", () => {
  it("healthz ok", async () => {
    const r = await buildApp({ dbPing: async () => true }).inject("/healthz");
    expect(r.statusCode).toBe(200);
  });
  it("readyz 503 when DB down (no false ready)", async () => {
    const r = await buildApp({ dbPing: async () => false }).inject("/readyz");
    expect(r.statusCode).toBe(503);
  });
});
