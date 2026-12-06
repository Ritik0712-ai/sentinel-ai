import { describe, it, expect } from "vitest";
import { loadEnv } from "./index.js";
describe("loadEnv", () => {
  it("rejects missing DATABASE_URL without leaking values", () => {
    expect(() => loadEnv({})).toThrow(/DATABASE_URL/);
  });
  it("applies defaults", () => {
    const e = loadEnv({ DATABASE_URL: "postgres://u:p@h/db", AUTH_SECRET: "x".repeat(32) });
    expect(e.API_PORT).toBe(4000);
  });
});
