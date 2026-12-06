export type Role = "owner" | "admin" | "security_manager" | "analyst" | "developer" | "auditor" | "viewer";
export const ROLES: Role[] = ["owner", "admin", "security_manager", "analyst", "developer", "auditor", "viewer"];
const O: Role = "owner", A: Role = "admin", S: Role = "security_manager", N: Role = "analyst", D: Role = "developer", U: Role = "auditor", V: Role = "viewer";

/** Capability -> allowed human roles (docs/PERMISSIONS.md). Unlisted => denied. */
export const CAPABILITIES = {
  "organisation.read": [O, A, S, N, D, U, V],
  "organisation.manage": [O, A],
  "organisation.transfer": [O],
  "organisation.delete": [O],
  "membership.manage": [O, A],
  "application.read": [O, A, S, N, D, U, V],
  "application.manage": [O, A, S, D],
  "credential.manage": [O, A, S, D],
  "event.read": [O, A, S, N, D, U],
  "incident.read": [O, A, S, N, D, U],
  "incident.manage": [O, A, S, N],
  "investigation.run": [O, A, S, N, D],
  "investigation.read": [O, A, S, N, D, U],
  "rule.manage": [O, S],
  "policy.manage": [O, S],
  "knowledge.manage": [O, S],
  "response.propose": [O, A, S, N],
  "response.approve": [O, S],
  "audit.read": [O, A, S, U],
  "report.export": [O, A, S, N, U],
  "usage.read": [O, A, S],
} as const satisfies Record<string, readonly Role[]>;
export type Capability = keyof typeof CAPABILITIES;

/** Roles whose privileged capabilities require enrolled TOTP (AUTHENTICATION.md). */
const MFA_ROLES: ReadonlySet<Role> = new Set([O, A, S]);
/** Capabilities exempt from MFA so a user can still see the workspace and enrol. */
const MFA_EXEMPT: ReadonlySet<Capability> = new Set(["organisation.read"]);

export interface Principal { userId: string; orgId: string; role: Role; mfaEnabled: boolean }
export type Decision = { ok: true } | { ok: false; status: 403; code: "forbidden" | "mfa_required" };

export function can(p: Principal, cap: Capability): Decision {
  if (!(CAPABILITIES[cap] as readonly Role[]).includes(p.role)) return { ok: false, status: 403, code: "forbidden" };
  if (MFA_ROLES.has(p.role) && !p.mfaEnabled && !MFA_EXEMPT.has(cap)) return { ok: false, status: 403, code: "mfa_required" };
  return { ok: true };
}

/** Roles an actor may assign/modify. Owner role only via ownership transfer. */
export function assignableRoles(actor: Role): Role[] {
  if (actor === "owner") return ["admin", "security_manager", "analyst", "developer", "auditor", "viewer"];
  if (actor === "admin") return ["security_manager", "analyst", "developer", "auditor", "viewer"];
  return [];
}
/** Can actor modify/remove a member currently holding `target`? */
export function canModifyMember(actor: Role, target: Role): boolean {
  if (actor === "owner") return true; // trigger protects last owner
  if (actor === "admin") return target !== "owner" && target !== "admin";
  return false;
}
