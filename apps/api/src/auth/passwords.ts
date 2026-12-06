// Local blocklist (small seed; extend via data file). Min length enforced by Better Auth (15).
const COMMON = new Set([
  "password1234567", "passwordpassword", "123456789012345", "qwertyuiopasdfg", "iloveyouiloveyou",
  "administrator123", "welcomewelcome123", "letmeinletmein123", "changemechangeme",
]);
export function isBlockedPassword(pw: string, email?: string): boolean {
  const l = pw.toLowerCase();
  if (COMMON.has(l)) return true;
  if (/^(.)\1+$/.test(pw)) return true; // single repeated char
  if (email && l.includes(email.split("@")[0]!.toLowerCase()) && email.split("@")[0]!.length >= 4) return true;
  return false;
}
