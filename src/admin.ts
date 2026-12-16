// Site admin: a password-protected panel to publish the token CA and links on the landing page.
// Separate from the passkey dashboard: it can only change data/site.json, never approve or pay anything.
//   set the password:  npm run cli -- admin-password   (reads it from stdin, stores only a scrypt hash)
import { randomBytes, scryptSync, timingSafeEqual, createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { isAddress, getAddress } from "viem";
import { DATA } from "./store.ts";

const PASS_FILE = join(DATA, "admin.json"), SITE_FILE = join(DATA, "site.json");
const COOKIE = "verum_admin", TTL_MS = 8 * 3600_000;
const sessions = new Map<string, number>(); // sha256(token) -> expiry; in memory, so a restart signs admins out
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

export function setAdminPassword(pw: string) {
  if (!pw || pw.length < 4) throw new Error("the admin password needs at least 4 characters");
  const salt = randomBytes(16).toString("hex");
  writeFileSync(PASS_FILE, JSON.stringify({ salt, hash: scryptSync(pw, salt, 32).toString("hex") }), { mode: 0o600 });
}
export const adminEnabled = () => existsSync(PASS_FILE);
export function adminPasswordOk(pw: unknown): boolean {
  if (typeof pw !== "string" || !adminEnabled()) return false;
  const { salt, hash } = JSON.parse(readFileSync(PASS_FILE, "utf8"));
  return timingSafeEqual(scryptSync(pw, salt, 32), Buffer.from(hash, "hex"));
}

export function createAdminSession(): string {
  const t = randomBytes(32).toString("base64url"), now = Date.now();
  for (const [k, exp] of sessions) if (exp < now) sessions.delete(k);
  sessions.set(sha(t), now + TTL_MS);
  return t;
}
const tokenOf = (req: any) => String(req.headers.cookie || "").match(new RegExp(`(?:^|;\\s*)${COOKIE}=([A-Za-z0-9_-]+)`))?.[1];
export function adminFrom(req: any): boolean {
  const t = tokenOf(req);
  return !!t && (sessions.get(sha(t)) || 0) > Date.now();
}
export function endAdminSession(req: any) { const t = tokenOf(req); if (t) sessions.delete(sha(t)); }
export const adminCookie = (t: string, secure: boolean) => `${COOKIE}=${t}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${TTL_MS / 1000}${secure ? "; Secure" : ""}`;
export const clearAdminCookie = (secure: boolean) => `${COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure ? "; Secure" : ""}`;

// ---- what the landing page shows ----
export type Site = { ca: string; ticker: string; launch_url: string; chart_url: string; updated: number | null };
const EMPTY: Site = { ca: "", ticker: "$VERUM", launch_url: "", chart_url: "", updated: null };
export const getSite = (): Site => (existsSync(SITE_FILE) ? { ...EMPTY, ...JSON.parse(readFileSync(SITE_FILE, "utf8")) } : { ...EMPTY });

const httpsUrl = (v: unknown, name: string) => {
  const s = String(v ?? "").trim();
  if (s && !/^https:\/\/[^\s"'<>]+$/.test(s)) throw new Error(`${name} must be an https:// link`);
  return s.slice(0, 300);
};
export function saveSite(b: any): Site {
  const ca = String(b?.ca ?? "").trim();
  if (ca && !isAddress(ca)) throw new Error("the CA must be a 0x contract address (42 characters)");
  const ticker = String(b?.ticker ?? "").trim();
  if (ticker && !/^\$?[A-Za-z0-9]{1,12}$/.test(ticker)) throw new Error("the ticker is 1-12 letters or digits, e.g. $VERUM");
  const site: Site = { ca: ca ? getAddress(ca) : "", ticker: ticker ? (ticker.startsWith("$") ? ticker : "$" + ticker).toUpperCase() : EMPTY.ticker,
    launch_url: httpsUrl(b?.launch_url, "the launch link"), chart_url: httpsUrl(b?.chart_url, "the chart link"), updated: Date.now() };
  writeFileSync(SITE_FILE, JSON.stringify(site, null, 2));
  return site;
}
