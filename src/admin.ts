// Site admin: a password-protected panel to publish the token CA and links on the landing page.
// Separate from the passkey dashboard: it can only change data/site.json, never approve or pay anything.
//   set the password:  npm run cli -- admin-password   (reads it from stdin, stores only a scrypt hash)
import { randomBytes, scryptSync, timingSafeEqual, createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { isAddress, getAddress } from "viem";
import { DATA } from "./store.ts";
import { readBurn, type Burn } from "./burns.ts";
import { readBuyback } from "./studio.ts";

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
export type Site = { ca: string; ticker: string; launch_url: string; chart_url: string; launch_at: number; burns: Burn[]; updated: number | null };
const EMPTY: Site = { ca: "", ticker: "$VSEAL", launch_url: "", chart_url: "", launch_at: 0, burns: [], updated: null };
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
  if (ticker && !/^\$?[A-Za-z0-9]{1,12}$/.test(ticker)) throw new Error("the ticker is 1-12 letters or digits, e.g. $VSEAL");
  let launch_at = 0;
  if (b?.launch_at) {
    launch_at = typeof b.launch_at === "number" ? b.launch_at : Date.parse(String(b.launch_at));
    if (!(launch_at > 0)) throw new Error("the launch time is not a date and time");
  }
  const prev = getSite();
  const newCa = ca ? getAddress(ca) : "";
  const site: Site = { ca: newCa, ticker: ticker ? (ticker.startsWith("$") ? ticker : "$" + ticker).toUpperCase() : EMPTY.ticker,
    launch_url: httpsUrl(b?.launch_url, "the launch link"), chart_url: httpsUrl(b?.chart_url, "the chart link"), launch_at,
    // burns belong to one token: a new CA starts a clean list
    burns: newCa && newCa === prev.ca ? prev.burns : [], updated: Date.now() };
  writeFileSync(SITE_FILE, JSON.stringify(site, null, 2));
  return site;
}

/** Log a dev burn after checking it on chain. */
export async function addBurn(tx: unknown): Promise<Site> {
  const site = getSite();
  const t = String(tx || "").trim().toLowerCase();
  if (site.burns.some((x) => x.tx === t)) throw new Error("This burn is already logged.");
  const burn: Burn = { ...(await readBurn(site.ca, t)), kind: "dev" };
  const next: Site = { ...getSite(), updated: Date.now() };
  next.burns = [...next.burns.filter((x) => x.tx !== burn.tx), burn].sort((a, b) => a.at - b.at);
  writeFileSync(SITE_FILE, JSON.stringify(next, null, 2));
  return next;
}
/** Log a buyback & burn made from the studio, after checking it on chain. */
export async function addBuyback(tx: unknown): Promise<Burn> {
  const site = getSite();
  const t = String(tx || "").trim().toLowerCase();
  if (site.burns.some((x) => x.tx === t)) throw new Error("This buyback is already logged.");
  const burn = await readBuyback(site.ca, t);
  const next: Site = { ...getSite(), updated: Date.now() };
  next.burns = [...next.burns.filter((x) => x.tx !== burn.tx), burn].sort((a, b) => a.at - b.at);
  writeFileSync(SITE_FILE, JSON.stringify(next, null, 2));
  return burn;
}
export function removeBurn(tx: unknown): Site {
  const t = String(tx || "").trim().toLowerCase();
  const next: Site = { ...getSite(), updated: Date.now() };
  next.burns = next.burns.filter((x) => x.tx !== t);
  writeFileSync(SITE_FILE, JSON.stringify(next, null, 2));
  return next;
}
export const burnedTotal = (s: Site) => s.burns.reduce((a, b) => a + Number(b.amount), 0);
