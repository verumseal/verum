// Dashboard login. The owner signs in with the same passkey that approves actions.
// The very first passkey can only be registered with the one-time setup code the server prints
// (and keeps in data/setup.code) while no passkey exists. After that, adding a passkey needs a session.
import { randomBytes, createHash, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { db, DATA } from "./store.ts";

db.exec(`CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, created INTEGER NOT NULL, expires INTEGER NOT NULL);`);

export const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const COOKIE = "verum_session";
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

export const passkeyCount = () => (db.prepare("SELECT count(*) n FROM credentials").get() as any).n as number;

// ---- one-time setup code, only while no passkey exists ----
const SETUP_FILE = join(DATA, "setup.code");
export function setupCode(): string | null {
  if (passkeyCount() > 0) { if (existsSync(SETUP_FILE)) rmSync(SETUP_FILE); return null; }
  if (!existsSync(SETUP_FILE)) writeFileSync(SETUP_FILE, randomBytes(5).toString("hex").toUpperCase(), { mode: 0o600 });
  return readFileSync(SETUP_FILE, "utf8").trim();
}
export function setupCodeOk(given: unknown): boolean {
  const code = setupCode();
  if (!code || typeof given !== "string") return false;
  const a = Buffer.from(given.trim().toUpperCase()), b = Buffer.from(code);
  return a.length === b.length && timingSafeEqual(a, b);
}

// ---- sessions: the cookie holds a random token, the database only its hash ----
export function createSession(): string {
  const token = randomBytes(32).toString("base64url"), now = Date.now();
  db.prepare("DELETE FROM sessions WHERE expires < ?").run(now);
  db.prepare("INSERT INTO sessions(id,created,expires) VALUES(?,?,?)").run(sha(token), now, now + SESSION_TTL_MS);
  return token;
}
export function sessionFrom(req: any): boolean {
  const m = String(req.headers.cookie || "").match(new RegExp(`(?:^|;\\s*)${COOKIE}=([A-Za-z0-9_-]+)`));
  if (!m) return false;
  const row = db.prepare("SELECT expires FROM sessions WHERE id=?").get(sha(m[1])) as any;
  return !!row && row.expires > Date.now();
}
export function endSession(req: any) {
  const m = String(req.headers.cookie || "").match(new RegExp(`(?:^|;\\s*)${COOKIE}=([A-Za-z0-9_-]+)`));
  if (m) db.prepare("DELETE FROM sessions WHERE id=?").run(sha(m[1]));
}
export const sessionCookie = (token: string, secure: boolean) =>
  `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_TTL_MS / 1000}${secure ? "; Secure" : ""}`;
export const clearCookie = (secure: boolean) => `${COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure ? "; Secure" : ""}`;

// ---- small per-client rate limit for the public and login endpoints ----
const hits = new Map<string, number[]>();
export function rateLimited(key: string, max: number, windowMs = 60_000): boolean {
  const now = Date.now(), list = (hits.get(key) || []).filter((t) => now - t < windowMs);
  list.push(now); hits.set(key, list);
  if (hits.size > 5000) hits.clear();
  return list.length > max;
}
