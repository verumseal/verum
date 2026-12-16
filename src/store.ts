// Local storage: one SQLite file plus two key files, all under VERUM_DATA (default ./data, git-ignored).
import { DatabaseSync } from "node:sqlite";
import { mkdirSync, existsSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { join, resolve } from "node:path";
import { randomBytes, generateKeyPairSync, createPrivateKey, createPublicKey, createCipheriv, createDecipheriv } from "node:crypto";

export const DATA = resolve(process.env.VERUM_DATA || "data");
mkdirSync(DATA, { recursive: true });

export const db = new DatabaseSync(join(DATA, "verum.db"));
db.exec(`
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=5000;
CREATE TABLE IF NOT EXISTS entries(
  seq INTEGER PRIMARY KEY, action_id TEXT UNIQUE NOT NULL, ts INTEGER NOT NULL, kind TEXT NOT NULL,
  session TEXT, body TEXT NOT NULL, entry_hash TEXT NOT NULL, seal_period INTEGER);
CREATE TABLE IF NOT EXISTS blobs(id TEXT PRIMARY KEY, dek TEXT, iv TEXT, tag TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS approvals(
  id TEXT PRIMARY KEY, action_id TEXT NOT NULL, args_hash TEXT NOT NULL, status TEXT NOT NULL,
  created INTEGER NOT NULL, challenge TEXT, challenge_exp INTEGER, decided INTEGER, decision_receipt TEXT);
CREATE TABLE IF NOT EXISTS seals(
  period_start INTEGER PRIMARY KEY, root TEXT NOT NULL, count INTEGER NOT NULL, first_seq INTEGER, last_seq INTEGER,
  sig TEXT NOT NULL, signed TEXT NOT NULL, anchor_tx TEXT, anchor_err TEXT, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS vendors(name TEXT PRIMARY KEY, domains TEXT NOT NULL, bank TEXT, account TEXT);
CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY, ts INTEGER, vendor TEXT, account TEXT, amount INTEGER, invoice TEXT, action_id TEXT);
CREATE TABLE IF NOT EXISTS credentials(id TEXT PRIMARY KEY, public_key TEXT NOT NULL, counter INTEGER NOT NULL, transports TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
`);

export const kvGet = (k: string): string | undefined => (db.prepare("SELECT v FROM kv WHERE k=?").get(k) as any)?.v;
export const kvSet = (k: string, v: string) => db.prepare("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").run(k, v);

function secretFile(name: string, make: () => string): string {
  const p = join(DATA, name);
  if (!existsSync(p)) { writeFileSync(p, make(), { mode: 0o600 }); chmodSync(p, 0o600); }
  return readFileSync(p, "utf8").trim();
}

// Master key wraps one data key per blob. Deleting a blob's data key ("crypto-shredding") makes
// the content unreadable while every hash in the chain stays valid.
const MASTER = Buffer.from(secretFile("master.key", () => randomBytes(32).toString("hex")), "hex");

function gcm(key: Buffer, plain: Buffer) {
  const iv = randomBytes(12), c = createCipheriv("aes-256-gcm", key, iv);
  const data = Buffer.concat([c.update(plain), c.final()]);
  return { iv, tag: c.getAuthTag(), data };
}
function ungcm(key: Buffer, iv: Buffer, tag: Buffer, data: Buffer) {
  const d = createDecipheriv("aes-256-gcm", key, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(data), d.final()]);
}

export function putBlob(id: string, value: unknown) {
  if (db.prepare("SELECT 1 FROM blobs WHERE id=?").get(id)) return id;
  const dek = randomBytes(32);
  const w = gcm(MASTER, dek);
  const e = gcm(dek, Buffer.from(JSON.stringify(value)));
  const wrapped = Buffer.concat([w.iv, w.tag, w.data]).toString("base64");
  db.prepare("INSERT INTO blobs(id,dek,iv,tag,data) VALUES(?,?,?,?,?)").run(id, wrapped, e.iv.toString("base64"), e.tag.toString("base64"), e.data.toString("base64"));
  return id;
}
export function getBlob<T = any>(id: string): T | null {
  const r = db.prepare("SELECT * FROM blobs WHERE id=?").get(id) as any;
  if (!r || !r.dek) return null;
  const w = Buffer.from(r.dek, "base64");
  const dek = ungcm(MASTER, w.subarray(0, 12), w.subarray(12, 28), w.subarray(28));
  return JSON.parse(ungcm(dek, Buffer.from(r.iv, "base64"), Buffer.from(r.tag, "base64"), Buffer.from(r.data, "base64")).toString());
}
export const shredBlob = (id: string) => db.prepare("UPDATE blobs SET dek=NULL, data=NULL WHERE id=?").run(id).changes > 0;

// Sealer key (ed25519). In production keep it in a KMS; here it is a 0600 file.
const SEALER_PEM = secretFile("sealer.key", () =>
  generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }) as string);
export const sealerPrivate = createPrivateKey(SEALER_PEM);
export const sealerPublicRaw = (createPublicKey(sealerPrivate).export({ format: "der", type: "spki" }) as Buffer).subarray(-32);
