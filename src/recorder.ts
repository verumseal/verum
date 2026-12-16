// The receipt chain. Every entry is canonical JSON, hashed, and points at the hash of the entry before it.
import { randomBytes } from "node:crypto";
import { db } from "./store.ts";
import { hashJson } from "./canon.ts";

export const GENESIS = "0".repeat(64);
export const WORKSPACE = process.env.VERUM_WORKSPACE || "default";

export type Kind = "llm_call" | "tool_call" | "approval" | "execution" | "replay";
export type Tier = "routine" | "high" | "critical";

export type Entry = {
  v: 1;
  workspace: string;
  action_id: string;
  seq: number;
  ts: number; // unix ms
  kind: Kind;
  session: string | null;
  prev_hash: string;
  memory_snapshot_id: string | null;
  prompt_hash: string | null;
  model_id: string | null;
  params: Record<string, unknown> | null;
  tool_name: string | null;
  args_hash: string | null; // salted commitment, see canon.commit
  args_ref: string | null; // encrypted blob holding {salt, args}
  result_hash: string | null;
  risk_tier: Tier | null;
  reasons: string[];
  approval: { approval_id: string; decision: "approved" | "rejected"; credential_id: string | null; assertion_hash: string | null } | null;
  links: Record<string, string>;
  enclave_measurement: null; // reserved for a TEE build
};

export type Stored = { entry: Entry; entry_hash: string; seal_period: number | null };

const newId = (ts: number) => "act_" + ts.toString(36) + randomBytes(5).toString("hex");

const blank = {
  memory_snapshot_id: null, prompt_hash: null, model_id: null, params: null, tool_name: null,
  args_hash: null, args_ref: null, result_hash: null, risk_tier: null, reasons: [], approval: null, links: {},
  enclave_measurement: null,
};

export function append(partial: Partial<Entry> & { kind: Kind }): Stored {
  db.exec("BEGIN IMMEDIATE");
  try {
    const last = db.prepare("SELECT seq, entry_hash FROM entries ORDER BY seq DESC LIMIT 1").get() as any;
    const ts = Date.now();
    const entry: Entry = {
      ...blank, ...partial,
      v: 1, workspace: WORKSPACE, action_id: partial.action_id || newId(ts), seq: (last?.seq ?? 0) + 1, ts,
      session: partial.session ?? null, prev_hash: last?.entry_hash ?? GENESIS,
    } as Entry;
    const entry_hash = hashJson(entry);
    db.prepare("INSERT INTO entries(seq,action_id,ts,kind,session,body,entry_hash) VALUES(?,?,?,?,?,?,?)")
      .run(entry.seq, entry.action_id, entry.ts, entry.kind, entry.session, JSON.stringify(entry), entry_hash);
    db.exec("COMMIT");
    return { entry, entry_hash, seal_period: null };
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  }
}

const row = (r: any): Stored | null => (r ? { entry: JSON.parse(r.body), entry_hash: r.entry_hash, seal_period: r.seal_period ?? null } : null);
export const getEntry = (actionId: string) => row(db.prepare("SELECT * FROM entries WHERE action_id=?").get(actionId));
export const getBySeq = (seq: number) => row(db.prepare("SELECT * FROM entries WHERE seq=?").get(seq));

export function listEntries(o: { kind?: string; session?: string; limit?: number; before?: number } = {}): Stored[] {
  const w: string[] = [], a: any[] = [];
  if (o.kind) { w.push("kind=?"); a.push(o.kind); }
  if (o.session) { w.push("session=?"); a.push(o.session); }
  if (o.before) { w.push("seq<?"); a.push(o.before); }
  const sql = `SELECT * FROM entries ${w.length ? "WHERE " + w.join(" AND ") : ""} ORDER BY seq DESC LIMIT ${Math.min(o.limit || 200, 1000)}`;
  return (db.prepare(sql).all(...a) as any[]).map((r) => row(r)!);
}

// Walks the whole chain. Any edit to any stored entry breaks either its own hash or the next link.
export function verifyChain(): { ok: boolean; count: number; broken_at?: number; reason?: string } {
  let prev = GENESIS, n = 0;
  for (const r of db.prepare("SELECT seq, body, entry_hash FROM entries ORDER BY seq").iterate() as any) {
    n++;
    let e: Entry;
    try { e = JSON.parse(r.body); } catch { return { ok: false, count: n, broken_at: r.seq, reason: "entry is not valid JSON" }; }
    if (e.seq !== r.seq) return { ok: false, count: n, broken_at: r.seq, reason: "sequence number was changed" };
    if (hashJson(e) !== r.entry_hash) return { ok: false, count: n, broken_at: r.seq, reason: "entry content does not match its hash" };
    if (e.prev_hash !== prev) return { ok: false, count: n, broken_at: r.seq, reason: "link to the previous entry is broken" };
    prev = r.entry_hash;
  }
  return { ok: true, count: n };
}
