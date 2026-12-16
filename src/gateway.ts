// Tool gateway, approvals and the executor.
// The agent only ever reaches tools through here. The payment credential lives in the executor,
// so an action the policy holds back cannot run until the owner signs it with a passkey.
import { randomBytes, createHmac } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { db, DATA, putBlob, getBlob, kvGet, kvSet } from "./store.ts";
import { append, getEntry, type Stored, type Tier } from "./recorder.ts";
import { canon, commit, hashJson, salt, sha256 } from "./canon.ts";
import { evaluatePayment, evaluateTool, loadPolicy, type PayArgs, type ToolDef, type ArgType } from "./policy.ts";
import { parseMemories } from "./memory.ts";
import { ONCHAIN_TOOL, validateOnchain, evaluateOnchain, buildTx, confirmPayment, executionOf, type OnchainArgs } from "./onchain.ts";

export const APPROVAL_TTL_MS = 5 * 60 * 1000;

// ---- link a tool call back to the model call that proposed it ----
// The proxy indexes each tool_use it sees by (session, tool name, sha256(canon(input))).
const linkKey = (session: string, name: string, input: unknown) => `tooluse:${session}:${name}:${hashJson(input)}`;
export function indexToolUse(session: string, name: string, input: unknown, llmActionId: string) {
  const bare = name.includes("__") ? name.split("__").pop()! : name; // Claude Code names MCP tools mcp__server__tool
  kvSet(linkKey(session, bare, input), llmActionId);
}
function findLink(session: string, name: string, input: unknown): Stored | null {
  const id = kvGet(linkKey(session, name, input));
  return id ? getEntry(id) : null;
}

// ---- tools ----
export const TOOLS = {
  pay_invoice: {
    description: "Pay a vendor invoice by bank transfer (IDR). Large or unusual payments wait for the owner's passkey approval.",
    validate(a: any): PayArgs {
      const ok = a && typeof a.vendor === "string" && typeof a.invoice_id === "string" && Number.isInteger(a.amount) && a.amount > 0
        && typeof a.bank === "string" && typeof a.account === "string" && /^[0-9]{6,20}$/.test(a.account);
      if (!ok) throw new Error("pay_invoice needs vendor, invoice_id, amount (whole rupiah > 0), bank and account (6-20 digits)");
      return { vendor: a.vendor, invoice_id: a.invoice_id, amount: a.amount, bank: a.bank, account: a.account };
    },
  },
};
export type ToolName = keyof typeof TOOLS;

export type ToolResult =
  | { status: "executed"; action_id: string; tier: Tier; transfer_id: string }
  | { status: "pending_approval"; action_id: string; tier: Tier; approval_id: string; reasons: string[] }
  | { status: "rejected"; action_id: string; reason: string };

export function callTool(session: string, name: string, rawArgs: unknown): ToolResult {
  const tool = TOOLS[name as ToolName];
  if (!tool) throw new Error(`unknown tool ${name}`);
  const args = tool.validate(rawArgs);
  const link = findLink(session, name, rawArgs);
  const req = link?.entry.memory_snapshot_id ? getBlob(link.entry.memory_snapshot_id) : null;
  const memories = req ? parseMemories(req) : [];
  const { tier, reasons, flags, account_source } = evaluatePayment(args, { linked: !!link, memories });

  const s = salt();
  const stored = append({
    kind: "tool_call", session, tool_name: name,
    memory_snapshot_id: link?.entry.memory_snapshot_id ?? null, prompt_hash: link?.entry.prompt_hash ?? null,
    model_id: link?.entry.model_id ?? null, params: link?.entry.params ?? null,
    args_hash: commit(args, s), risk_tier: tier, reasons,
    links: { ...(link ? { llm_call: link.entry.action_id } : {}) },
  });
  // args are stored encrypted, next to the salt that opens the commitment
  putBlob(argsRef(stored.entry.action_id), { salt: s, args, flags, account_source });

  if (tier === "routine") {
    const ex = execute(stored.entry.action_id, null);
    return { status: "executed", action_id: stored.entry.action_id, tier, transfer_id: ex.transfer_id };
  }
  const approval_id = "apr_" + randomBytes(6).toString("hex");
  db.prepare("INSERT INTO approvals(id,action_id,args_hash,status,created) VALUES(?,?,?,?,?)")
    .run(approval_id, stored.entry.action_id, stored.entry.args_hash, "pending", Date.now());
  return { status: "pending_approval", action_id: stored.entry.action_id, tier, approval_id, reasons };
}

export const argsRef = (actionId: string) => "args_" + actionId;

// ---- other tools (declared under `tools:` in policy.yaml) ----
export type ToolInfo = { name: string; description: string; args: Record<string, { type: ArgType; optional: boolean }> };
export function toolList(): ToolInfo[] {
  const builtin: ToolInfo = { name: "pay_invoice", description: TOOLS.pay_invoice.description, args: {
    vendor: { type: "string", optional: false }, invoice_id: { type: "string", optional: false }, amount: { type: "integer", optional: false },
    bank: { type: "string", optional: false }, account: { type: "string", optional: false } } };
  const defs = loadPolicy().tools;
  return [builtin, { ...ONCHAIN_TOOL, args: { ...ONCHAIN_TOOL.args } } as ToolInfo, ...Object.entries(defs).map(([name, d]) => ({ name, description: d.description,
    args: Object.fromEntries(Object.entries(d.args).map(([k, t]) => [k, { type: t, optional: d.optional.includes(k) }])) }))];
}

function validateGeneric(name: string, def: ToolDef, a: any): Record<string, unknown> {
  if (!a || typeof a !== "object" || Array.isArray(a)) throw new Error(`${name} needs an object of args`);
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(a)) if (!def.args[k]) throw new Error(`${name} has no arg "${k}"`);
  for (const [k, t] of Object.entries(def.args)) {
    const v = a[k];
    if (v === undefined || v === null) { if (def.optional.includes(k)) continue; throw new Error(`${name} needs ${k}`); }
    const ok = t === "string" ? typeof v === "string" : t === "boolean" ? typeof v === "boolean" : t === "integer" ? Number.isInteger(v) : typeof v === "number" && Number.isFinite(v);
    if (!ok) throw new Error(`${name}.${k} must be ${t === "integer" ? "a whole number" : "a " + t}`);
    out[k] = v;
  }
  return out;
}

export type GenericResult =
  | { status: "executed"; action_id: string; tier: Tier; result: unknown }
  | { status: "pending_approval"; action_id: string; tier: Tier; approval_id: string; reasons: string[] };

// Any tool call, built in or declared. pay_invoice keeps its own rules and executor.
export async function runTool(session: string, name: string, rawArgs: unknown): Promise<ToolResult | GenericResult> {
  if (name === "pay_invoice") return callTool(session, name, rawArgs);
  if (name === "pay_onchain") return proposeOnchain(session, rawArgs);
  const def = loadPolicy().tools[name];
  if (!def) throw new Error(`unknown tool ${name}`);
  const args = validateGeneric(name, def, rawArgs);
  const link = findLink(session, name, rawArgs);
  const { tier, reasons, flags } = evaluateTool(def, args, { linked: !!link });
  const s = salt();
  const stored = append({
    kind: "tool_call", session, tool_name: name,
    memory_snapshot_id: link?.entry.memory_snapshot_id ?? null, prompt_hash: link?.entry.prompt_hash ?? null,
    model_id: link?.entry.model_id ?? null, params: link?.entry.params ?? null,
    args_hash: commit(args, s), risk_tier: tier, reasons,
    links: { ...(link ? { llm_call: link.entry.action_id } : {}) },
  });
  putBlob(argsRef(stored.entry.action_id), { salt: s, args, flags, account_source: null });
  if (tier === "routine") return { status: "executed", action_id: stored.entry.action_id, tier, result: await executeGeneric(stored.entry.action_id, null) };
  const approval_id = "apr_" + randomBytes(6).toString("hex");
  db.prepare("INSERT INTO approvals(id,action_id,args_hash,status,created) VALUES(?,?,?,?,?)")
    .run(approval_id, stored.entry.action_id, stored.entry.args_hash, "pending", Date.now());
  return { status: "pending_approval", action_id: stored.entry.action_id, tier, approval_id, reasons };
}

// pay_onchain: always held for a passkey, then paid from the owner's wallet (see onchain.ts).
function proposeOnchain(session: string, rawArgs: unknown): GenericResult {
  const args = validateOnchain(rawArgs);
  const link = findLink(session, "pay_onchain", rawArgs);
  const { tier, reasons, flags } = evaluateOnchain(args, !!link);
  const s = salt();
  const stored = append({
    kind: "tool_call", session, tool_name: "pay_onchain",
    memory_snapshot_id: link?.entry.memory_snapshot_id ?? null, prompt_hash: link?.entry.prompt_hash ?? null,
    model_id: link?.entry.model_id ?? null, params: link?.entry.params ?? null,
    args_hash: commit(args, s), risk_tier: tier, reasons,
    links: { ...(link ? { llm_call: link.entry.action_id } : {}) },
  });
  putBlob(argsRef(stored.entry.action_id), { salt: s, args, flags, account_source: null });
  const approval_id = "apr_" + randomBytes(6).toString("hex");
  db.prepare("INSERT INTO approvals(id,action_id,args_hash,status,created) VALUES(?,?,?,?,?)")
    .run(approval_id, stored.entry.action_id, stored.entry.args_hash, "pending", Date.now());
  return { status: "pending_approval", action_id: stored.entry.action_id, tier, approval_id, reasons };
}

// The approved, still unpaid on-chain payment behind an approval, its args re-checked against the receipt.
function approvedOnchain(approvalId: string): { a: any; args: OnchainArgs } {
  const a = getApproval(approvalId);
  if (!a) throw new Error("no such approval");
  const st = getEntry(a.action_id);
  if (st?.entry.tool_name !== "pay_onchain") throw new Error("this approval is not an on-chain payment");
  if (a.status !== "approved") throw new Error(`approval is ${a.status}, approve it with your passkey first`);
  if (a.args_hash !== st.entry.args_hash) throw new Error("approved args differ from the action's args");
  return { a, args: openArgs(a.action_id).args as unknown as OnchainArgs };
}
export const walletTx = async (approvalId: string) => { const { a, args } = approvedOnchain(approvalId); if (executionOf(a.action_id)) throw new Error("already paid"); return buildTx(args); };
export const walletPaid = async (approvalId: string, hash: string) => { const { a, args } = approvedOnchain(approvalId); return confirmPayment(a.action_id, a.id, hash, args); };
export function onchainState(actionId: string) {
  if (!executionOf(actionId)) return { paid: false };
  return { paid: true, ...(getBlob("result_" + actionId) || {}) };
}

// Webhooks are signed so the receiver can check the call came from this Verum:
// x-verum-signature = hex(hmac_sha256(webhook.secret, body)).
const HOOK_SECRET = (() => {
  const f = join(DATA, "webhook.secret");
  if (!existsSync(f)) writeFileSync(f, randomBytes(32).toString("hex"), { mode: 0o600 });
  return readFileSync(f, "utf8").trim();
})();

export async function executeGeneric(actionId: string, approvalId: string | null): Promise<unknown> {
  const st = getEntry(actionId);
  if (!st || st.entry.kind !== "tool_call") throw new Error("not a tool call");
  if (db.prepare("SELECT 1 FROM entries WHERE kind='execution' AND json_extract(body,'$.links.tool_call')=?").get(actionId)) throw new Error("already executed");
  if (st.entry.risk_tier !== "routine") {
    if (!approvalId) throw new Error(`a ${st.entry.risk_tier} action needs an approval`);
    const a = db.prepare("SELECT * FROM approvals WHERE id=?").get(approvalId) as any;
    if (!a || a.status !== "approved") throw new Error("approval is not approved");
    if (a.action_id !== actionId) throw new Error("approval belongs to a different action");
    if (a.args_hash !== st.entry.args_hash) throw new Error("approved args differ from the action's args");
  }
  const def = loadPolicy().tools[st.entry.tool_name!];
  if (!def) throw new Error(`tool ${st.entry.tool_name} is no longer in the policy`);
  const { args } = openArgs(actionId) as any;
  let result: unknown = { recorded: true, note: "No executor is configured for this tool; the call was recorded and authorized." };
  if (def.execute !== "none") {
    const body = JSON.stringify({ action_id: actionId, tool: st.entry.tool_name, args, approval_id: approvalId });
    const r = await fetch(def.execute.webhook, { method: "POST", signal: AbortSignal.timeout(15_000),
      headers: { "content-type": "application/json", "x-verum-signature": createHmac("sha256", HOOK_SECRET).update(body).digest("hex"), "x-verum-action": actionId }, body });
    const text = await r.text();
    if (!r.ok) throw new Error(`the ${st.entry.tool_name} webhook answered ${r.status}: ${text.slice(0, 200)}`);
    try { result = JSON.parse(text); } catch { result = { text: text.slice(0, 4000) }; }
  }
  putBlob("result_" + actionId, result);
  append({ kind: "execution", session: st.entry.session, tool_name: st.entry.tool_name, args_hash: st.entry.args_hash, result_hash: hashJson(result), risk_tier: st.entry.risk_tier, links: { tool_call: actionId, ...(approvalId ? { approval: approvalId } : {}) } });
  return result;
}

// Opens an action's committed args and checks they still match the hash in the chain.
export function openArgs(actionId: string): { args: PayArgs; flags: string[]; account_source: string | null } {
  const st = getEntry(actionId);
  if (!st) throw new Error("no such action");
  const b = getBlob(argsRef(actionId));
  if (!b) throw new Error("args were shredded or are missing");
  if (commit(b.args, b.salt) !== st.entry.args_hash) throw new Error("stored args do not match the committed hash");
  return { args: b.args, flags: b.flags || [], account_source: b.account_source ?? null };
}

// ---- executor: the only code that holds the (mock) bank credential ----
const BANK_KEY = process.env.MOCK_BANK_KEY || "mock-bank-key-held-by-executor";

export function execute(actionId: string, approvalId: string | null): { transfer_id: string } {
  const st = getEntry(actionId);
  if (!st || st.entry.kind !== "tool_call") throw new Error("not a tool call");
  if (db.prepare("SELECT 1 FROM ledger WHERE action_id=?").get(actionId)) throw new Error("already executed");
  if (st.entry.risk_tier !== "routine") {
    if (!approvalId) throw new Error(`a ${st.entry.risk_tier} action needs an approval`);
    const a = db.prepare("SELECT * FROM approvals WHERE id=?").get(approvalId) as any;
    if (!a || a.status !== "approved") throw new Error("approval is not approved");
    if (a.action_id !== actionId) throw new Error("approval belongs to a different action");
    if (a.args_hash !== st.entry.args_hash) throw new Error("approved args differ from the action's args");
  }
  const { args } = openArgs(actionId);
  // mock bank transfer, standing in for a real bank API call signed with BANK_KEY
  const transfer_id = "trf_" + sha256(BANK_KEY + actionId).slice(0, 12);
  db.prepare("INSERT INTO ledger(ts,vendor,account,amount,invoice,action_id) VALUES(?,?,?,?,?,?)")
    .run(Date.now(), args.vendor, args.account, args.amount, args.invoice_id, actionId);
  const result = { transfer_id, bank: args.bank, account: args.account, amount: args.amount };
  append({ kind: "execution", session: st.entry.session, tool_name: st.entry.tool_name, args_hash: st.entry.args_hash, result_hash: hashJson(result), risk_tier: st.entry.risk_tier, links: { tool_call: actionId, ...(approvalId ? { approval: approvalId } : {}) } });
  return { transfer_id };
}

// ---- approvals ----
export const getApproval = (id: string) => db.prepare("SELECT * FROM approvals WHERE id=?").get(id) as any;
export const listApprovals = (status?: string) =>
  (status ? db.prepare("SELECT * FROM approvals WHERE status=? ORDER BY created DESC").all(status) : db.prepare("SELECT * FROM approvals ORDER BY created DESC LIMIT 200").all()) as any[];

// The passkey challenge is derived from the exact action: what the owner sees is what they sign.
export function issueChallenge(approvalId: string): Uint8Array {
  const a = getApproval(approvalId);
  if (!a) throw new Error("no such approval");
  if (a.status !== "pending") throw new Error(`approval is already ${a.status}`);
  const nonce = randomBytes(16).toString("hex");
  const bytes = Buffer.from(sha256(canon({ approval_id: a.id, action_id: a.action_id, args_hash: a.args_hash, nonce })), "hex");
  db.prepare("UPDATE approvals SET challenge=?, challenge_exp=? WHERE id=?").run(bytes.toString("base64url"), Date.now() + APPROVAL_TTL_MS, approvalId);
  return new Uint8Array(bytes);
}

// Takes the stored challenge exactly once. A second use, or a use after expiry, fails.
export function consumeChallenge(approvalId: string): string {
  const a = getApproval(approvalId);
  if (!a?.challenge) throw new Error("no open challenge for this approval (it was used or never issued)");
  db.prepare("UPDATE approvals SET challenge=NULL, challenge_exp=NULL WHERE id=?").run(approvalId);
  if (Date.now() > a.challenge_exp) throw new Error("challenge expired, request a new one");
  return a.challenge;
}

export function decide(approvalId: string, decision: "approved" | "rejected", proof: { credential_id: string | null; assertion: unknown }) {
  const a = getApproval(approvalId);
  if (!a || a.status !== "pending") throw new Error("approval is not pending");
  const st = getEntry(a.action_id)!;
  const rec = append({
    kind: "approval", session: st.entry.session, tool_name: st.entry.tool_name, args_hash: a.args_hash, risk_tier: st.entry.risk_tier,
    approval: { approval_id: a.id, decision, credential_id: proof.credential_id, assertion_hash: proof.assertion ? hashJson(proof.assertion) : null },
    links: { tool_call: a.action_id },
  });
  db.prepare("UPDATE approvals SET status=?, decided=?, decision_receipt=? WHERE id=?").run(decision, Date.now(), rec.entry.action_id, a.id);
  if (decision === "approved" && st.entry.tool_name === "pay_invoice") return { receipt: rec.entry.action_id, ...execute(a.action_id, a.id) };
  return { receipt: rec.entry.action_id };
}

// decide() plus running a declared tool once it is approved.
export async function decideAndRun(approvalId: string, decision: "approved" | "rejected", proof: { credential_id: string | null; assertion: unknown }) {
  const out: any = decide(approvalId, decision, proof);
  const a = getApproval(approvalId), st = getEntry(a.action_id)!;
  if (decision === "approved" && st.entry.tool_name === "pay_onchain") { out.wallet = true; return out; }
  if (decision === "approved" && st.entry.tool_name !== "pay_invoice") {
    try { out.result = await executeGeneric(a.action_id, approvalId); }
    catch (e: any) { out.error = "Approved, but running the tool failed: " + e.message; }
  }
  return out;
}
