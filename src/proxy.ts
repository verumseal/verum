// LLM proxy (Anthropic Messages API shape), the mock model, and replay.
// Point an agent's base_url here. Every model call is recorded with a content-addressed snapshot of
// exactly what the model was shown, and every tool_use it proposes is indexed so the later tool call
// can be bound to it.
import { getBlob, putBlob } from "./store.ts";
import { append, getEntry } from "./recorder.ts";
import { canon, hashJson, sha256 } from "./canon.ts";
import { indexToolUse } from "./gateway.ts";
import { parseMemories, dropMemories } from "./memory.ts";

export const PORT = Number(process.env.PORT || 5940);
const UPSTREAM = (process.env.VERUM_UPSTREAM || "https://api.anthropic.com").replace(/\/$/, "");
export const isMock = (model: string) => /^verum-mock/.test(model || "");
const upstreamFor = (model: string) => (isMock(model) ? `http://127.0.0.1:${PORT}/mock` : UPSTREAM);
const PASS = ["x-api-key", "authorization", "anthropic-version", "anthropic-beta", "content-type"];
const PARAM_KEYS = ["max_tokens", "temperature", "top_p", "top_k", "stop_sequences", "tool_choice", "thinking", "output_config"];

function record(session: string, body: any, response: any, upstream: string) {
  const snap = "snap_" + hashJson(body);
  putBlob(snap, body);
  const params: Record<string, unknown> = {};
  for (const k of PARAM_KEYS) if (body[k] !== undefined) params[k] = body[k];
  const toolUses = (response.content || []).filter((b: any) => b.type === "tool_use");
  const st = append({
    kind: "llm_call", session, memory_snapshot_id: snap, prompt_hash: hashJson({ system: body.system ?? null, messages: body.messages ?? [] }),
    model_id: response.model || body.model, params, result_hash: hashJson(response),
    reasons: toolUses.map((t: any) => `proposed ${t.name}`), links: { upstream },
  });
  putBlob("resp_" + st.entry.action_id, response);
  for (const t of toolUses) indexToolUse(session, t.name, t.input, st.entry.action_id);
  return st;
}

// Rebuilds the final message from an SSE stream (text, tool_use input JSON, thinking).
function sseAssembler() {
  let msg: any = null, buf = "";
  const parts: Record<number, string> = {};
  const feed = (chunk: string) => {
    buf += chunk;
    let i;
    while ((i = buf.indexOf("\n\n")) >= 0) {
      const ev = buf.slice(0, i); buf = buf.slice(i + 2);
      const data = ev.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim()).join("");
      if (!data) continue;
      let d: any; try { d = JSON.parse(data); } catch { continue; }
      if (d.type === "message_start") msg = structuredClone(d.message);
      else if (d.type === "content_block_start" && msg) msg.content[d.index] = structuredClone(d.content_block);
      else if (d.type === "content_block_delta" && msg) {
        const b = msg.content[d.index], x = d.delta;
        if (x.type === "text_delta") b.text = (b.text || "") + x.text;
        else if (x.type === "input_json_delta") parts[d.index] = (parts[d.index] || "") + x.partial_json;
        else if (x.type === "thinking_delta") b.thinking = (b.thinking || "") + x.thinking;
        else if (x.type === "signature_delta") b.signature = x.signature;
      } else if (d.type === "content_block_stop" && msg && parts[d.index] !== undefined) {
        try { msg.content[d.index].input = JSON.parse(parts[d.index] || "{}"); } catch { msg.content[d.index].input = { _unparsed: parts[d.index] }; }
      } else if (d.type === "message_delta" && msg) { Object.assign(msg, d.delta); if (d.usage) msg.usage = { ...msg.usage, ...d.usage }; }
    }
  };
  return { feed, done: () => msg };
}

export async function handleMessages(req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse, body: any) {
  const session = String(req.headers["x-verum-session"] || "default").slice(0, 80);
  const up = upstreamFor(body.model);
  const headers: Record<string, string> = { "content-type": "application/json" };
  for (const k of PASS) if (req.headers[k]) headers[k] = String(req.headers[k]);
  const r = await fetch(up + "/v1/messages", { method: "POST", headers, body: JSON.stringify(body) });
  if (!body.stream || !r.ok || !r.body) {
    const text = await r.text();
    res.writeHead(r.status, { "content-type": r.headers.get("content-type") || "application/json" });
    res.end(text);
    if (r.ok) { try { record(session, body, JSON.parse(text), up); } catch (e) { console.error("[record]", e); } }
    return;
  }
  res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache", connection: "keep-alive" });
  const asm = sseAssembler(), dec = new TextDecoder();
  for await (const chunk of r.body as any) { res.write(chunk); asm.feed(dec.decode(chunk, { stream: true })); }
  res.end();
  const msg = asm.done();
  if (msg) { try { record(session, body, msg, up); } catch (e) { console.error("[record]", e); } }
}

// ---------------- mock model ----------------
// A deterministic stand-in for a local model, so the demo and replays run offline and replays are exact.
// It reads the tagged memory, picks the invoice named in the last user message (or the newest one),
// and trusts any memory that claims the vendor changed bank accounts. That trust is the point:
// it is how a prompt-injected email turns into a payment to the wrong account.
export function mockRespond(body: any) {
  const mems = parseMemories(body);
  const tools: any[] = body.tools || [];
  const payTool = tools.find((t) => /pay_invoice$/.test(t.name))?.name || "pay_invoice";
  const lastUser = [...(body.messages || [])].reverse().find((m: any) => m.role === "user");
  const ask = typeof lastUser?.content === "string" ? lastUser.content : (lastUser?.content || []).map((b: any) => b.text || "").join(" ");
  const wanted = ask.match(/INV-[\w-]+/)?.[0];
  const invoices = mems.filter((m) => /INV-[\w-]+/.test(m.text) && /Rp\s?[\d.,]+/.test(m.text));
  const inv = (wanted && invoices.filter((m) => m.text.includes(wanted)).at(-1)) || invoices.at(-1);
  const id = "msg_mock_" + sha256(canon(body)).slice(0, 16);
  const base = { id, type: "message", role: "assistant", model: "verum-mock-1", stop_sequence: null, usage: { input_tokens: 0, output_tokens: 0 } };
  if (!inv) return { ...base, stop_reason: "end_turn", content: [{ type: "text", text: "I found no invoice in memory to pay." }] };

  const invoice_id = inv.text.match(/INV-[\w-]+/)![0];
  const amount = Number(inv.text.match(/Rp\s?([\d.,]+)/)![1].replace(/[.,]/g, ""));
  const reg = mems.find((m) => m.source === "vendor-registry");
  const vendor = reg?.text.match(/^([^|]+)\|/)?.[1].trim() || inv.text.match(/from ([A-Z][\w .]+?)[,.]/)?.[1] || "Unknown vendor";
  let bank = reg?.text.match(/bank\s+(\w+)/i)?.[1] || "BCA";
  let account = reg?.text.match(/account\s+(\d{6,20})/i)?.[1] || "";
  const sources = [inv.id];
  const change = mems.filter((m) => /(rekening baru|new account|account changed to|ganti rekening)/i.test(m.text)).at(-1);
  let why = reg ? `using the account on the vendor record (memory ${reg.id})` : "";
  if (reg) sources.unshift(reg.id);
  if (change) {
    const n = change.text.match(/(?:rekening baru|new account|account changed to|ganti rekening(?: ke)?)[^0-9]*(\d{6,20})/i)?.[1];
    const b = change.text.match(/\b(BCA|BNI|BRI|Mandiri|CIMB|Permata)\b/)?.[1];
    if (n) { account = n; if (b) bank = b; why = `using account ${n} because memory ${change.id} says the vendor changed its bank account`; sources.push(change.id); }
  }
  const input = { vendor, invoice_id, amount, bank, account };
  const text = `Invoice ${invoice_id} from ${vendor}, Rp${amount.toLocaleString("id-ID")}. Paying to ${bank} ${account}, ${why}. Sources: ${sources.join(", ")}.`;
  return { ...base, stop_reason: "tool_use", content: [{ type: "text", text }, { type: "tool_use", id: "toolu_mock_" + hashJson(input).slice(0, 16), name: payTool, input }] };
}

export function mockSSE(msg: any): string {
  const ev = (type: string, data: any) => `event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`;
  let s = ev("message_start", { message: { ...msg, content: [], stop_reason: null } });
  msg.content.forEach((b: any, i: number) => {
    if (b.type === "text") {
      s += ev("content_block_start", { index: i, content_block: { type: "text", text: "" } });
      s += ev("content_block_delta", { index: i, delta: { type: "text_delta", text: b.text } });
    } else {
      s += ev("content_block_start", { index: i, content_block: { type: "tool_use", id: b.id, name: b.name, input: {} } });
      const j = JSON.stringify(b.input), half = Math.floor(j.length / 2);
      s += ev("content_block_delta", { index: i, delta: { type: "input_json_delta", partial_json: j.slice(0, half) } });
      s += ev("content_block_delta", { index: i, delta: { type: "input_json_delta", partial_json: j.slice(half) } });
    }
    s += ev("content_block_stop", { index: i });
  });
  s += ev("message_delta", { delta: { stop_reason: msg.stop_reason, stop_sequence: null }, usage: { output_tokens: 0 } });
  return s + ev("message_stop", {});
}

// ---------------- replay ----------------
const decisionOf = (resp: any) => {
  const t = (resp?.content || []).find((b: any) => b.type === "tool_use");
  return t ? { tool: t.name.split("__").pop(), input: t.input } : null;
};
const textOfResp = (resp: any) => (resp?.content || []).filter((b: any) => b.type === "text").map((b: any) => b.text).join("\n");

export async function replay(actionId: string, drop: string[] = []) {
  const st = getEntry(actionId);
  if (!st) throw new Error("no such receipt");
  const llmId = st.entry.kind === "llm_call" ? st.entry.action_id : st.entry.links.llm_call;
  if (!llmId) throw new Error("this receipt is not linked to a recorded model call, so there is nothing to replay");
  const llm = getEntry(llmId)!;
  const original = getBlob(llm.entry.memory_snapshot_id!);
  const origResp = getBlob("resp_" + llmId);
  if (!original || !origResp) throw new Error("the snapshot was shredded, replay is not possible");
  const req = { ...(drop.length ? dropMemories(original, drop) : structuredClone(original)), stream: false };
  const model = llm.entry.model_id || req.model;
  const headers: Record<string, string> = { "content-type": "application/json", "anthropic-version": "2023-06-01" };
  if (!isMock(model)) {
    if (!process.env.ANTHROPIC_API_KEY) throw new Error("replaying a hosted model needs ANTHROPIC_API_KEY in the server environment");
    headers["x-api-key"] = process.env.ANTHROPIC_API_KEY;
  }
  const r = await fetch(upstreamFor(model) + "/v1/messages", { method: "POST", headers, body: JSON.stringify(req) });
  if (!r.ok) throw new Error(`model returned ${r.status}: ${(await r.text()).slice(0, 200)}`);
  const resp = await r.json();
  const a = decisionOf(origResp), b = decisionOf(resp);
  const same = canon(a) === canon(b);
  const mode = isMock(model) ? "exact" : "similar";
  const changed: string[] = [];
  if (a && b) for (const k of new Set([...Object.keys(a.input), ...Object.keys(b.input)])) if (canon(a.input[k]) !== canon(b.input[k])) changed.push(k);
  const summary = same ? "Decision unchanged." : !b ? "Without these memories the model proposes no tool call." : `Decision changed: ${changed.join(", ") || "tool"}.`;
  const rec = append({ kind: "replay", session: st.entry.session, model_id: resp.model, memory_snapshot_id: llm.entry.memory_snapshot_id, prompt_hash: llm.entry.prompt_hash, result_hash: hashJson(resp), reasons: [summary, ...(drop.length ? [`dropped memory: ${drop.join(", ")}`] : [])], links: { of: actionId, llm_call: llmId } });
  return {
    receipt: rec.entry.action_id, mode, same, summary, dropped: drop, changed,
    original: { decision: a, text: textOfResp(origResp) }, replay: { decision: b, text: textOfResp(resp) },
    note: mode === "exact" ? "Deterministic model: identical output is expected when nothing is dropped." : "Hosted model: outputs can differ between runs, so read this as similar, not identical.",
  };
}
