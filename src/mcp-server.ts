// MCP server (stdio). The agent sees an ordinary pay_invoice tool; every call goes to the Verum gateway,
// which records it, applies the policy and either executes it or holds it for passkey approval.
// The agent process never holds the bank credential.
//   claude mcp add verum -e VERUM_SESSION=default -- node /path/to/verum/src/mcp-server.ts
import { readFileSync, existsSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const URL_ = process.env.VERUM_URL || "http://localhost:5940";
const SESSION = process.env.VERUM_SESSION || "default";
const TOKEN = readFileSync(join(process.env.VERUM_DATA || (existsSync(resolve("data")) ? resolve("data") : join(ROOT, "data")), "gateway.token"), "utf8").trim();

const server = new McpServer({ name: "verum", version: "0.2.0" });
const headers = { "content-type": "application/json", "x-verum-token": TOKEN };

// pay_invoice keeps its precise schema; every tool declared under `tools:` in policy.yaml is added from the gateway's list.
const PAY_SCHEMA = {
  vendor: z.string().describe("Vendor name as on the vendor record"),
  invoice_id: z.string().describe("Invoice number, e.g. INV-0412"),
  amount: z.number().int().positive().describe("Amount in whole rupiah"),
  bank: z.string().describe("Bank name, e.g. BCA"),
  account: z.string().regex(/^[0-9]{6,20}$/).describe("Destination account number, digits only"),
};
const zodFor = (t: string) => (t === "integer" ? z.number().int() : t === "number" ? z.number() : t === "boolean" ? z.boolean() : z.string());

const list: any[] = await fetch(`${URL_}/api/tools`, { headers }).then((r) => (r.ok ? r.json() : [])).catch(() => []);
const tools = list.length ? list : [{ name: "pay_invoice", description: "Pay a vendor invoice by bank transfer (IDR).", args: {} }];

for (const t of tools) {
  const schema: Record<string, any> = t.name === "pay_invoice" ? PAY_SCHEMA
    : Object.fromEntries(Object.entries(t.args as Record<string, { type: string; optional: boolean }>).map(([k, a]) => [k, a.optional ? zodFor(a.type).optional() : zodFor(a.type)]));
  const description = t.description + (t.name === "pay_invoice" ? " Large or unusual payments are held until the owner approves them with a passkey; the result says whether it was executed or is pending." : " Recorded by Verum; risky calls wait for the owner's passkey.");
  server.registerTool(t.name, { description, inputSchema: schema }, async (args: any) => {
    const r = await fetch(`${URL_}/api/tools/${t.name}`, { method: "POST", headers, body: JSON.stringify({ session: SESSION, args }) });
    const out: any = await r.json();
    if (!r.ok) return { isError: true, content: [{ type: "text" as const, text: `Verum refused the call: ${out.error}` }] };
    const text = out.status === "pending_approval"
      ? `Held for approval (${out.tier}). The owner must approve it with a passkey at ${URL_}/app/#/approve/${out.approval_id}. Reasons: ${out.reasons.join(" ")} Receipt ${out.action_id}.`
      : out.transfer_id ? `Paid. Transfer ${out.transfer_id}, receipt ${out.action_id}.`
      : `Done. Receipt ${out.action_id}. Result: ${JSON.stringify(out.result).slice(0, 2000)}`;
    return { content: [{ type: "text" as const, text }] };
  });
}

await server.connect(new StdioServerTransport());
