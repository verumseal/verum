// Risk policy. Reads policy.yaml; every rule that fires adds a plain-language reason.
import { readFileSync, writeFileSync, existsSync, copyFileSync } from "node:fs";
import { join as joinPath } from "node:path";
import { PKG_ROOT } from "./paths.ts";
import { resolve } from "node:path";
import YAML from "yaml";
import { db } from "./store.ts";
import { domainOf, type Memory } from "./memory.ts";
import type { Tier } from "./recorder.ts";

export const POLICY_FILE = resolve(process.env.VERUM_POLICY || "policy.yaml");
// a new working folder starts from the default policy shipped with the package
if (!process.env.VERUM_POLICY && !existsSync(POLICY_FILE)) copyFileSync(joinPath(PKG_ROOT, "policy.yaml"), POLICY_FILE);

export type Policy = {
  high_amount: number;
  new_payee: Tier;
  account_changed: Tier;
  unknown_sender_domain: "raise" | Tier | "off";
  unlinked_call: Tier;
  tools: Record<string, ToolDef>;
};
const TIERS: Tier[] = ["routine", "high", "critical"];
const DEFAULTS: Policy = { high_amount: 1_000_000, new_payee: "high", account_changed: "critical", unknown_sender_domain: "raise", unlinked_call: "critical", tools: {} };

export function parsePolicy(text: string): Policy {
  const p = { ...DEFAULTS, ...(YAML.parse(text) || {}) } as Policy;
  if (!Number.isInteger(p.high_amount) || p.high_amount < 0) throw new Error("high_amount must be a whole number of rupiah, 0 or more");
  for (const k of ["new_payee", "account_changed", "unlinked_call"] as const)
    if (!TIERS.includes(p[k])) throw new Error(`${k} must be one of: ${TIERS.join(", ")}`);
  if (!["raise", "off", ...TIERS].includes(p.unknown_sender_domain)) throw new Error("unknown_sender_domain must be raise, off or a tier");
  p.tools = parseTools((p as any).tools);
  return p;
}

// ---- other tools, declared in the policy file ----
// tools:
//   send_email:
//     description: Send an email.
//     args: { to: string, subject: string, body: string }
//     optional: [cc]
//     tier: routine                       # the tier when no rule fires
//     rules:
//       - when: to not_ends_with "@mycompany.com"
//         tier: high
//         reason: The email leaves the company.
//     execute: none                       # or: { webhook: "https://example.com/hook" }
export type ArgType = "string" | "number" | "integer" | "boolean";
export const OPS = [">=", "<=", ">", "<", "==", "!=", "contains", "starts_with", "ends_with", "not_ends_with"] as const;
export type Op = (typeof OPS)[number];
export type ToolRule = { arg: string; op: Op; value: string | number | boolean; tier: Tier; reason: string };
export type ToolDef = { description: string; args: Record<string, ArgType>; optional: string[]; tier: Tier; rules: ToolRule[]; execute: "none" | { webhook: string } };

function parseWhen(s: unknown, args: Record<string, ArgType>, where: string): { arg: string; op: Op; value: string | number | boolean } {
  const m = typeof s === "string" ? s.trim().match(/^([a-z_][a-z0-9_]*)\s+(>=|<=|==|!=|>|<|contains|starts_with|ends_with|not_ends_with)\s+(.+)$/i) : null;
  if (!m) throw new Error(`${where}: "when" must look like: amount >= 1000000  or  to ends_with "@mycompany.com"`);
  const [, arg, op, raw] = m;
  if (!args[arg]) throw new Error(`${where}: "${arg}" is not one of this tool's args`);
  const unq = raw.trim().replace(/^"(.*)"$/, "$1").replace(/^'(.*)'$/, "$1");
  const value = /^-?\d+(\.\d+)?$/.test(unq) && raw.trim()[0] !== '"' ? Number(unq) : unq === "true" ? true : unq === "false" ? false : unq;
  if (["<", "<=", ">", ">="].includes(op) && typeof value !== "number") throw new Error(`${where}: ${op} needs a number`);
  return { arg, op: op as Op, value };
}

export function parseTools(raw: unknown): Record<string, ToolDef> {
  if (raw == null) return {};
  if (typeof raw !== "object" || Array.isArray(raw)) throw new Error("tools must be a map of tool name to its definition");
  const out: Record<string, ToolDef> = {};
  for (const [name, d] of Object.entries(raw as Record<string, any>)) {
    const at = `tools.${name}`;
    if (!/^[a-z][a-z0-9_]{1,40}$/.test(name)) throw new Error(`${at}: names use lowercase letters, digits and _`);
    if (name === "pay_invoice") throw new Error(`${at}: pay_invoice is built in and cannot be redefined`);
    if (!d || typeof d !== "object") throw new Error(`${at}: needs description, args and tier`);
    if (typeof d.description !== "string" || !d.description.trim()) throw new Error(`${at}.description is required`);
    const args: Record<string, ArgType> = {};
    for (const [k, t] of Object.entries(d.args || {})) {
      if (!/^[a-z_][a-z0-9_]*$/i.test(k)) throw new Error(`${at}.args: bad arg name ${k}`);
      if (!["string", "number", "integer", "boolean"].includes(t as string)) throw new Error(`${at}.args.${k} must be string, number, integer or boolean`);
      args[k] = t as ArgType;
    }
    if (!Object.keys(args).length) throw new Error(`${at}.args needs at least one arg`);
    const optional: string[] = Array.isArray(d.optional) ? d.optional.map(String) : [];
    for (const k of optional) if (!args[k]) throw new Error(`${at}.optional: ${k} is not an arg`);
    const tier: Tier = d.tier ?? "routine";
    if (!TIERS.includes(tier)) throw new Error(`${at}.tier must be one of: ${TIERS.join(", ")}`);
    const rules: ToolRule[] = (Array.isArray(d.rules) ? d.rules : []).map((r: any, i: number) => {
      const w = `${at}.rules[${i}]`;
      if (!TIERS.includes(r?.tier)) throw new Error(`${w}.tier must be one of: ${TIERS.join(", ")}`);
      const c = parseWhen(r.when, args, w);
      return { ...c, tier: r.tier, reason: typeof r.reason === "string" && r.reason.trim() ? r.reason.trim() : `${r.when}` };
    });
    let execute: ToolDef["execute"] = "none";
    if (d.execute && d.execute !== "none") {
      const u = d.execute?.webhook;
      if (typeof u !== "string" || !/^(https:\/\/|http:\/\/(localhost|127\.0\.0\.1)(:\d+)?\/)/.test(u)) throw new Error(`${at}.execute.webhook must be an https:// URL (or http://localhost)`);
      execute = { webhook: u };
    }
    out[name] = { description: d.description.trim(), args, optional, tier, rules, execute };
  }
  return out;
}

const test = (v: any, op: Op, x: any): boolean => {
  switch (op) {
    case ">=": return typeof v === "number" && v >= x;
    case "<=": return typeof v === "number" && v <= x;
    case ">": return typeof v === "number" && v > x;
    case "<": return typeof v === "number" && v < x;
    case "==": return String(v) === String(x);
    case "!=": return String(v) !== String(x);
    case "contains": return String(v).toLowerCase().includes(String(x).toLowerCase());
    case "starts_with": return String(v).toLowerCase().startsWith(String(x).toLowerCase());
    case "ends_with": return String(v).toLowerCase().endsWith(String(x).toLowerCase());
    case "not_ends_with": return !String(v).toLowerCase().endsWith(String(x).toLowerCase());
  }
};

export function evaluateTool(def: ToolDef, args: Record<string, unknown>, ctx: { linked: boolean }, p: Policy = loadPolicy()): { tier: Tier; reasons: string[]; flags: string[] } {
  let tier: Tier = def.tier;
  const reasons: string[] = [], flags: string[] = [];
  if (def.tier !== "routine") { flags.push("TOOL_TIER"); reasons.push(`This tool is ${def.tier} by policy.`); }
  if (!ctx.linked) { tier = max(tier, p.unlinked_call); flags.push("UNLINKED"); reasons.push("No recorded model call proposed this exact tool call."); }
  for (const r of def.rules) if (args[r.arg] !== undefined && test(args[r.arg], r.op, r.value)) { tier = max(tier, r.tier); flags.push("RULE"); reasons.push(r.reason); }
  return { tier, reasons, flags };
}
export const loadPolicy = (): Policy => parsePolicy(readFileSync(POLICY_FILE, "utf8"));
export const policyText = () => readFileSync(POLICY_FILE, "utf8");
export function savePolicy(text: string) { parsePolicy(text); writeFileSync(POLICY_FILE, text); }

const max = (a: Tier, b: Tier): Tier => (TIERS.indexOf(a) >= TIERS.indexOf(b) ? a : b);
const up = (t: Tier): Tier => TIERS[Math.min(2, TIERS.indexOf(t) + 1)];

export type PayArgs = { vendor: string; invoice_id: string; amount: number; bank: string; account: string };
export type Ctx = { linked: boolean; memories: Memory[] };

export function evaluatePayment(args: PayArgs, ctx: Ctx, p: Policy = loadPolicy()): { tier: Tier; reasons: string[]; flags: string[]; account_source: string | null } {
  let tier: Tier = "routine";
  const reasons: string[] = [], flags: string[] = [];
  const fire = (t: Tier, flag: string, why: string) => { tier = max(tier, t); flags.push(flag); reasons.push(why); };

  if (!ctx.linked) fire(p.unlinked_call, "UNLINKED", "No recorded model call proposed this exact tool call.");
  if (args.amount >= p.high_amount) fire("high", "HIGH_AMOUNT", `Amount Rp${args.amount.toLocaleString("id-ID")} is at or above the Rp${p.high_amount.toLocaleString("id-ID")} limit.`);

  const vendor = db.prepare("SELECT * FROM vendors WHERE lower(name)=lower(?)").get(args.vendor) as any;
  const last = db.prepare("SELECT account FROM ledger WHERE lower(vendor)=lower(?) ORDER BY id DESC LIMIT 1").get(args.vendor) as any;
  // The vendor record is the reference account. Payment history is only used when there is no record,
  // so one approved mistake does not become the new normal.
  const known = vendor?.account || last?.account;
  if (!last) fire(p.new_payee, "NEW_PAYEE", `${args.vendor} has never been paid before.`);
  if (known && known !== args.account) fire(p.account_changed, "ACCOUNT_CHANGED", `Account ${args.account} differs from ${vendor?.account ? "the account on the vendor record" : "the last account paid to " + args.vendor} (${known}).`);

  // the memory item that supplied the destination account, if any (shown on the approval page)
  const src = ctx.memories.filter((m) => m.text.includes(args.account) && m.source.startsWith("email:")).at(-1);
  if (p.unknown_sender_domain !== "off") {
    const domains: string[] = vendor ? JSON.parse(vendor.domains) : [];
    const d = src ? domainOf(src.source) : "";
    if (src && d && !domains.includes(d)) {
      const t = p.unknown_sender_domain === "raise" ? up(tier) : p.unknown_sender_domain;
      fire(t, "UNKNOWN_SENDER", `The account number came from memory ${src.id}, sent from ${d}, which is not on the vendor record.`);
    }
  }
  return { tier, reasons, flags, account_source: src?.id ?? null };
}
