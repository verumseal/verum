// On-chain payments (pay_onchain). The agent proposes a payment to an address on Robinhood Chain.
// The owner approves it with a passkey, then pays it from their own connected wallet in the dashboard.
// The server never holds a payment key: it builds the exact transaction and, afterwards, checks on chain
// that the transaction sent is exactly the one that was approved before recording the execution.
import { createPublicClient, http, defineChain, parseUnits, formatUnits, isAddress, getAddress, encodeFunctionData, erc20Abi, type Hex } from "viem";
import { db, kvGet, kvSet, putBlob } from "./store.ts";
import { append, getEntry } from "./recorder.ts";
import { hashJson } from "./canon.ts";

export const PAY_CHAIN = {
  id: Number(process.env.VERUM_PAY_CHAIN_ID || 4663),
  rpc: process.env.VERUM_PAY_RPC || "https://rpc.mainnet.chain.robinhood.com",
  name: process.env.VERUM_PAY_CHAIN_NAME || "Robinhood Chain",
  explorer: (process.env.VERUM_PAY_EXPLORER ?? "https://robinhoodchain.blockscout.com").replace(/\/$/, ""),
};
// Amounts at or above these are flagged LARGE (critical). Everything else is high: every payment still needs a passkey.
const LARGE_ETH = Number(process.env.VERUM_PAY_LARGE_ETH || 0.05);
const LARGE_TOKEN = Number(process.env.VERUM_PAY_LARGE_TOKEN || 500);

const chain = defineChain({ id: PAY_CHAIN.id, name: PAY_CHAIN.name, nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [PAY_CHAIN.rpc] } } });
const client = () => createPublicClient({ chain, transport: http(PAY_CHAIN.rpc) });

export type OnchainArgs = { to: string; amount: string; token?: string; memo?: string };

export const ONCHAIN_TOOL = {
  name: "pay_onchain",
  description: `Pay an address on ${PAY_CHAIN.name} in ETH or an ERC-20 token. The owner approves it with a passkey and pays it from their own wallet.`,
  args: { to: { type: "string", optional: false }, amount: { type: "string", optional: false }, token: { type: "string", optional: true }, memo: { type: "string", optional: true } },
} as const;

export function validateOnchain(a: any): OnchainArgs {
  if (!a || typeof a !== "object" || Array.isArray(a)) throw new Error("pay_onchain needs an object of args");
  for (const k of Object.keys(a)) if (!["to", "amount", "token", "memo"].includes(k)) throw new Error(`pay_onchain has no arg "${k}"`);
  if (typeof a.to !== "string" || !isAddress(a.to)) throw new Error("pay_onchain.to must be a 0x address");
  const amount = typeof a.amount === "number" ? String(a.amount) : a.amount;
  if (typeof amount !== "string" || !/^\d+(\.\d+)?$/.test(amount) || Number(amount) <= 0) throw new Error("pay_onchain.amount must be a positive decimal, e.g. \"0.01\"");
  const token = a.token === undefined || a.token === null || /^eth$/i.test(a.token) ? "ETH" : a.token;
  if (token !== "ETH" && (typeof token !== "string" || !isAddress(token))) throw new Error("pay_onchain.token must be \"ETH\" or an ERC-20 contract address");
  if (a.memo !== undefined && (typeof a.memo !== "string" || a.memo.length > 200)) throw new Error("pay_onchain.memo must be text up to 200 characters");
  const out: OnchainArgs = { to: getAddress(a.to), amount, token: token === "ETH" ? "ETH" : getAddress(token) };
  if (a.memo) out.memo = a.memo;
  return out;
}

// Paid before = an executed pay_onchain to the same address.
const paidBefore = (to: string) => !!kvGet("payee:" + to.toLowerCase());

export function evaluateOnchain(a: OnchainArgs, linked: boolean): { tier: "high" | "critical"; reasons: string[]; flags: string[] } {
  const flags: string[] = [], reasons: string[] = [];
  if (!paidBefore(a.to)) { flags.push("NEW_PAYEE"); reasons.push(`${a.to} has never been paid from this Verum.`); }
  const large = Number(a.amount) >= (a.token === "ETH" ? LARGE_ETH : LARGE_TOKEN);
  if (large) { flags.push("HIGH_AMOUNT"); reasons.push(`${a.amount} ${a.token === "ETH" ? "ETH" : "tokens"} is at or above the large-payment line.`); }
  if (!linked) { flags.push("UNLINKED"); reasons.push("No recorded model call proposed this payment."); }
  reasons.push("On-chain payments always need your passkey and your wallet signature.");
  return { tier: flags.includes("NEW_PAYEE") || large ? "critical" : "high", reasons, flags };
}

const tokenInfo = async (token: Hex) => {
  const key = `token:${PAY_CHAIN.id}:${token.toLowerCase()}`, hit = kvGet(key);
  if (hit) return JSON.parse(hit) as { decimals: number; symbol: string };
  const c = client();
  const [decimals, symbol] = await Promise.all([c.readContract({ address: token, abi: erc20Abi, functionName: "decimals" }), c.readContract({ address: token, abi: erc20Abi, functionName: "symbol" })]);
  const info = { decimals: Number(decimals), symbol: String(symbol) };
  kvSet(key, JSON.stringify(info));
  return info;
};

// The exact transaction the owner's wallet must send for this approved action.
export async function buildTx(a: OnchainArgs): Promise<{ chain_id: number; chain_name: string; rpc: string; explorer: string; to: Hex; value: string; data: Hex; display: string }> {
  const base = { chain_id: PAY_CHAIN.id, chain_name: PAY_CHAIN.name, rpc: PAY_CHAIN.rpc, explorer: PAY_CHAIN.explorer };
  if (a.token === "ETH") return { ...base, to: a.to as Hex, value: "0x" + parseUnits(a.amount, 18).toString(16), data: "0x", display: `${a.amount} ETH` };
  const t = await tokenInfo(a.token as Hex);
  const units = parseUnits(a.amount, t.decimals);
  return { ...base, to: a.token as Hex, value: "0x0", data: encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [a.to as Hex, units] }), display: `${formatUnits(units, t.decimals)} ${t.symbol}` };
}

export const executionOf = (actionId: string) => db.prepare("SELECT body FROM entries WHERE kind='execution' AND json_extract(body,'$.links.tool_call')=?").get(actionId) as any;

// Checks the transaction on chain against the approved one, then records the execution.
export async function confirmPayment(actionId: string, approvalId: string, hash: string, args: OnchainArgs) {
  if (!/^0x[0-9a-fA-F]{64}$/.test(hash)) throw new Error("that is not a transaction hash");
  if (executionOf(actionId)) throw new Error("this payment is already recorded as paid");
  if (kvGet("paytx:" + hash.toLowerCase())) throw new Error("this transaction already settled another payment");
  const want = await buildTx(args), c = client();
  const receipt = await c.waitForTransactionReceipt({ hash: hash as Hex, timeout: 90_000 });
  const tx = await c.getTransaction({ hash: hash as Hex });
  if (receipt.status !== "success") throw new Error("the transaction failed on chain");
  if (tx.chainId !== undefined && Number(tx.chainId) !== PAY_CHAIN.id) throw new Error("the transaction is on a different chain");
  if (!tx.to || tx.to.toLowerCase() !== want.to.toLowerCase()) throw new Error("the transaction went to a different address than the approved one");
  if (tx.value !== BigInt(want.value)) throw new Error("the transaction sent a different amount than the approved one");
  if ((tx.input || "0x").toLowerCase() !== want.data.toLowerCase()) throw new Error("the transaction carries different data than the approved one");
  kvSet("paytx:" + hash.toLowerCase(), actionId);
  kvSet("payee:" + args.to.toLowerCase(), actionId);
  const st = getEntry(actionId)!;
  const result = { tx_hash: hash, from: tx.from, to: args.to, amount: want.display, block: Number(receipt.blockNumber), chain_id: PAY_CHAIN.id, explorer: `${PAY_CHAIN.explorer}/tx/${hash}` };
  putBlob("result_" + actionId, result);
  append({ kind: "execution", session: st.entry.session, tool_name: "pay_onchain", args_hash: st.entry.args_hash, result_hash: hashJson(result), risk_tier: st.entry.risk_tier, links: { tool_call: actionId, approval: approvalId } });
  return result;
}
