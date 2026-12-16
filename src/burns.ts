// Dev burns, checked on chain before they show on the site. The owner burns from their own wallet; the admin
// panel only takes the transaction hash. We read the receipt and count every Transfer of the token (the saved CA)
// to a dead address in it. Nothing is signed here and no key is held.
import { createPublicClient, http, defineChain, formatUnits, getAddress, erc20Abi, type Hex } from "viem";
import { PAY_CHAIN } from "./onchain.ts";

const chain = defineChain({ id: PAY_CHAIN.id, name: PAY_CHAIN.name, nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [PAY_CHAIN.rpc] } } });
const client = () => createPublicClient({ chain, transport: http(PAY_CHAIN.rpc, { timeout: 20_000, retryCount: 2 }) });

const TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const DEAD = new Set(["0x000000000000000000000000000000000000dead", "0x0000000000000000000000000000000000000000"]);
const topicAddr = (t?: string) => (t ? "0x" + t.slice(-40).toLowerCase() : "");

export type Burn = { tx: string; amount: string; to: string; from: string; block: number; at: number; kind?: "dev" | "buyback"; eth?: string; usd?: number | null };
export const EXPLORER = PAY_CHAIN.explorer;

/** Read a burn tx on chain: it must have succeeded and moved the CA token to a dead address. */
export async function readBurn(ca: string, rawTx: string): Promise<Burn> {
  const tx = String(rawTx || "").trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(tx)) throw new Error("That is not a transaction hash (0x + 64 hex characters).");
  if (!ca) throw new Error("Save the CA first, then log the burn.");
  const c = client();
  const r = await c.getTransactionReceipt({ hash: tx as Hex }).catch(() => null);
  if (!r) throw new Error(`Transaction not found on ${PAY_CHAIN.name} yet. Wait a few seconds and try again.`);
  if (r.status !== "success") throw new Error("This transaction failed on chain. Nothing was burned.");
  const token = ca.toLowerCase();
  const logs = r.logs.filter((l) => l.address.toLowerCase() === token && l.topics[0] === TRANSFER && DEAD.has(topicAddr(l.topics[2])));
  if (!logs.length) throw new Error("This transaction did not send the token to the dead address.");
  const decimals = await c.readContract({ address: getAddress(ca), abi: erc20Abi, functionName: "decimals" }).catch(() => 18);
  const raw = logs.reduce((a, l) => a + BigInt(l.data), 0n);
  const block = await c.getBlock({ blockNumber: r.blockNumber }).catch(() => null);
  return {
    tx: tx.toLowerCase(), amount: formatUnits(raw, Number(decimals)), to: getAddress(topicAddr(logs[0].topics[2])),
    from: getAddress(topicAddr(logs[0].topics[1])), block: Number(r.blockNumber), at: block ? Number(block.timestamp) * 1000 : Date.now(),
  };
}
