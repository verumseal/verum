// Owner studio wallet tools: the token price on its Pons curve in dollars, a
// dollar-sized buyback that buys on the curve through the Pons router and delivers straight to the dead address
// (one transaction), a pre-check for dev burns, and on-chain checks before anything is logged.
// The owner's own browser wallet signs everything; the engine never holds a key here.
import { createPublicClient, http, defineChain, parseAbi, encodeFunctionData, decodeFunctionResult, formatEther, formatUnits, parseEther, parseUnits, getAddress, isAddress, pad, zeroAddress, zeroHash, erc20Abi, type Hex } from "viem";
import { PAY_CHAIN } from "./onchain.ts";

const chain = defineChain({ id: PAY_CHAIN.id, name: PAY_CHAIN.name, nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [PAY_CHAIN.rpc] } } });
const client = createPublicClient({ chain, transport: http(PAY_CHAIN.rpc, { timeout: 20_000, retryCount: 2 }) });

// Robinhood Chain contracts (Pons v2 from docs.ponsfamily.com/v2#contracts, Uniswap v3 QuoterV2, USDG, WETH)
export const ADDR = {
  ponsFactory: getAddress("0x7eD598BcEf8bd9Edd8C97A195C6d13f40801EC7e"),
  // Pons V3 launcher (found from the 17 Dec 2026 launch tx). V3 tokens have no bonding curve: they trade in a pool.
  ponsV3: getAddress("0x134216de473810945cd63d6c874e7a5c42e64ced"),
  // every Pons buy goes through this router; a curve buy with ETH is one step of kind 27
  router: getAddress("0x65050A9b7E5075A2bA5cED7b1b64EE66262c40Dc"),
  quoter: getAddress("0x33e885ed0ec9bf04ecfb19341582aadcb4c8a9e7"),
  weth: getAddress("0x0Bd7D308f8E1639FAb988df18A8011f41EAcAD73"),
  usdg: getAddress("0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168"),
  dead: getAddress("0x000000000000000000000000000000000000dEaD"),
};
const FACTORY = parseAbi(["function getLaunchedToken(address token) view returns ((address token,address curve,address deployer,address creatorFeeRecipient,address pairToken,uint256 graduationThreshold,uint256 initialLiquidity,uint24 poolFee,int24 tickSpacing,uint16 creatorTaxBps,bool buybackEnabled,uint8 phase,uint256 sweptQuote,uint256 sweptTokens,bool exists))"]);
const CURVE = parseAbi([
  "function getReserves() view returns (uint256 quoteReserve, uint256 tokenReserve)",
  "function graduated() view returns (bool)",
  "function feeBps() view returns (uint256)",
  "function creatorTaxBps() view returns (uint256)",
]);
const ROUTER = parseAbi(["function swap((uint8 kind,address a1,address a2,address a3,uint24 fee,int24 tick,address a4,bytes extra,address a5,bytes32 b32)[] steps,address recipient,uint256 amountIn,uint256 minOut,uint256 deadline) payable returns (uint256)"]);
const QUOTER = parseAbi(["function quoteExactInputSingle((address tokenIn,address tokenOut,uint256 amountIn,uint24 fee,uint160 sqrtPriceLimitX96)) returns (uint256 amountOut,uint160 sqrtPriceX96After,uint32 initializedTicksCrossed,uint256 gasEstimate)"]);
const TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const SLIPPAGE_BPS = 500n; // 5%
const bad = (m: string) => Object.assign(new Error(m), { status: 400 });

// ---- ETH price in dollars from the WETH/USDG pool (buy side, ~$100), cached for a minute ----
let eth = { at: 0, ask: 0, fee: 0 };
async function quote(tokenIn: string, tokenOut: string, amountIn: bigint, fee: number): Promise<bigint> {
  const data = encodeFunctionData({ abi: QUOTER, functionName: "quoteExactInputSingle", args: [{ tokenIn: tokenIn as Hex, tokenOut: tokenOut as Hex, amountIn, fee, sqrtPriceLimitX96: 0n }] });
  const r = await client.call({ to: ADDR.quoter, data });
  return (decodeFunctionResult({ abi: QUOTER, functionName: "quoteExactInputSingle", data: r.data! }) as any)[0];
}
export async function ethUsd(): Promise<number | null> {
  if (eth.ask && Date.now() - eth.at < 60_000) return eth.ask;
  const usdIn = parseUnits("100", 6);
  for (const fee of eth.fee ? [eth.fee] : [500, 3000, 100, 10000]) {
    try {
      const got = await quote(ADDR.usdg, ADDR.weth, usdIn, fee);
      const units = Number(formatEther(got));
      if (units > 0) { eth = { at: Date.now(), ask: 100 / units, fee }; return eth.ask; }
    } catch {}
  }
  return eth.ask || null;
}

// ---- the launched token ----
let launched: { ca: string; curve: Hex; deployer: string; dec: number } | null = null;
async function launchInfo(ca: string) {
  if (!ca) throw bad("Save the CA first (step 1).");
  if (launched?.ca === ca) return launched;
  const [lt, dec] = await Promise.all([
    client.readContract({ address: ADDR.ponsFactory, abi: FACTORY, functionName: "getLaunchedToken", args: [ca as Hex] }).catch(() => null) as Promise<any>,
    client.readContract({ address: ca as Hex, abi: erc20Abi, functionName: "decimals" }).catch(() => 18),
  ]);
  if (!lt || !lt.exists) {
    // the V3 record has a different layout, so read the raw words: word 0 is the token address
    const raw = await client.call({ to: ADDR.ponsV3, data: encodeFunctionData({ abi: FACTORY, functionName: "getLaunchedToken", args: [ca as Hex] }) }).catch(() => null);
    const word0 = raw?.data && raw.data.length >= 66 ? "0x" + raw.data.slice(26, 66) : "";
    if (isAddress(word0) && getAddress(word0) === getAddress(ca)) throw bad("This is a Pons V3 token. V3 tokens trade in a pool, not on a bonding curve, so the studio cannot show the curve price or build a curve buyback. Dev burns and the burn log still work; check price on the Pons page.");
    throw bad("This CA is not a Pons token.");
  }
  launched = { ca, curve: getAddress(lt.curve), deployer: getAddress(lt.deployer), dec: Number(dec ?? 18) };
  return launched;
}
async function curveState(curve: Hex) {
  const [r, fee, tax, grad] = await Promise.all([
    client.readContract({ address: curve, abi: CURVE, functionName: "getReserves" }),
    client.readContract({ address: curve, abi: CURVE, functionName: "feeBps" }).catch(() => 100n),
    client.readContract({ address: curve, abi: CURVE, functionName: "creatorTaxBps" }).catch(() => 0n),
    client.readContract({ address: curve, abi: CURVE, functionName: "graduated" }).catch(() => false),
  ]);
  return { q: r[0], t: r[1], feeBps: Number(fee), taxBps: Number(tax), graduated: !!grad };
}
const buyOut = (s: { q: bigint; t: bigint; feeBps: number; taxBps: number }, wei: bigint) => {
  const net = (wei * BigInt(10_000 - s.feeBps - s.taxBps)) / 10_000n;
  return (s.t * net) / (s.q + net);
};

/** price of one token on its curve, in ETH and dollars */
export async function tokenMarket(ca: string) {
  const L = await launchInfo(ca);
  const st = await curveState(L.curve);
  const priceEth = Number(formatEther(st.q)) / Number(formatUnits(st.t, L.dec));
  const e = await ethUsd();
  return { ca: L.ca, curve: L.curve, deployer: L.deployer, router: ADDR.router, decimals: L.dec, graduated: st.graduated, priceEth, priceUsd: e ? priceEth * e : null, ethUsd: e, feeBps: st.feeBps, taxBps: st.taxBps };
}

/** Build a buyback of `usd` dollars: buy on the curve, recipient = the dead address. */
export async function buybackQuote(ca: string, b: any) {
  const usd = Number(b?.usd);
  if (!(usd >= 1 && usd <= 5000)) throw bad("Enter an amount between $1 and $5,000.");
  const m = await tokenMarket(ca);
  if (m.graduated) throw bad("The token graduated off its Pons curve, so curve buybacks are closed. Ask Claude to add the DEX route.");
  if (!m.ethUsd) throw bad("No ETH price yet. Try again in a minute.");
  const want = parseEther((usd / m.ethUsd).toFixed(18));
  const st = await curveState(m.curve);
  const step = { kind: 27, a1: zeroAddress, a2: m.ca as Hex, a3: m.curve, fee: 0, tick: 0, a4: zeroAddress, extra: pad("0x01", { size: 32 }), a5: zeroAddress, b32: zeroHash };
  const deadline = BigInt(Math.floor(Date.now() / 1000) + 900);
  let out = buyOut(st, want), simulated = false, simError: string | null = null;
  const from = String(b?.from || "");
  if (isAddress(from)) {
    try {
      const r = await client.call({ account: from as Hex, to: ADDR.router, value: want, data: encodeFunctionData({ abi: ROUTER, functionName: "swap", args: [[step], ADDR.dead, want, 0n, deadline] }) });
      out = decodeFunctionResult({ abi: ROUTER, functionName: "swap", data: r.data! }) as bigint;
      simulated = true;
    } catch (e: any) { simError = String(e?.shortMessage || e?.message || e).slice(0, 200); }
  }
  const min = (out * (10_000n - SLIPPAGE_BPS)) / 10_000n;
  return {
    to: ADDR.router, value: "0x" + want.toString(16), data: encodeFunctionData({ abi: ROUTER, functionName: "swap", args: [[step], ADDR.dead, want, min, deadline] }),
    usd, eth: formatEther(want), ethUsd: m.ethUsd, tokens: formatUnits(out, m.decimals), minTokens: formatUnits(min, m.decimals),
    slippagePct: Number(SLIPPAGE_BPS) / 100, priceUsd: m.priceUsd, simulated, simError,
  };
}

/** Check a buyback tx on chain (sent to the Pons router, succeeded, the token landed at the dead address). */
export async function readBuyback(ca: string, rawTx: unknown) {
  const tx = String(rawTx || "").trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(tx)) throw bad("That is not a transaction hash.");
  const L = await launchInfo(ca);
  const [r, t] = await Promise.all([client.getTransactionReceipt({ hash: tx as Hex }).catch(() => null), client.getTransaction({ hash: tx as Hex }).catch(() => null)]);
  if (!r || !t) throw bad("Transaction not found yet. Wait a few seconds and try again.");
  if (r.status !== "success") throw bad("This transaction failed on chain. Only gas was spent, nothing was bought.");
  if ((t.to || "").toLowerCase() !== ADDR.router.toLowerCase()) throw bad("This is not a Pons buy transaction.");
  const deadTopic = pad(ADDR.dead.toLowerCase() as Hex, { size: 32 }).toLowerCase();
  const logs = r.logs.filter((l) => l.address.toLowerCase() === L.ca.toLowerCase() && l.topics[0] === TRANSFER && l.topics[2]?.toLowerCase() === deadTopic);
  if (!logs.length) throw bad("This buy did not send the token to the dead address.");
  const amount = logs.reduce((a, l) => a + BigInt(l.data), 0n);
  const spentEth = formatEther(t.value);
  const e = await ethUsd();
  const block = await client.getBlock({ blockNumber: r.blockNumber }).catch(() => null);
  return { tx: tx.toLowerCase(), amount: formatUnits(amount, L.dec), to: ADDR.dead, from: getAddress(t.from), block: Number(r.blockNumber),
    at: block ? Number(block.timestamp) * 1000 : Date.now(), kind: "buyback" as const, eth: spentEth, usd: e ? +(Number(spentEth) * e).toFixed(2) : null };
}

/** Before the owner signs a dev burn: enough tokens, some ETH for gas, and the transfer would not revert. */
export async function burnCheck(ca: string, b: any) {
  if (!ca) throw bad("Save the CA first (step 1).");
  const from = String(b?.from || ""), amount = String(b?.amount || "");
  if (!isAddress(from) || !/^\d{1,78}$/.test(amount)) throw bad("Bad request.");
  try {
    const [held, wei] = await Promise.all([
      client.readContract({ address: ca as Hex, abi: erc20Abi, functionName: "balanceOf", args: [from as Hex] }),
      client.getBalance({ address: from as Hex }),
    ]);
    if (BigInt(amount) > held) return { ok: false, reason: "balance", held: held.toString() };
    if (wei === 0n) return { ok: false, reason: "gas" };
    try { await client.call({ account: from as Hex, to: ca as Hex, data: encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [ADDR.dead, BigInt(amount)] }) }); }
    catch (e: any) { return { ok: false, reason: "revert", detail: String(e?.shortMessage || e?.message || e).slice(0, 160) }; }
    return { ok: true, held: held.toString(), eth: wei.toString() };
  } catch { return { ok: null, reason: "network" }; }
}

/** tokens sitting at the dead address right now (all burns, by anyone) */
export async function deadBalance(ca: string): Promise<string | null> {
  if (!ca) return null;
  try {
    const [d, dec] = await Promise.all([
      client.readContract({ address: ca as Hex, abi: erc20Abi, functionName: "balanceOf", args: [ADDR.dead] }),
      client.readContract({ address: ca as Hex, abi: erc20Abi, functionName: "decimals" }).catch(() => 18),
    ]);
    return formatUnits(d, Number(dec));
  } catch { return null; }
}
