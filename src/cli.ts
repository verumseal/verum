// verum CLI
//   npm run cli -- verify <action_id>          check one receipt end to end
//   npm run cli -- replay <action_id> [--drop m3,m4]
//   npm run cli -- chain                       verify the whole hash chain
//   npm run cli -- seal                        seal closed periods now (and retry anchors)
//   npm run cli -- shred <action_id>           delete the args (crypto-shred); hashes stay
//   npm run cli -- deploy-local                deploy SealAnchor to a local Hardhat node and wire it up
//   npm run cli -- deploy [--yes]              deploy SealAnchor to a real chain (default: Robinhood Chain mainnet, 4663).
//                                              Key from ANCHOR_PRIVATE_KEY. Without --yes it only checks balance and cost.
// verify/chain/seal/shred work on the data directory directly; replay needs the server running.
import { readFileSync, writeFileSync, existsSync, copyFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { createPublicClient, createWalletClient, http, defineChain, formatEther, encodeDeployData, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { DATA, shredBlob } from "./store.ts";
import { verifyChain } from "./recorder.ts";
import { verifyReceipt } from "./verifier.ts";
import { sealDue, retryAnchors, ANCHOR_ABI, workspaceId } from "./sealer.ts";
import { argsRef } from "./gateway.ts";
import { PKG_ROOT } from "./paths.ts";

const [cmd, arg, ...rest] = process.argv.slice(2);
const URL_ = process.env.VERUM_URL || "http://localhost:5940";
const mark = { ok: "✓", fail: "✗", pending: "…", skipped: "-" } as const;

switch (cmd) {
  case "verify": {
    if (!arg) throw new Error("usage: verify <action_id>");
    const r = await verifyReceipt(arg);
    for (const c of r.checks) console.log(`${mark[c.status]} ${c.name.padEnd(16)} ${c.detail}`);
    console.log(r.valid ? "\nVALID" : "\nNOT VALID");
    process.exit(r.valid ? 0 : 1);
  }
  case "replay": {
    if (!arg) throw new Error("usage: replay <action_id> [--drop m3,m4]");
    const i = rest.indexOf("--drop"), drop = i >= 0 ? rest[i + 1].split(",") : [];
    const r = await fetch(`${URL_}/api/replay/${arg}`, { method: "POST", body: JSON.stringify({ drop }) });
    const out: any = await r.json();
    if (!r.ok) { console.error(out.error); process.exit(1); }
    console.log(`mode: ${out.mode} (${out.note})`);
    if (drop.length) console.log(`dropped: ${drop.join(", ")}`);
    console.log(`original: ${JSON.stringify(out.original.decision)}`);
    console.log(`replay:   ${JSON.stringify(out.replay.decision)}`);
    console.log(out.summary);
    break;
  }
  case "chain": {
    const r = verifyChain();
    console.log(r.ok ? `✓ chain intact, ${r.count} receipts` : `✗ broken at seq ${r.broken_at}: ${r.reason}`);
    process.exit(r.ok ? 0 : 1);
  }
  case "seal": {
    console.log(JSON.stringify({ sealed: await sealDue(), anchored: await retryAnchors() }, null, 2));
    break;
  }
  case "shred": {
    if (!arg) throw new Error("usage: shred <action_id>");
    console.log(shredBlob(argsRef(arg)) ? "args shredded; the receipt hash still verifies" : "nothing to shred");
    break;
  }
  case "deploy-local": {
    // Hardhat's first default account. It is a public test key: never use it on a real network.
    const KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" as Hex;
    const rpc = arg || "http://127.0.0.1:8545";
    const art = JSON.parse(readFileSync(join(PKG_ROOT, "contracts/artifacts/contracts/SealAnchor.sol/SealAnchor.json"), "utf8"));
    const chain = defineChain({ id: 31337, name: "hardhat", nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [rpc] } } });
    const account = privateKeyToAccount(KEY);
    const wc = createWalletClient({ account, chain, transport: http(rpc) }), pc = createPublicClient({ chain, transport: http(rpc) });
    const hash = await wc.deployContract({ abi: art.abi, bytecode: art.bytecode });
    const address = (await pc.waitForTransactionReceipt({ hash })).contractAddress!;
    await pc.waitForTransactionReceipt({ hash: await wc.writeContract({ address, abi: ANCHOR_ABI, functionName: "registerWorkspace", args: [workspaceId, account.address] }) });
    writeFileSync(join(DATA, "anchor.json"), JSON.stringify({ rpc, address, key: KEY, chainId: 31337, note: "local Hardhat node only" }, null, 2), { mode: 0o600 });
    console.log(`SealAnchor deployed at ${address}, workspace registered, data/anchor.json written. The running server uses it from the next seal.`);
    break;
  }
  case "deploy": {
    const HARDHAT_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const rpc = process.env.ANCHOR_RPC_URL || "https://rpc.mainnet.chain.robinhood.com";
    const chainId = Number(process.env.ANCHOR_CHAIN_ID || 4663);
    // key: ANCHOR_PRIVATE_KEY, or a file you write yourself (data/deployer.key) so the key never appears in a command line
    const keyFile = process.env.ANCHOR_PRIVATE_KEY_FILE || join(DATA, "deployer.key");
    let key = (process.env.ANCHOR_PRIVATE_KEY || (existsSync(keyFile) ? readFileSync(keyFile, "utf8") : "")).trim();
    if (!key) throw new Error(`put the private key of a fresh wallet (a little ETH for gas) in ${keyFile}, or set ANCHOR_PRIVATE_KEY`);
    if (!key.startsWith("0x")) key = "0x" + key;
    if (key.toLowerCase() === HARDHAT_KEY) throw new Error("that is Hardhat's public test key: anything sent to it on a real chain gets stolen");
    const chain = defineChain({ id: chainId, name: "anchor", nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [rpc] } } });
    const pc = createPublicClient({ chain, transport: http(rpc) });
    const live = await pc.getChainId();
    if (live !== chainId) throw new Error(`RPC reports chain ${live}, expected ${chainId}`);
    const account = privateKeyToAccount(key as Hex);
    const art = JSON.parse(readFileSync(join(PKG_ROOT, "contracts/artifacts/contracts/SealAnchor.sol/SealAnchor.json"), "utf8"));
    const [bal, gasPrice] = await Promise.all([pc.getBalance({ address: account.address }), pc.getGasPrice()]);
    const deployGas = await pc.estimateGas({ account: account.address, data: encodeDeployData({ abi: art.abi, bytecode: art.bytecode }) });
    const registerGas = 120000n, anchorGas = 90000n; // register writes one struct; each anchor writes one root
    const deployCost = ((deployGas + registerGas) * gasPrice * 12n) / 10n, perAnchor = anchorGas * gasPrice;
    console.log(`chain        ${chainId} via ${rpc}`);
    console.log(`wallet       ${account.address}`);
    console.log(`balance      ${formatEther(bal)} ETH`);
    console.log(`gas price    ${(Number(gasPrice) / 1e9).toFixed(4)} gwei`);
    console.log(`deploy cost  ~${formatEther(deployCost)} ETH (deploy + register workspace, +20%)`);
    console.log(`per seal     ~${formatEther(perAnchor)} ETH, ~${formatEther(perAnchor * 24n)} ETH a day at 1 h periods`);
    if (bal < deployCost) throw new Error("balance too low for the deploy");
    if (![arg, ...rest].includes("--yes")) { console.log("\ndry run: nothing sent. Run again with --yes to deploy."); break; }
    const wc = createWalletClient({ account, chain, transport: http(rpc) });
    const hash = await wc.deployContract({ abi: art.abi, bytecode: art.bytecode });
    console.log("deploy tx    " + hash);
    const rc = await pc.waitForTransactionReceipt({ hash });
    if (rc.status !== "success" || !rc.contractAddress) throw new Error("deploy reverted: " + hash);
    const address = rc.contractAddress;
    const reg = await wc.writeContract({ address, abi: ANCHOR_ABI, functionName: "registerWorkspace", args: [workspaceId, account.address] });
    const rr = await pc.waitForTransactionReceipt({ hash: reg });
    if (rr.status !== "success") throw new Error("registerWorkspace reverted: " + reg);
    const f = join(DATA, "anchor.json");
    if (existsSync(f)) copyFileSync(f, join(DATA, `anchor.before-${Date.now()}.json`));
    writeFileSync(f, JSON.stringify({ rpc, address, key, chainId, note: "real chain: this file holds the anchor wallet key" }, null, 2), { mode: 0o600 });
    console.log(`SealAnchor  ${address}\nregister tx  ${reg}\ndata/anchor.json now points at chain ${chainId}. Restart the server.`);
    break;
  }
  case "deploy-token": {
    // VerumToken (Verum Seal, VSEAL): fixed 1e9 supply minted once to the recipient, burnable, no owner.
    // Same chain and key as `deploy`. Recipient: TOKEN_RECIPIENT, else the deployer wallet.
    const rpc = process.env.ANCHOR_RPC_URL || "https://rpc.mainnet.chain.robinhood.com";
    const chainId = Number(process.env.ANCHOR_CHAIN_ID || 4663);
    const keyFile = process.env.ANCHOR_PRIVATE_KEY_FILE || join(DATA, "deployer.key");
    let key = (process.env.ANCHOR_PRIVATE_KEY || (existsSync(keyFile) ? readFileSync(keyFile, "utf8") : "")).trim();
    if (!key) throw new Error(`no deployer key: ${keyFile}`);
    if (!key.startsWith("0x")) key = "0x" + key;
    const chain = defineChain({ id: chainId, name: "anchor", nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [rpc] } } });
    const pc = createPublicClient({ chain, transport: http(rpc) });
    if ((await pc.getChainId()) !== chainId) throw new Error("RPC is on a different chain");
    const account = privateKeyToAccount(key as Hex);
    const recipient = (process.env.TOKEN_RECIPIENT || account.address) as Hex;
    if (!/^0x[0-9a-fA-F]{40}$/.test(recipient)) throw new Error("TOKEN_RECIPIENT is not an address");
    const art = JSON.parse(readFileSync(join(PKG_ROOT, "contracts/artifacts/contracts/VerumToken.sol/VerumToken.json"), "utf8"));
    const [bal, gasPrice] = await Promise.all([pc.getBalance({ address: account.address }), pc.getGasPrice()]);
    const gas = await pc.estimateGas({ account: account.address, data: encodeDeployData({ abi: art.abi, bytecode: art.bytecode, args: [recipient] }) });
    const cost = (gas * gasPrice * 12n) / 10n;
    console.log(`token        Verum Seal (VSEAL), 1,000,000,000 fixed, burnable, no owner`);
    console.log(`chain        ${chainId} via ${rpc}`);
    console.log(`deployer     ${account.address} (${formatEther(bal)} ETH)`);
    console.log(`supply to    ${recipient}`);
    console.log(`deploy cost  ~${formatEther(cost)} ETH`);
    if (bal < cost) throw new Error("balance too low for the deploy");
    if (![arg, ...rest].includes("--yes")) { console.log("\ndry run: nothing sent. Run again with --yes to deploy."); break; }
    const wc = createWalletClient({ account, chain, transport: http(rpc) });
    const hash = await wc.deployContract({ abi: art.abi, bytecode: art.bytecode, args: [recipient] });
    console.log("deploy tx    " + hash);
    const rc = await pc.waitForTransactionReceipt({ hash });
    if (rc.status !== "success" || !rc.contractAddress) throw new Error("deploy reverted: " + hash);
    const address = rc.contractAddress;
    const read = (functionName: string, args: any[] = []) => pc.readContract({ address, abi: art.abi, functionName, args }) as Promise<any>;
    const [name, symbol, supply, held] = await Promise.all([read("name"), read("symbol"), read("totalSupply"), read("balanceOf", [recipient])]);
    writeFileSync(join(DATA, "token.json"), JSON.stringify({ chainId, address, tx: hash, name, symbol, totalSupply: supply.toString(), recipient }, null, 2));
    console.log(`VSEAL at    ${address}\nread back    ${name} / ${symbol}, supply ${formatEther(supply)}, recipient holds ${formatEther(held)}`);
    break;
  }
  case "admin-password": {
    // the site admin password (landing CA panel at /admin/). Read from stdin so it never shows in the process list.
    const { setAdminPassword } = await import("./admin.ts");
    const pw = (await new Promise<string>((ok) => { let s = ""; process.stdin.on("data", (d) => (s += d)).on("end", () => ok(s)); })).trim();
    setAdminPassword(pw);
    console.log("admin password set (only a scrypt hash is stored in data/admin.json)");
    break;
  }
  default:
    console.log(`verum CLI
  verum verify <action_id>          check one receipt end to end
  verum replay <action_id> [--drop m3,m4]
  verum chain                       verify the whole hash chain
  verum seal                        seal closed periods now (and retry anchors)
  verum shred <action_id>           delete the args (crypto-shred); hashes stay
  verum deploy-local                deploy SealAnchor to a local Hardhat node and wire it up
  verum deploy [--yes]              deploy SealAnchor to a real chain (key from ANCHOR_PRIVATE_KEY)
verify/chain/seal/shred work on the data directory directly; replay needs the server running.
Server: verum-server · MCP tools: verum-mcp · Docs: https://github.com/verumseal/verum`);
}
