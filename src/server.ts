// Verum server: landing + dashboard, LLM proxy, tool gateway, approvals with passkeys, seals, verify, replay.
// Listens on 127.0.0.1. The dashboard and its API need a passkey sign-in; /api/public/* is open and read-only.
// Behind a public reverse proxy set VERUM_REQUIRE_TOKEN=1 so the model proxy also needs the gateway token.
import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve, extname, normalize } from "node:path";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { generateRegistrationOptions, verifyRegistrationResponse, generateAuthenticationOptions, verifyAuthenticationResponse } from "@simplewebauthn/server";
import { db, DATA, getBlob, kvGet, kvSet, shredBlob } from "./store.ts";
import { getEntry, listEntries, verifyChain } from "./recorder.ts";
import { walletTx, walletPaid, onchainState } from "./gateway.ts";
import { runTool, decideAndRun, toolList, getApproval, issueChallenge, consumeChallenge, listApprovals, openArgs, argsRef } from "./gateway.ts";
import { createSession, sessionFrom, endSession, sessionCookie, clearCookie, setupCode, setupCodeOk, passkeyCount, rateLimited } from "./auth.ts";
import { policyText, savePolicy } from "./policy.ts";
import { sealDue, retryAnchors, listSeals, sealerPubHex, PERIOD_SEC, anchorConfig, workspaceId, readAnchoredRoot } from "./sealer.ts";
import { verifyReceipt, proofFor } from "./verifier.ts";
import { handleMessages, mockRespond, mockSSE, replay, PORT } from "./proxy.ts";
import { PKG_ROOT } from "./paths.ts";
import { adminEnabled, adminPasswordOk, createAdminSession, adminFrom, endAdminSession, adminCookie, clearAdminCookie, getSite, saveSite, addBurn, addBuyback, removeBurn, burnedTotal } from "./admin.ts";
import { tokenMarket, buybackQuote, burnCheck, deadBalance } from "./studio.ts";
import { EXPLORER as BURN_EXPLORER } from "./burns.ts";
import { parseMemories } from "./memory.ts";

const WEB = resolve(process.env.VERUM_WEB || join(PKG_ROOT, "web"));
const RP_ID = process.env.RP_ID || "localhost";
const ORIGIN = process.env.ORIGIN || `http://localhost:${PORT}`;
const SECURE = ORIGIN.startsWith("https://");
const REQUIRE_TOKEN = process.env.VERUM_REQUIRE_TOKEN === "1";
const EXPLORER = process.env.VERUM_EXPLORER || "https://robinhoodchain.blockscout.com";
const TYPES: Record<string, string> = { ".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".webp": "image/webp", ".json": "application/json", ".md": "text/markdown; charset=utf-8", ".mp4": "video/mp4", ".txt": "text/plain; charset=utf-8", ".xml": "application/xml", ".webmanifest": "application/manifest+json" };

// Shared secret between the MCP server and this gateway (both read data/gateway.token).
const TOKEN_FILE = join(DATA, "gateway.token");
if (!existsSync(TOKEN_FILE)) writeFileSync(TOKEN_FILE, randomBytes(24).toString("hex"), { mode: 0o600 });
const GATEWAY_TOKEN = readFileSync(TOKEN_FILE, "utf8").trim();
const tokenOk = (t: unknown) => typeof t === "string" && t.length === GATEWAY_TOKEN.length && timingSafeEqual(Buffer.from(t), Buffer.from(GATEWAY_TOKEN));

// on-chain lookups for the public page, cached: a confirmed root never changes, a miss is retried after 10 minutes
const chainSeen = new Map<number, { ok: boolean; at: number }>();
async function onChain(period: number, root: string): Promise<boolean> {
  const c = chainSeen.get(period);
  if (c && (c.ok || Date.now() - c.at < 600_000)) return c.ok;
  let ok = false;
  try { const r = await readAnchoredRoot(period); ok = !!r && r.root.toLowerCase().replace(/^0x/, "") === String(root).toLowerCase().replace(/^0x/, ""); } catch { return false; }
  chainSeen.set(period, { ok, at: Date.now() });
  return ok;
}
// the client address: nginx on the same host passes the real one in x-real-ip
const clientIp = (req: any) => { const r = req.socket.remoteAddress || ""; return (/^(::1|127\.|::ffff:127\.)/.test(r) && req.headers["x-real-ip"]) || r; };
const json = (res: any, code: number, v: unknown) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(v)); };
async function readBody(req: any, limit = 4_000_000): Promise<any> {
  let n = 0; const chunks: Buffer[] = [];
  for await (const c of req) { n += c.length; if (n > limit) throw Object.assign(new Error("body too large"), { status: 413 }); chunks.push(c); }
  const s = Buffer.concat(chunks).toString();
  return s ? JSON.parse(s) : {};
}

// What a receipt looks like to the dashboard: the chain entry plus decrypted context, if not shredded.
function detail(actionId: string) {
  const st = getEntry(actionId);
  if (!st) return null;
  const e = st.entry, out: any = { ...st };
  if (e.kind === "tool_call") { try { out.args = openArgs(actionId); } catch (err: any) { out.args_error = err.message; } }
  const llmId = e.kind === "llm_call" ? e.action_id : e.links.llm_call || (e.links.tool_call && getEntry(e.links.tool_call)?.entry.links.llm_call);
  if (llmId) {
    const llm = getEntry(llmId);
    const req = llm?.entry.memory_snapshot_id ? getBlob(llm.entry.memory_snapshot_id) : null;
    const resp = getBlob("resp_" + llmId);
    out.llm = { action_id: llmId, model: llm?.entry.model_id, memories: req ? parseMemories(req) : [], text: (resp?.content || []).filter((b: any) => b.type === "text").map((b: any) => b.text).join("\n"), shredded: !req };
  }
  const apr = db.prepare("SELECT id,status,created,decided FROM approvals WHERE action_id=?").get(e.kind === "tool_call" ? e.action_id : e.links.tool_call || "") as any;
  if (apr) out.approval_state = apr;
  const ex = db.prepare("SELECT action_id FROM entries WHERE kind='execution' AND json_extract(body,'$.links.tool_call')=?").get(e.action_id) as any;
  if (ex) out.execution = ex.action_id;
  return out;
}

const summary = (st: any) => ({ action_id: st.entry.action_id, seq: st.entry.seq, ts: st.entry.ts, kind: st.entry.kind, session: st.entry.session, tool: st.entry.tool_name, tier: st.entry.risk_tier, model: st.entry.model_id, reasons: st.entry.reasons, links: st.entry.links, approval: st.entry.approval, sealed: st.seal_period != null, entry_hash: st.entry_hash });

async function api(req: any, res: any, url: URL) {
  const p = url.pathname, m = req.method;
  let mm: RegExpMatchArray | null;

  // ---- proxy + mock model ----
  if ((p === "/v1/messages" || p === "/mock/v1/messages") && REQUIRE_TOKEN && !tokenOk(req.headers["x-verum-token"])) return json(res, 401, { error: "missing or wrong x-verum-token" });
  if (p === "/v1/messages" && m === "POST") return handleMessages(req, res, await readBody(req));
  if (p === "/mock/v1/messages" && m === "POST") {
    const body = await readBody(req), msg = mockRespond(body);
    if (body.stream) { res.writeHead(200, { "content-type": "text/event-stream" }); return res.end(mockSSE(msg)); }
    return json(res, 200, msg);
  }

  // ---- gateway (called by the MCP server) ----
  if ((mm = p.match(/^\/api\/tools\/(\w+)$/)) && m === "POST") {
    if (!tokenOk(req.headers["x-verum-token"])) return json(res, 401, { error: "missing or wrong gateway token" });
    const b = await readBody(req);
    return json(res, 200, await runTool(String(b.session || "default"), mm[1], b.args));
  }
  if (p === "/api/tools" && m === "GET" && (tokenOk(req.headers["x-verum-token"]) || sessionFrom(req))) return json(res, 200, toolList());

  // ---- public, read-only: anyone can check the seals and verify a receipt id ----
  if (p.startsWith("/api/public/")) {
    if (m !== "GET") return json(res, 405, { error: "read only" });
    if (rateLimited("pub:" + clientIp(req), 60)) return json(res, 429, { error: "too many requests, wait a minute" });
    if (p === "/api/public/site") {
      const s = getSite();
      return json(res, 200, { ca: s.ca, ticker: s.ticker, launch_url: s.launch_url, chart_url: s.chart_url, launch_at: s.launch_at || 0,
        burns: s.burns.map((b) => ({ tx: b.tx, amount: b.amount, at: b.at })), burned_total: burnedTotal(s), explorer: BURN_EXPLORER });
    }
    if (p === "/api/public/seals") {
      const a = anchorConfig(), chain = verifyChain();
      return json(res, 200, { pubkey: sealerPubHex(), period_sec: PERIOD_SEC, workspace_id: workspaceId, receipts: chain.count, chain_ok: chain.ok,
        anchor: a ? { address: a.address, chain_id: a.chainId, explorer: EXPLORER } : null,
        seals: await Promise.all(listSeals().map(async (x: any) => {
          // a seal counts as on-chain only if the configured contract holds this exact root (older ones went to a test chain)
          const on = x.anchor_tx ? await onChain(x.period_start, x.root) : false;
          return { period_start: x.period_start, count: x.count, first_seq: x.first_seq, last_seq: x.last_seq, root: x.root, anchor_tx: on ? x.anchor_tx : null, anchored: on };
        })) });
    }
    if ((mm = p.match(/^\/api\/public\/verify\/(act_\w+)$/))) {
      const v = await verifyReceipt(mm[1]), pr = proofFor(mm[1]);
      return json(res, 200, { ...v, sealed: pr?.seal ? { period_start: pr.seal.period_start, root: pr.seal.root, anchor_tx: pr.seal.anchor_tx || null } : null });
    }
    return json(res, 404, { error: "not found" });
  }

  // ---- sign in with a passkey ----
  if (p === "/api/auth/me" && m === "GET") return json(res, 200, { authenticated: sessionFrom(req), has_passkey: passkeyCount() > 0, setup_required: passkeyCount() === 0, origin: ORIGIN, rp_id: RP_ID });
  if (p === "/api/auth/options" && m === "POST") {
    if (rateLimited("login:" + clientIp(req), 20)) return json(res, 429, { error: "too many attempts, wait a minute" });
    const creds = db.prepare("SELECT id, transports FROM credentials").all() as any[];
    if (!creds.length) return json(res, 409, { error: "No passkey yet. Use the setup code to create the first one." });
    const o = await generateAuthenticationOptions({ rpID: RP_ID, userVerification: "required", allowCredentials: creds.map((c) => ({ id: c.id, transports: c.transports ? JSON.parse(c.transports) : undefined })) });
    const lid = randomBytes(12).toString("hex");
    kvSet("login:" + lid, JSON.stringify({ c: o.challenge, exp: Date.now() + 5 * 60_000 }));
    return json(res, 200, { login_id: lid, options: o });
  }
  if (p === "/api/auth/login" && m === "POST") {
    if (rateLimited("login:" + clientIp(req), 20)) return json(res, 429, { error: "too many attempts, wait a minute" });
    const b = await readBody(req), key = "login:" + String(b.login_id || ""), ch = JSON.parse(kvGet(key) || "null");
    db.prepare("DELETE FROM kv WHERE k=?").run(key);
    if (!ch || Date.now() > ch.exp) return json(res, 400, { error: "sign-in request expired, try again" });
    const cred = db.prepare("SELECT * FROM credentials WHERE id=?").get(b.response?.id) as any;
    if (!cred) return json(res, 400, { error: "unknown passkey" });
    const v = await verifyAuthenticationResponse({ response: b.response, expectedChallenge: ch.c, expectedOrigin: ORIGIN, expectedRPID: RP_ID, requireUserVerification: true, credential: { id: cred.id, publicKey: Buffer.from(cred.public_key, "base64url"), counter: cred.counter } });
    if (!v.verified) return json(res, 400, { error: "passkey signature did not verify" });
    db.prepare("UPDATE credentials SET counter=? WHERE id=?").run(v.authenticationInfo.newCounter, cred.id);
    res.setHeader("set-cookie", sessionCookie(createSession(), SECURE));
    return json(res, 200, { ok: true });
  }
  if (p === "/api/auth/logout" && m === "POST") { endSession(req); res.setHeader("set-cookie", clearCookie(SECURE)); return json(res, 200, { ok: true }); }

  // ---- site admin (password): only edits what the landing page shows ----
  if (p.startsWith("/api/admin/")) {
    if (m !== "GET" && req.headers.origin && req.headers.origin !== ORIGIN) return json(res, 403, { error: "cross-site request refused" });
    if (p === "/api/admin/login" && m === "POST") {
      const ip = clientIp(req);
      // a short password: few tries per client, and a cap for everyone together
      if (rateLimited("admin:" + ip, 5, 15 * 60_000) || rateLimited("admin:all", 30, 60 * 60_000)) return json(res, 429, { error: "Too many tries. Wait 15 minutes." });
      if (!adminEnabled()) return json(res, 503, { error: "No admin password is set on this server." });
      if (!adminPasswordOk((await readBody(req)).password)) return json(res, 401, { error: "Wrong password." });
      res.setHeader("set-cookie", adminCookie(createAdminSession(), SECURE));
      return json(res, 200, { ok: true });
    }
    if (p === "/api/admin/logout" && m === "POST") { endAdminSession(req); res.setHeader("set-cookie", clearAdminCookie(SECURE)); return json(res, 200, { ok: true }); }
    if (!adminFrom(req)) return json(res, 401, { error: "Sign in to the admin panel." });
    if (p === "/api/admin/site" && m === "GET") return json(res, 200, getSite());
    if (p === "/api/admin/site" && m === "PUT") return json(res, 200, saveSite({ ...getSite(), ...(await readBody(req)) }));
    if (p === "/api/admin/state" && m === "GET") {
      const s = getSite();
      return json(res, 200, { ...s, burned_total: burnedTotal(s), dead_balance: await deadBalance(s.ca), explorer: BURN_EXPLORER,
        engine: { seals: listSeals().length, last_seal: listSeals()[0]?.period_start ?? null, anchor: !!anchorConfig(),
          passkeys: (db.prepare("SELECT count(*) n FROM credentials").get() as any).n } });
    }
    if (p === "/api/admin/market" && m === "GET") return json(res, 200, await tokenMarket(getSite().ca));
    if (p === "/api/admin/buyback/quote" && m === "POST") return json(res, 200, await buybackQuote(getSite().ca, await readBody(req)));
    if (p === "/api/admin/buyback/record" && m === "POST") return json(res, 200, await addBuyback((await readBody(req)).tx));
    if (p === "/api/admin/burn-check" && m === "POST") return json(res, 200, await burnCheck(getSite().ca, await readBody(req)));
    if (p === "/api/admin/log" && m === "POST") { const b = await readBody(req); console.warn("[studio]", String(b?.step || "").slice(0, 40), String(b?.error || "").slice(0, 300), String(b?.wallet || "").slice(0, 40)); return json(res, 200, { ok: true }); }
    if (p === "/api/admin/burns" && m === "POST") return json(res, 200, await addBurn((await readBody(req)).tx));
    if (p === "/api/admin/burns" && m === "DELETE") return json(res, 200, removeBurn((await readBody(req)).tx));
    return json(res, 404, { error: "not found" });
  }

  // ---- everything below is the owner's dashboard ----
  const authed = sessionFrom(req);
  const isReg = p === "/api/passkey/register/options" || p === "/api/passkey/register/verify";
  if (!authed && !isReg) return json(res, 401, { error: "Sign in with your passkey.", auth: true });
  if (authed && m !== "GET" && req.headers.origin && req.headers.origin !== ORIGIN) return json(res, 403, { error: "cross-site request refused" });

  // ---- receipts ----
  if (p === "/api/entries" && m === "GET") return json(res, 200, listEntries({ kind: url.searchParams.get("kind") || undefined, session: url.searchParams.get("session") || undefined }).map(summary));
  if ((mm = p.match(/^\/api\/entries\/(act_\w+)$/)) && m === "GET") { const d = detail(mm[1]); return d ? json(res, 200, d) : json(res, 404, { error: "no such receipt" }); }
  if ((mm = p.match(/^\/api\/entries\/(act_\w+)\/proof$/))) { const d = proofFor(mm[1]); return d ? json(res, 200, d) : json(res, 404, { error: "no such receipt" }); }
  if ((mm = p.match(/^\/api\/verify\/(act_\w+)$/))) return json(res, 200, await verifyReceipt(mm[1]));
  if ((mm = p.match(/^\/api\/replay\/(act_\w+)$/)) && m === "POST") { const b = await readBody(req); return json(res, 200, await replay(mm[1], Array.isArray(b.drop) ? b.drop.map(String) : [])); }
  if ((mm = p.match(/^\/api\/shred\/(act_\w+)$/)) && m === "POST") return json(res, 200, { shredded: shredBlob(argsRef(mm[1])) });
  if (p === "/api/chain/verify") return json(res, 200, verifyChain());

  // ---- approvals ----
  if (p === "/api/approvals" && m === "GET") return json(res, 200, listApprovals(url.searchParams.get("status") || undefined).map((a) => ({ ...a, challenge: undefined })));
  if ((mm = p.match(/^\/api\/approvals\/(apr_\w+)$/)) && m === "GET") {
    const a = getApproval(mm[1]);
    if (!a) return json(res, 404, { error: "no such approval" });
    const act: any = detail(a.action_id);
    if (act?.entry?.tool_name === "pay_onchain") act.onchain = onchainState(a.action_id);
    return json(res, 200, { approval: { ...a, challenge: undefined, expires_in_ms: undefined }, action: act });
  }
  // pay_onchain: the exact transaction for the owner's wallet, then the hash it produced
  if ((mm = p.match(/^\/api\/approvals\/(apr_\w+)\/tx$/)) && m === "GET") return json(res, 200, await walletTx(mm[1]));
  if ((mm = p.match(/^\/api\/approvals\/(apr_\w+)\/paid$/)) && m === "POST") { const b = await readBody(req); return json(res, 200, await walletPaid(mm[1], String(b.hash || ""))); }
  if ((mm = p.match(/^\/api\/approvals\/(apr_\w+)\/options$/)) && m === "POST") {
    const creds = db.prepare("SELECT id, transports FROM credentials").all() as any[];
    if (!creds.length) return json(res, 409, { error: "No passkey registered yet. Register one on the Passkey page first." });
    const challenge = issueChallenge(mm[1]);
    const opts = await generateAuthenticationOptions({ rpID: RP_ID, challenge: new Uint8Array(challenge), userVerification: "required", allowCredentials: creds.map((c) => ({ id: c.id, transports: c.transports ? JSON.parse(c.transports) : undefined })) });
    return json(res, 200, opts);
  }
  if ((mm = p.match(/^\/api\/approvals\/(apr_\w+)\/(approve|reject)$/)) && m === "POST") {
    const b = await readBody(req);
    const expected = consumeChallenge(mm[1]);
    const cred = db.prepare("SELECT * FROM credentials WHERE id=?").get(b.response?.id) as any;
    if (!cred) return json(res, 400, { error: "unknown passkey" });
    const v = await verifyAuthenticationResponse({ response: b.response, expectedChallenge: expected, expectedOrigin: ORIGIN, expectedRPID: RP_ID, requireUserVerification: true, credential: { id: cred.id, publicKey: Buffer.from(cred.public_key, "base64url"), counter: cred.counter } });
    if (!v.verified) return json(res, 400, { error: "passkey signature did not verify" });
    db.prepare("UPDATE credentials SET counter=? WHERE id=?").run(v.authenticationInfo.newCounter, cred.id);
    return json(res, 200, await decideAndRun(mm[1], mm[2] === "approve" ? "approved" : "rejected", { credential_id: cred.id, assertion: b.response }));
  }

  // ---- passkeys ----
  if (p === "/api/passkey" && m === "GET") return json(res, 200, { count: (db.prepare("SELECT count(*) n FROM credentials").get() as any).n, rp_id: RP_ID, origin: ORIGIN });
  if (p === "/api/passkey/register/options" && m === "POST") {
    if (rateLimited("reg:" + clientIp(req), 10)) return json(res, 429, { error: "too many attempts, wait a minute" });
    if (!authed && !setupCodeOk((await readBody(req)).setup_code)) return json(res, 401, { error: passkeyCount() ? "Sign in to add another passkey." : "Wrong setup code. It is printed in the server log and kept in data/setup.code.", auth: true });
    const existing = db.prepare("SELECT id FROM credentials").all() as any[];
    const o = await generateRegistrationOptions({ rpName: "Verum", rpID: RP_ID, userName: "owner", userDisplayName: "Workspace owner", attestationType: "none", excludeCredentials: existing.map((c) => ({ id: c.id })), authenticatorSelection: { residentKey: "preferred", userVerification: "required" } });
    kvSet("reg_challenge", JSON.stringify({ c: o.challenge, exp: Date.now() + 5 * 60_000 }));
    return json(res, 200, o);
  }
  if (p === "/api/passkey/register/verify" && m === "POST") {
    const b = await readBody(req), ch = JSON.parse(kvGet("reg_challenge") || "null");
    if (!authed && !setupCodeOk(b.setup_code)) return json(res, 401, { error: "Wrong setup code.", auth: true });
    kvSet("reg_challenge", "null");
    if (!ch || Date.now() > ch.exp) return json(res, 400, { error: "registration challenge expired, try again" });
    const { setup_code: _sc, ...regResp } = b;
    const v = await verifyRegistrationResponse({ response: regResp, expectedChallenge: ch.c, expectedOrigin: ORIGIN, expectedRPID: RP_ID, requireUserVerification: true });
    if (!v.verified || !v.registrationInfo) return json(res, 400, { error: "registration did not verify" });
    const c = v.registrationInfo.credential;
    db.prepare("INSERT INTO credentials(id,public_key,counter,transports,created) VALUES(?,?,?,?,?)").run(c.id, Buffer.from(c.publicKey).toString("base64url"), c.counter, JSON.stringify(c.transports || []), Date.now());
    setupCode(); // the setup code stops working once a passkey exists
    if (!authed) res.setHeader("set-cookie", sessionCookie(createSession(), SECURE));
    return json(res, 200, { ok: true });
  }

  // ---- policy, seals, ledger ----
  if (p === "/api/policy" && m === "GET") return json(res, 200, { text: policyText() });
  if (p === "/api/policy" && m === "PUT") { const b = await readBody(req); try { savePolicy(String(b.text)); return json(res, 200, { ok: true }); } catch (e: any) { return json(res, 400, { error: e.message }); } }
  if (p === "/api/seals") return json(res, 200, { pubkey: sealerPubHex(), period_sec: PERIOD_SEC, workspace_id: workspaceId, anchor: anchorConfig() ? { address: anchorConfig()!.address, rpc: anchorConfig()!.rpc } : null, seals: listSeals() });
  if (p === "/api/seals/run" && m === "POST") return json(res, 200, { sealed: await sealDue(), anchored: await retryAnchors() });
  if (p === "/api/ledger") return json(res, 200, db.prepare("SELECT * FROM ledger ORDER BY id DESC LIMIT 200").all());
  if (p === "/api/vendors") return json(res, 200, db.prepare("SELECT * FROM vendors").all());
  if (p === "/api/status") return json(res, 200, { chain: verifyChain(), pending: (db.prepare("SELECT count(*) n FROM approvals WHERE status='pending'").get() as any).n, passkeys: (db.prepare("SELECT count(*) n FROM credentials").get() as any).n, period_sec: PERIOD_SEC, anchor: !!anchorConfig(), origin: ORIGIN });
  return json(res, 404, { error: "not found" });
}

async function serveStatic(res: any, path: string) {
  // the npm package ships only the dashboard: send "/" there when no landing page exists
  if (path === "/" && !existsSync(join(WEB, "index.html"))) { res.writeHead(302, { location: "/app/" }); return res.end(); }
  let f = normalize(join(WEB, decodeURIComponent(path)));
  if (!f.startsWith(WEB)) { res.writeHead(403); return res.end(); }
  try { if ((await stat(f)).isDirectory()) f = join(f, "index.html"); } catch {}
  try {
    const data = await readFile(f);
    res.writeHead(200, { "content-type": TYPES[extname(f)] || "application/octet-stream" });
    res.end(data);
  } catch {
    const page = await readFile(join(WEB, "404.html")).catch(() => null);
    res.writeHead(404, { "content-type": page ? TYPES[".html"] : "text/plain" }); res.end(page || "not found");
  }
}

createServer(async (req, res) => {
  const url = new URL(req.url || "/", "http://x");
  try {
    if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/v1/") || url.pathname.startsWith("/mock/")) return await api(req, res, url);
    return await serveStatic(res, url.pathname);
  } catch (e: any) {
    console.error(`[${req.method} ${url.pathname}]`, e.message);
    if (!res.headersSent) json(res, e.status || 400, { error: e.message });
    else res.end();
  }
}).listen(PORT, process.env.HOST || "127.0.0.1", () => {
  console.log(`Verum on ${ORIGIN}  (dashboard ${ORIGIN}/app/, proxy ${ORIGIN}/v1/messages)`);
  const code = setupCode();
  if (code) console.log(`No passkey yet. Open ${ORIGIN}/app/ and create one with setup code ${code}`);
  console.log(`seal period ${PERIOD_SEC}s, anchor ${anchorConfig() ? "on" : "off"}`);
});

// Seal closed periods in the background.
const tick = () => sealDue().then((d) => d.length && console.log("[seal]", d.map((x) => `${x.period_start}:${x.count}${x.anchor_tx ? " anchored" : ""}`).join(", "))).catch((e) => console.error("[seal]", e.message));
setInterval(tick, Math.min(60_000, Math.max(5_000, PERIOD_SEC * 250)));
// Retry anchors that failed (for example an RPC timeout) every 10 minutes.
const retry = () => retryAnchors().then((r) => r.length && console.log("[anchor retry]", r.map((x: any) => `${x.period_start}:${x.tx ? "ok" : x.err}`).join(", "))).catch((e) => console.error("[anchor retry]", e.message));
setInterval(retry, 600_000);
tick();
