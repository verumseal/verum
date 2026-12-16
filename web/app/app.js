// Verum dashboard: receipts, approvals (passkey), seals, payments, policy.
const $ = (s, r = document) => r.querySelector(s);
const view = $("#view");
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const rp = (n) => "Rp" + Number(n).toLocaleString("id-ID");
const ago = (ts) => { const s = Math.round((Date.now() - ts) / 1000); return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : s < 86400 ? `${Math.round(s / 3600)}h ago` : new Date(ts).toLocaleString(); };
const KIND = { llm_call: "Model call", tool_call: "Tool call", approval: "Approval", execution: "Execution", replay: "Replay" };

async function api(path, opts = {}) {
  const r = await fetch("/api" + path, { ...opts, headers: { "content-type": "application/json", ...(opts.headers || {}) } });
  const out = await r.json().catch(() => ({}));
  if (r.status === 401 && out.auth) { signIn(); throw Object.assign(new Error(out.error), { auth: true }); }
  if (!r.ok) throw new Error(out.error || `request failed (${r.status})`);
  return out;
}
let toastT;
function toast(msg, err = false) {
  const t = $("#toast");
  t.textContent = msg; t.className = "toast on" + (err ? " err" : "");
  clearTimeout(toastT); toastT = setTimeout(() => (t.className = "toast"), 3200);
}
const head = (eyebrow, title, lede = "") => `<p class="eyebrow"><i></i>${esc(eyebrow)}</p><h1>${title}</h1>${lede ? `<p class="lede">${lede}</p>` : ""}`;

// ---------- base64url + WebAuthn helpers ----------
const b64uToBuf = (s) => { s = s.replace(/-/g, "+").replace(/_/g, "/"); const b = atob(s + "===".slice((s.length + 3) % 4)); return Uint8Array.from(b, (c) => c.charCodeAt(0)).buffer; };
const bufToB64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
async function passkeyCreate(o) {
  const cred = await navigator.credentials.create({ publicKey: {
    ...o, challenge: b64uToBuf(o.challenge), user: { ...o.user, id: b64uToBuf(o.user.id) },
    excludeCredentials: (o.excludeCredentials || []).map((c) => ({ ...c, id: b64uToBuf(c.id) })),
  } });
  return { id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type, authenticatorAttachment: cred.authenticatorAttachment, clientExtensionResults: cred.getClientExtensionResults(),
    response: { clientDataJSON: bufToB64u(cred.response.clientDataJSON), attestationObject: bufToB64u(cred.response.attestationObject), transports: cred.response.getTransports?.() || [] } };
}
async function passkeyGet(o) {
  const cred = await navigator.credentials.get({ publicKey: { ...o, challenge: b64uToBuf(o.challenge), allowCredentials: (o.allowCredentials || []).map((c) => ({ ...c, id: b64uToBuf(c.id) })) } });
  return { id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type, authenticatorAttachment: cred.authenticatorAttachment, clientExtensionResults: cred.getClientExtensionResults(),
    response: { clientDataJSON: bufToB64u(cred.response.clientDataJSON), authenticatorData: bufToB64u(cred.response.authenticatorData), signature: bufToB64u(cred.response.signature), userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : undefined } };
}

// ---------- in-browser verification (does not trust the server's verdict) ----------
function canon(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map((x) => canon(x === undefined ? null : x)).join(",") + "]";
  return "{" + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
}
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h) => Uint8Array.from(h.match(/../g).map((x) => parseInt(x, 16)));
const sha = async (bytes) => hex(await crypto.subtle.digest("SHA-256", bytes));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
async function browserVerify(p) {
  const out = [];
  const h = await sha(new TextEncoder().encode(canon(p.entry)));
  out.push(["content hash", h === p.entry_hash, h === p.entry_hash ? "Recomputed in this browser, matches." : "Recomputed hash differs."]);
  if (!p.seal) { out.push(["hourly seal", null, "Not sealed yet."]); return out; }
  let x = await sha(cat(new Uint8Array([0]), unhex(p.entry_hash)));
  for (const s of p.proof) x = s.side === "L" ? await sha(cat(new Uint8Array([1]), unhex(s.hash), unhex(x))) : await sha(cat(new Uint8Array([1]), unhex(x), unhex(s.hash)));
  out.push(["merkle proof", x === p.seal.root, x === p.seal.root ? `Proof rebuilds root ${p.seal.root.slice(0, 12)}…` : "Proof does not rebuild the sealed root."]);
  try {
    const key = await crypto.subtle.importKey("raw", unhex(p.pubkey), { name: "Ed25519" }, false, ["verify"]);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, key, unhex(p.seal.sig), new TextEncoder().encode(p.seal.signed)) && JSON.parse(p.seal.signed).root === p.seal.root;
    out.push(["seal signature", ok, ok ? "Ed25519 signature verified with WebCrypto." : "Signature does not verify."]);
  } catch { out.push(["seal signature", null, "This browser has no Ed25519 in WebCrypto; use the server check."]); }
  return out;
}

// ---------- views ----------
let filter = "";
async function receipts() {
  const [st, rows] = await Promise.all([api("/status"), api("/entries" + (filter ? "?kind=" + filter : ""))]);
  const kinds = [["", "All"], ["tool_call", "Tool calls"], ["llm_call", "Model calls"], ["approval", "Approvals"], ["execution", "Executions"], ["replay", "Replays"]];
  view.innerHTML = head("Receipts", "Everything your agent did.", "Each line is one receipt in the hash chain. Open one to see what the model was shown, verify it, or replay the decision.") + `
    <div class="status">
      <span class="chip ${st.chain.ok ? "ok" : "bad"}"><i></i>${st.chain.ok ? `Chain intact, ${st.chain.count} receipts` : `Chain broken at #${st.chain.broken_at}: ${esc(st.chain.reason)}`}</span>
      <span class="chip ${st.pending ? "warn" : "ok"}"><i></i>${st.pending} waiting for approval</span>
      <span class="chip ${st.passkeys ? "ok" : "warn"}"><i></i>${st.passkeys ? st.passkeys + " passkey registered" : "No passkey yet"}</span>
      <span class="chip"><i></i>Seal every ${st.period_sec >= 3600 ? st.period_sec / 3600 + "h" : st.period_sec + "s"}</span>
      <span class="chip ${st.anchor ? "ok" : ""}"><i></i>On-chain anchor ${st.anchor ? "on" : "off"}</span>
    </div>
    <div class="filters" role="group" aria-label="Filter by kind">${kinds.map(([k, l]) => `<button data-k="${k}" aria-pressed="${filter === k}">${l}</button>`).join("")}</div>
    <div class="list">${rows.length ? rows.map((r) => `
      <a class="item" href="#/receipt/${r.action_id}">
        <span class="seq">#${r.seq}</span>
        <span class="k">${KIND[r.kind] || r.kind}</span>
        <span class="what">${esc(r.tool || r.model || "")}${r.reasons?.length ? " · " + esc(r.reasons[0]) : ""}${r.approval ? " · " + r.approval.decision : ""}</span>
        <span>${r.tier ? `<span class="tier ${r.tier}">${r.tier}</span>` : ""}</span>
        <span class="row"><span class="when">${ago(r.ts)}</span><span class="sealdot ${r.sealed ? "on" : ""}" title="${r.sealed ? "sealed" : "not sealed yet"}"></span></span>
      </a>`).join("") : `<p class="empty">No receipts yet. Run <span class="mono">npm run demo</span>, or point your agent at <span class="mono">${location.origin}/v1/messages</span>.</p>`}</div>`;
  view.querySelectorAll(".filters button").forEach((b) => (b.onclick = () => { filter = b.dataset.k; receipts(); }));
}

function memoriesHtml(llm, info = {}) {
  if (!llm) return `<p class="empty">This receipt is not linked to a recorded model call.</p>`;
  if (llm.shredded) return `<p class="empty">The prompt snapshot was shredded. Its hash is still in the chain.</p>`;
  const cited = new Set(llm.text.match(/\bm\d+\b/g) || []);
  const sus = (info.flags || []).includes("UNKNOWN_SENDER") ? info.account_source : null;
  return llm.memories.map((m) => `<div class="mem ${cited.has(m.id) ? "cited" : ""} ${m.id === sus ? "sus" : ""}"><div class="src"><b>${esc(m.id)} · ${esc(m.source)}${m.id === info.account_source ? " · supplied the account" : ""}</b><span>${esc(m.date)}</span></div>${esc(m.text)}</div>`).join("")
    || `<p class="empty">The prompt had no tagged memory items.</p>`;
}

async function receipt(id) {
  const d = await api("/entries/" + id), e = d.entry;
  const a = d.args?.args;
  view.innerHTML = head(`Receipt #${e.seq}`, `${KIND[e.kind]}${e.tool_name ? ": " + esc(e.tool_name) : ""}`) + `
    <div class="grid2" style="margin-top:20px">
      <div>
        ${a ? `<div class="card"><p class="eyebrow"><i></i>Arguments</p><p class="amount" style="font-size:34px">${rp(a.amount)}</p><p class="payee">${esc(a.vendor)} · ${esc(a.invoice_id)}</p><p class="acct">${esc(a.bank)} ${esc(a.account)}</p>${e.risk_tier ? `<p style="margin-top:10px"><span class="tier ${e.risk_tier}">${e.risk_tier}</span></p>` : ""}</div>` : d.args_error ? `<p class="empty">${esc(d.args_error)}</p>` : ""}
        ${e.reasons?.length ? `<h2>Why</h2>${e.reasons.map((r) => `<p class="reason">${esc(r)}</p>`).join("")}` : ""}
        ${d.llm ? `<h2>What the agent said</h2><p class="agent">${esc(d.llm.text || "(no text)")}</p><h2>What the model was shown</h2>${memoriesHtml(d.llm, d.args)}` : ""}
        ${d.approval_state ? `<h2>Approval</h2><p class="reason"><a href="#/approve/${d.approval_state.id}">${esc(d.approval_state.id)}</a>: ${esc(d.approval_state.status)}</p>` : ""}
        ${d.execution ? `<p class="reason">Executed in <a href="#/receipt/${d.execution}">${d.execution}</a></p>` : ""}
      </div>
      <div>
        <div class="card"><p class="eyebrow"><i></i>Receipt</p><dl class="kv" style="margin-top:12px">
          <dt>action_id</dt><dd class="mono">${e.action_id}</dd>
          <dt>time</dt><dd>${new Date(e.ts).toLocaleString()}</dd>
          <dt>session</dt><dd class="mono">${esc(e.session)}</dd>
          <dt>model</dt><dd class="mono">${esc(e.model_id || "—")}</dd>
          <dt>entry_hash</dt><dd class="mono">${d.entry_hash}</dd>
          <dt>prev_hash</dt><dd class="mono">${e.prev_hash}</dd>
          <dt>prompt_hash</dt><dd class="mono">${e.prompt_hash || "—"}</dd>
          <dt>snapshot</dt><dd class="mono">${e.memory_snapshot_id || "—"}</dd>
          <dt>args_hash</dt><dd class="mono">${e.args_hash || "—"}</dd>
          <dt>result_hash</dt><dd class="mono">${e.result_hash || "—"}</dd>
          <dt>links</dt><dd>${Object.entries(e.links).map(([k, v]) => v.startsWith("act_") ? `${k}: <a class="mono" href="#/receipt/${v}">${v}</a>` : `${k}: <span class="mono">${esc(v)}</span>`).join("<br>") || "—"}</dd>
          <dt>sealed</dt><dd>${d.seal_period != null ? "period " + new Date(d.seal_period * 1000).toISOString() : "not yet (period still open)"}</dd>
        </dl></div>
        <h2>Verify</h2>
        <div class="row"><button class="btn" id="vServer">Verify</button><button class="btn ghost" id="vBrowser">Verify in this browser</button></div>
        <ul class="checks" id="checks"></ul>
        ${d.llm && !d.llm.shredded ? `<h2>Replay</h2><p class="lede">Run the same model call again. Drop a memory item to see whether it changed the decision.</p>
          <div class="row" style="margin-top:12px"><button class="btn ghost" data-drop="">Replay as recorded</button>${d.llm.memories.map((m) => `<button class="btn ghost" data-drop="${esc(m.id)}">Without ${esc(m.id)}</button>`).join("")}</div>
          <div id="replayOut" style="margin-top:14px"></div>` : ""}
      </div>
    </div>`;
  const show = (rows) => ($("#checks").innerHTML = rows.map(([n, s, t]) => { const k = s === true ? "ok" : s === false ? "fail" : s; return `<li><span class="s-${k}">${k === "ok" ? "✓" : k === "fail" ? "✗" : "…"}</span><span>${esc(n)}</span><span>${esc(t)}</span></li>`; }).join(""));
  $("#vServer").onclick = async () => { const r = await api("/verify/" + id); show(r.checks.map((c) => [c.name, c.status, c.detail])); toast(r.valid ? "Receipt is valid." : "Receipt is NOT valid.", !r.valid); };
  $("#vBrowser").onclick = async () => { const p = await api("/entries/" + id + "/proof"); show((await browserVerify(p)).map(([n, s, t]) => [n, s === null ? "pending" : s, t])); };
  view.querySelectorAll("[data-drop]").forEach((b) => (b.onclick = async () => {
    b.disabled = true;
    try {
      const r = await api("/replay/" + id, { method: "POST", body: JSON.stringify({ drop: b.dataset.drop ? [b.dataset.drop] : [] }) });
      $("#replayOut").innerHTML = `<div class="card"><p class="eyebrow"><i></i>${r.mode === "exact" ? "Exact replay" : "Similar, not identical"}${r.dropped.length ? " · without " + esc(r.dropped.join(", ")) : ""}</p>
        <p style="font-weight:600;margin:10px 0">${esc(r.summary)}</p>
        <dl class="kv"><dt>original</dt><dd class="mono">${esc(JSON.stringify(r.original.decision?.input ?? null))}</dd><dt>replay</dt><dd class="mono">${esc(JSON.stringify(r.replay.decision?.input ?? null))}</dd></dl>
        <p class="lede" style="margin-top:10px">${esc(r.replay.text)}</p><p class="lede" style="margin-top:6px;font-size:12px">${esc(r.note)} Recorded as <a href="#/receipt/${r.receipt}">${r.receipt}</a>.</p></div>`;
    } catch (e) { toast(e.message, true); }
    b.disabled = false;
  }));
}

async function approvals() {
  const rows = await api("/approvals");
  view.innerHTML = head("Approvals", "Actions waiting for you.", "High and critical actions stop here until you sign them with your passkey.") + `
    <div class="list" style="margin-top:24px">${rows.length ? rows.map((a) => `<a class="item" href="#/approve/${a.id}"><span class="seq">${a.status === "pending" ? "●" : ""}</span><span class="k">${esc(a.status)}</span><span class="what mono">${esc(a.id)} → ${esc(a.action_id)}</span><span></span><span class="when">${ago(a.created)}</span></a>`).join("") : `<p class="empty">Nothing is waiting.</p>`}</div>`;
}

// ---- wallet (EIP-1193: MetaMask, Rabby, Coinbase Wallet and other browser wallets) ----
const eth = () => window.ethereum;
async function walletPay(tx) {
  if (!eth()) throw new Error("No browser wallet found. Install MetaMask or Rabby, or open this page in your wallet's browser.");
  const [from] = await eth().request({ method: "eth_requestAccounts" });
  const chainHex = "0x" + tx.chain_id.toString(16);
  if ((await eth().request({ method: "eth_chainId" })) !== chainHex) {
    try { await eth().request({ method: "wallet_switchEthereumChain", params: [{ chainId: chainHex }] }); }
    catch (e) {
      if (e.code !== 4902) throw e;
      await eth().request({ method: "wallet_addEthereumChain", params: [{ chainId: chainHex, chainName: tx.chain_name, nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 }, rpcUrls: [tx.rpc], blockExplorerUrls: tx.explorer ? [tx.explorer] : [] }] });
    }
  }
  return eth().request({ method: "eth_sendTransaction", params: [{ from, to: tx.to, value: tx.value, data: tx.data }] });
}

async function approve(id) {
  const { approval: ap, action: d } = await api("/approvals/" + id);
  const a = d.args?.args, flags = d.args?.flags || [], tier = d.entry.risk_tier, tool = d.entry.tool_name, isPay = tool === "pay_invoice", isChain = tool === "pay_onchain", oc = d.onchain || {};
  const FL = { ACCOUNT_CHANGED: "ACCOUNT CHANGED", NEW_PAYEE: "NEW PAYEE", UNKNOWN_SENDER: "UNKNOWN SENDER", HIGH_AMOUNT: "ABOVE LIMIT", UNLINKED: "NO MODEL CALL" };
  view.innerHTML = `<div class="approve">${head(`Approval · ${tier}`, isPay || isChain ? "Approve this payment?" : `Approve <span class="mono">${esc(tool)}</span>?`)}
    ${a && isChain ? `<p class="amount">${esc(a.amount)} ${a.token === "ETH" ? "ETH" : "tokens"}</p><p class="payee mono">${esc(a.to)}</p>${a.token !== "ETH" ? `<p class="acct mono">Token ${esc(a.token)}</p>` : ""}${a.memo ? `<p class="acct">${esc(a.memo)}</p>` : ""}`
    : a && !isPay ? `<dl class="kv args">${Object.entries(a).map(([k, v]) => `<dt>${esc(k)}</dt><dd class="mono">${esc(typeof v === "string" ? v : JSON.stringify(v))}</dd>`).join("")}</dl>` : a ? `<p class="amount">${rp(a.amount)}</p><p class="payee">${esc(a.vendor)} · ${esc(a.invoice_id)}</p><p class="acct">${esc(a.bank)} ${esc(a.account)}</p>` : `<p class="empty">${esc(d.args_error || "")}</p>`}
    <div class="flags">${flags.map((f) => `<span class="flag ${f === "HIGH_AMOUNT" ? "soft" : ""}">${FL[f] || f}</span>`).join("")}</div>
    ${d.entry.reasons.map((r) => `<p class="reason">${esc(r)}</p>`).join("")}
    ${isChain && ap.status === "approved" ? (oc.paid
      ? `<p class="decided approved">Paid on chain: ${esc(oc.amount)} from <span class="mono">${esc(oc.from)}</span>. <a href="${esc(oc.explorer)}" target="_blank" rel="noopener">See transaction</a></p>`
      : `<div class="decided wallet"><p>Approved. Now pay it from your wallet: the dashboard asks your wallet to send exactly this payment, then checks it on chain.</p><button class="btn" id="pay">Connect wallet and pay</button><details class="hash-in"><summary>Already sent it?</summary><input id="txh" class="mono" placeholder="0x… transaction hash" spellcheck="false"><button class="btn ghost" id="txok">Check it</button></details></div>`) : ""}
    ${ap.status !== "pending" && !(isChain && ap.status === "approved") ? `<p class="decided ${ap.status}">${ap.status === "approved" ? (isPay ? "Approved and paid." : "Approved.") : isPay ? "Rejected. Nothing was paid." : "Rejected. Nothing was run."} <a href="#/receipt/${ap.decision_receipt}">See receipt</a></p>` : ""}
    <h2>${isPay ? "Why the agent wants to pay" : "Why the agent wants to do this"}</h2><p class="agent">${esc(d.llm?.text || "No recorded model call proposed this action.")}</p>
    <h2>Memory it used</h2>${memoriesHtml(d.llm, d.args)}
    <p class="mono" style="margin-top:16px;color:var(--soft)">You sign: ${esc(ap.args_hash)}</p>
    ${ap.status === "pending" ? `<div class="sticky-actions"><button class="btn danger" id="rej">Reject</button><button class="btn" id="ok">Approve with passkey</button></div><p class="lede" style="font-size:12px;text-align:center">The passkey request is bound to this exact action and expires in 5 minutes.</p>` : ""}
  </div>`;
  const act = async (kind, btn) => {
    btn.disabled = true;
    try {
      const o = await api(`/approvals/${id}/options`, { method: "POST" });
      const resp = await passkeyGet(o);
      const r = await api(`/approvals/${id}/${kind}`, { method: "POST", body: JSON.stringify({ response: resp }) });
      if (r.error) toast(r.error, true); else toast(kind === "approve" ? (r.transfer_id ? `Approved. Transfer ${r.transfer_id}.` : r.wallet ? "Approved. Pay it from your wallet." : "Approved and run.") : "Rejected.");
      refreshBadge(); approve(id);
    } catch (e) { toast(e.name === "NotAllowedError" ? "Passkey prompt was cancelled." : e.message, true); btn.disabled = false; }
  };
  if ($("#ok")) { $("#ok").onclick = (e) => act("approve", e.currentTarget); $("#rej").onclick = (e) => act("reject", e.currentTarget); }
  const settle = async (hash, btn) => {
    toast("Checking the transaction on chain…");
    try {
      const r = await api(`/approvals/${id}/paid`, { method: "POST", body: JSON.stringify({ hash }) });
      toast(`Paid: ${r.amount}.`); approve(id);
    } catch (err) { toast(err.message, true); btn.disabled = false; }
  };
  if ($("#pay")) $("#pay").onclick = async (e) => {
    const btn = e.currentTarget; btn.disabled = true;
    try {
      const tx = await api(`/approvals/${id}/tx`);
      const hash = await walletPay(tx);
      await settle(hash, btn);
    } catch (err) { toast(err.code === 4001 ? "The wallet request was rejected." : err.message, true); btn.disabled = false; }
  };
  if ($("#txok")) $("#txok").onclick = (e) => { e.currentTarget.disabled = true; settle($("#txh").value.trim(), e.currentTarget); };
}

async function passkey() {
  const s = await api("/passkey");
  view.innerHTML = head("Passkey", "Your signature for big actions.", "Register a passkey on this device. Approvals and rejections are signed with it; the agent never sees it.") + `
    <div class="card" style="margin-top:24px;max-width:560px"><p>${s.count ? `${s.count} passkey registered.` : "No passkey registered yet."}</p>
    <p class="lede" style="font-size:12px;margin:6px 0 16px">Relying party: <span class="mono">${esc(s.rp_id)}</span> · origin <span class="mono">${esc(s.origin)}</span></p>
    <button class="btn" id="reg">${s.count ? "Add another passkey" : "Register a passkey"}</button></div>`;
  $("#reg").onclick = async (e) => {
    e.currentTarget.disabled = true;
    try {
      const o = await api("/passkey/register/options", { method: "POST" });
      await api("/passkey/register/verify", { method: "POST", body: JSON.stringify(await passkeyCreate(o)) });
      toast("Passkey registered."); passkey();
    } catch (err) { toast(err.name === "NotAllowedError" ? "Passkey prompt was cancelled." : err.message, true); e.currentTarget.disabled = false; }
  };
}

async function policy() {
  const { text } = await api("/policy");
  view.innerHTML = head("Policy", "Which actions wait for you.", "Edit the rules and save. The new policy applies to the next tool call; existing receipts keep the tier they were given.") + `
    <div style="margin-top:24px"><textarea id="pol" spellcheck="false" aria-label="Policy YAML">${esc(text)}</textarea>
    <div class="row" style="margin-top:12px"><button class="btn" id="save">Save policy</button></div></div>`;
  $("#save").onclick = async () => { try { await api("/policy", { method: "PUT", body: JSON.stringify({ text: $("#pol").value }) }); toast("Policy saved."); } catch (e) { toast(e.message, true); } };
}

async function seals() {
  const s = await api("/seals");
  view.innerHTML = head("Seals", "Closed periods, signed and anchored.", `Every ${s.period_sec >= 3600 ? s.period_sec / 3600 + " hour" : s.period_sec + " seconds"} the receipts are rolled into one Merkle root and signed. With an anchor configured, the root is written to SealAnchor.`) + `
    <div class="card" style="margin:24px 0"><dl class="kv"><dt>sealer key</dt><dd class="mono">${s.pubkey}</dd><dt>workspace id</dt><dd class="mono">${s.workspace_id}</dd><dt>anchor</dt><dd class="mono">${s.anchor ? esc(s.anchor.address) + " @ " + esc(s.anchor.rpc) : "not configured"}</dd></dl>
    <div class="row" style="margin-top:14px"><button class="btn ghost" id="run">Seal closed periods now</button></div></div>
    ${s.seals.length ? `<table><thead><tr><th>Period</th><th>Receipts</th><th>Root</th><th>Anchor</th></tr></thead><tbody>${s.seals.map((x) => `<tr><td>${new Date(x.period_start * 1000).toLocaleString()}</td><td>#${x.first_seq}–${x.last_seq} (${x.count})</td><td class="mono">${x.root.slice(0, 20)}…</td><td class="mono">${x.anchor_tx ? x.anchor_tx.slice(0, 14) + "…" : esc(x.anchor_err || "—")}</td></tr>`).join("")}</tbody></table>` : `<p class="empty">No closed period yet.</p>`}`;
  $("#run").onclick = async () => { const r = await api("/seals/run", { method: "POST" }); toast(`Sealed ${r.sealed.length}, anchored ${r.anchored.filter((x) => x.tx).length}.`); seals(); };
}

async function ledger() {
  const rows = await api("/ledger");
  view.innerHTML = head("Payments", "What the executor actually paid.", "Only the executor holds the (mock) bank credential, so every row here has an execution receipt.") + `
    <table style="margin-top:24px"><thead><tr><th>When</th><th>Vendor</th><th>Invoice</th><th>Account</th><th>Amount</th><th>Receipt</th></tr></thead><tbody>${rows.map((r) => `<tr><td>${new Date(r.ts).toLocaleString()}</td><td>${esc(r.vendor)}</td><td>${esc(r.invoice)}</td><td class="mono">${esc(r.account)}</td><td>${rp(r.amount)}</td><td>${r.action_id === "seed" ? "seed data" : `<a class="mono" href="#/receipt/${r.action_id}">${r.action_id}</a>`}</td></tr>`).join("")}</tbody></table>`;
}

// ---------- router ----------
const routes = [[/^#\/receipt\/(act_\w+)$/, receipt], [/^#\/approve\/(apr_\w+)$/, approve], [/^#\/approvals$/, approvals], [/^#\/passkey$/, passkey], [/^#\/policy$/, policy], [/^#\/seals$/, seals], [/^#\/ledger$/, ledger], [/.*/, receipts]];
async function route() {
  const h = location.hash || "#/";
  document.querySelectorAll(".tabs a").forEach((a) => a.classList.toggle("on", h === a.getAttribute("href") || (a.getAttribute("href") === "#/approvals" && h.startsWith("#/approve/")) || (a.getAttribute("href") === "#/" && h.startsWith("#/receipt"))));
  for (const [re, fn] of routes) { const m = h.match(re); if (m) { try { await fn(m[1]); } catch (e) { view.innerHTML = `<p class="empty">${esc(e.message)}</p>`; } break; } }
  view.focus({ preventScroll: true }); scrollTo(0, 0);
}
async function refreshBadge() {
  try { const n = (await api("/status")).pending, b = $("#pendingBadge"); b.hidden = !n; b.textContent = n; } catch {}
}
// ---------- sign in ----------
let me = null;
async function signIn() {
  me = await fetch("/api/auth/me").then((r) => r.json());
  document.body.classList.add("locked");
  const first = me.setup_required;
  view.innerHTML = `<div class="login card">${head("Verum", first ? "Create your passkey." : "Sign in.", first
      ? "No passkey exists yet. Enter the setup code from the server log (or <span class=\"mono\">data/setup.code</span>) and create the passkey that signs you in and approves actions."
      : "Use the passkey you registered. It signs you in and approves actions; the agent never sees it.")}
    ${first ? `<label class="field">Setup code<input id="code" autocomplete="one-time-code" spellcheck="false" placeholder="e.g. 3F9A12C0DE"></label>` : ""}
    <button class="btn" id="go">${first ? "Create passkey" : "Sign in with passkey"}</button></div>`;
  $("#go").onclick = async (e) => {
    const btn = e.currentTarget; btn.disabled = true;
    try {
      if (first) {
        const code = $("#code").value.trim();
        const o = await api("/passkey/register/options", { method: "POST", body: JSON.stringify({ setup_code: code }) });
        await api("/passkey/register/verify", { method: "POST", body: JSON.stringify({ ...(await passkeyCreate(o)), setup_code: code }) });
      } else {
        const { login_id, options } = await api("/auth/options", { method: "POST" });
        await api("/auth/login", { method: "POST", body: JSON.stringify({ login_id, response: await passkeyGet(options) }) });
      }
      start();
    } catch (err) { if (!err.auth) toast(err.name === "NotAllowedError" ? "Passkey prompt was cancelled." : err.message, true); btn.disabled = false; }
  };
}
async function start() {
  me = await fetch("/api/auth/me").then((r) => r.json());
  if (me.origin && me.origin !== location.origin) { $("#originWarn").hidden = false; $("#originLink").href = me.origin + "/app/"; $("#originLink").textContent = me.origin; }
  if (!me.authenticated) return signIn();
  document.body.classList.remove("locked");
  route(); refreshBadge();
}
$("#signout").onclick = async () => { await fetch("/api/auth/logout", { method: "POST" }); signIn(); };
addEventListener("hashchange", () => !document.body.classList.contains("locked") && route());
setInterval(() => !document.body.classList.contains("locked") && refreshBadge(), 5000);
start();
