// Verum landing: reveal motion plus live data from the engine's public API.
(() => {
  const $ = (id) => document.getElementById(id);
  const short = (h) => (h && h.length > 14 ? `${h.slice(0, 6)}…${h.slice(-4)}` : h || "");
  if (location.search.includes("static")) document.documentElement.classList.add("static");
  // ?only=<section id> renders one section alone (used for screenshots)
  const only = new URLSearchParams(location.search).get("only");
  if (only) document.querySelectorAll("main > section").forEach((s) => { if (s.id !== only) s.remove(); });

  // reveal on scroll
  const RM = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const rev = document.querySelectorAll(".reveal");
  if (RM || !("IntersectionObserver" in window)) rev.forEach((el) => el.classList.add("in"));
  else {
    const io = new IntersectionObserver((es) => es.forEach((e) => { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } }), { threshold: 0.15 });
    rev.forEach((el) => io.observe(el));
  }

  // nav background after scrolling
  const nav = $("nav");
  addEventListener("scroll", () => nav.classList.toggle("scrolled", scrollY > 40), { passive: true });

  // live chain status and last seal (served by the engine; the page still works without it)
  async function loadSeals() {
    try {
      const r = await fetch("/api/public/seals");
      if (!r.ok) throw new Error(r.status);
      const s = await r.json();
      $("live-chain").textContent = s.chain_ok ? "intact" : "BROKEN";
      const n = Number(s.receipts || 0);
      $("live-count").textContent = n ? n.toLocaleString("en-US") : "self-hosted";
      if (!n) $("live-count").title = "Verum runs on your own machine; your receipts stay there. This public server has none of its own yet.";
      const last = (s.seals || []).at(-1);
      if (last) {
        $("seal-root").textContent = short(last.root);
        $("seal-root").title = last.root;
        const when = new Date(last.period_start * (last.period_start < 1e12 ? 1000 : 1)).toLocaleString();
        $("seal-meta").textContent = `${last.count} receipts from ${when}, ${last.anchored ? "anchored on-chain" : "signed, not anchored yet"}.`;
      }
    } catch {
      $("live").classList.add("bad");
      $("live-chain").textContent = "offline";
    }
  }
  loadSeals();
  setInterval(loadSeals, 30000);

  // token CA, published from /admin/
  const caBtn = $("ca-copy"), caV = $("ca-v");
  let CA = "";
  caBtn.addEventListener("click", async () => {
    if (!CA) return;
    let ok = false;
    try { await navigator.clipboard.writeText(CA); ok = true; } catch {}
    if (!ok) { // older or in-app browsers: copy through a selection, else leave the CA selected for a long-press copy
      const r = document.createRange(); r.selectNodeContents(caV); const sel = getSelection(); sel.removeAllRanges(); sel.addRange(r);
      try { ok = document.execCommand("copy"); } catch {}
    }
    caBtn.textContent = ok ? "Copied" : "Selected, copy it";
    setTimeout(() => (caBtn.textContent = "Copy CA"), 1600);
  });
  fetch("/api/public/site").then((r) => (r.ok ? r.json() : null)).then((s) => {
    if (!s) return;
    const tick = "$" + String(s.ticker || "VSEAL").replace(/^\$/, "");
    $("ca-ticker").textContent = tick;
    // dev burns, each one checked on chain in the admin panel before it shows here
    if (Array.isArray(s.burns) && s.burns.length && /^https:\/\//.test(s.explorer || "")) {
      const el = $("ca-burn"), last = s.burns[s.burns.length - 1];
      el.textContent = `Dev burn: ${Number(s.burned_total).toLocaleString("en-US", { maximumFractionDigits: 2 })} ${tick} sent to the dead address · `;
      const a = document.createElement("a"); a.href = `${s.explorer}/tx/${last.tx}`; a.target = "_blank"; a.rel = "noopener"; a.textContent = "see tx";
      el.appendChild(a); el.hidden = false;
    }
    if (!/^0x[0-9a-fA-F]{40}$/.test(s.ca || "")) {
      // countdown until launch, set in the admin panel
      if (s.launch_at > Date.now()) {
        const el = $("ca-count"); el.hidden = false;
        const pad = (n) => String(n).padStart(2, "0");
        const draw = () => {
          const ms = s.launch_at - Date.now();
          if (ms <= 0) { el.textContent = "Launching now"; return clearInterval(t); }
          const d = Math.floor(ms / 864e5), h = Math.floor(ms / 36e5) % 24, m = Math.floor(ms / 6e4) % 60, sec = Math.floor(ms / 1e3) % 60;
          el.textContent = `Launch in ${d ? d + "d " : ""}${pad(h)}:${pad(m)}:${pad(sec)}`;
        };
        const t = setInterval(draw, 1000); draw();
      }
      return;
    }
    CA = s.ca; caV.textContent = CA; caBtn.disabled = false;
    $("ca-net").hidden = false;
    const box = caBtn.parentElement;
    // the Pons page has the chart and the buy panel; it is the buy link when none is set in the admin panel
    const buy = /^https:\/\//.test(s.launch_url || "") ? s.launch_url : `https://ponsfamily.com/launchpad/${CA}`;
    const scan = /^https:\/\//.test(s.explorer || "") ? `${s.explorer}/token/${CA}` : "";
    for (const [href, label] of [[buy, "Buy on Pons"], [s.chart_url, "Chart"], [scan, "Contract"]]) {
      if (!/^https:\/\//.test(href || "")) continue;
      const a = document.createElement("a");
      a.className = "chip"; a.href = href; a.target = "_blank"; a.rel = "noopener"; a.textContent = label;
      box.appendChild(a);
    }
  }).catch(() => {});

})();
