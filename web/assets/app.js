// Shared front-end helpers. Supabase publishable key is public by design; Row Level Security protects data.
const C = window.HALT_CONFIG;
const sb = window.supabase.createClient(C.url, C.key);
const FN = `${C.url}/functions/v1`;
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const day = (s) => (s ? String(s).slice(0, 10) : "—");
const sev = (s) => `<span class="sev ${esc(s)}">${esc(s || "n/a")}</span>`;
function show(el, text, kind = "ok") { el.className = `msg ${kind}`; el.style.display = "block"; el.innerHTML = text; }
async function sha(algo, text) {
  const d = await crypto.subtle.digest(algo, new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}
function header(active) {
  const links = [["index.html", "Threat board"], ["check.html", "Halt Check"], ["disclose.html", "Disclose"], ["console.html", "Console"]];
  document.body.insertAdjacentHTML("afterbegin", `
  <header class="top"><img src="assets/blackhalt-emblem.svg" alt=""><div class="brand">HALT <span>DEFENCE</span></div>
  <nav>${links.map(([h, t]) => `<a href="${h}" class="${h === active ? "on" : ""}">${t}</a>`).join("")}</nav></header>
  <div class="banner">PILOT · Blackhalt, Botswana · Passive, read-only monitoring of public sources · No leaked data is downloaded or stored</div>`);
  document.body.insertAdjacentHTML("beforeend", `<footer>HALT DEFENCE BY BLACKHALT · <a href="safe-harbour.html">Safe harbour</a> · <a href="privacy.html">Privacy</a> · <a href="terms.html">Terms</a> · Report crimes to the Botswana Police Service; incidents to bwCSIRT</footer>`);
}
