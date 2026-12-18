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
  const links = [["index.html", "Threat board"], ["check.html", "Halt Check"], ["disclose.html", "Disclose"], ["range.html", "Range"], ["pricing.html", "Plans"], ["console.html", "Console"]];
  const nav = links.map(([h, t]) => `<a href="${h}" class="${h === active ? "on" : ""}">${t}</a>`).join("") +
    `<a href="pilot.html" class="nav-cta ${active === "pilot.html" ? "on" : ""}">Request a pilot</a>`;
  document.body.insertAdjacentHTML("afterbegin", `
  <div class="classbar" role="note"><span><b>HALT DEFENCE</b> // BLACKHALT<span class="cb-mid"> · PILOT</span> · <span class="tlp">TLP:CLEAR</span></span>
    <span class="cb-r"><span class="hide-sm hide-md">Passive, read-only monitoring of public sources · No leaked data downloaded or stored</span><span><span class="dot"></span><span class="clk" data-clock>GBE --:--:-- CAT</span></span></span></div>
  <header class="top"><a class="lockup" href="index.html" aria-label="Halt Defence by Blackhalt"><img class="em" src="assets/blackhalt-emblem.svg" alt="">
    <span class="lk-txt"><img class="wm" src="assets/blackhalt-wordmark.svg" alt="Blackhalt"><span class="prod">HALT DEFENCE</span></span></a>
  <nav aria-label="Primary">${nav}</nav></header>`);
  const y = new Date().getFullYear();
  document.body.insertAdjacentHTML("beforeend", `
  <footer class="site"><div class="ft-in">
    <div class="ft-brand"><img class="em" src="assets/blackhalt-emblem.svg" alt=""><div><img class="wm" src="assets/blackhalt-wordmark.svg" alt="Blackhalt"><p>Issued by Blackhalt, Botswana.</p></div></div>
    <div class="ft-col"><h4>Product</h4><a href="index.html">Threat board</a><a href="check.html">Halt Check</a><a href="disclose.html">Halt Disclose</a><a href="range.html">Range</a><a href="pricing.html">Plans</a><a href="pilot.html">Request a pilot</a></div>
    <div class="ft-col"><h4>Policy</h4><a href="safe-harbour.html">Safe harbour</a><a href="privacy.html">Privacy</a><a href="terms.html">Terms</a></div>
    <div class="ft-col"><h4>Reporting</h4><p>Report crimes to the Botswana Police Service; incidents to bwCSIRT.</p></div>
  </div><div class="ft-bar"><span>Halt Defence // TLP:CLEAR · Passive, read-only · No leaked data downloaded or stored</span><span>Issued by Blackhalt, Botswana · © ${y}</span></div></footer>`);
  const clk = document.querySelector("[data-clock]");
  const tick = () => { clk.textContent = "GBE " + new Date().toLocaleTimeString("en-GB", { timeZone: "Africa/Gaborone", hour12: false }) + " CAT"; };
  tick(); setInterval(tick, 1000);
}
