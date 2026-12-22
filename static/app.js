"use strict";
const $ = (s, el = document) => el.querySelector(s);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
const SAFE = "#b8f35a", DANGER = "#ff5b4a", MUTED = "#8d8d95";

async function api(path, opts = {}) {
  const r = await fetch(path, opts);
  let data = null;
  try { data = await r.json(); } catch (_) {}
  if (!r.ok) throw new Error((data && data.detail) || "Something went wrong. Try again.");
  return data;
}
const post = (path, body) => api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
const fmt = n => Number(n).toLocaleString("en-US");

/* ---------------------------------------------------------------- status */
async function checkHealth() {
  const s = $("#status");
  try { await api("/api/health"); s.className = "status on"; $("span", s).textContent = "Online"; }
  catch { s.className = "status off"; $("span", s).textContent = "Server not reachable"; }
}

/* ---------------------------------------------------------------- checker */
const EXAMPLES = [
  { url: "http://paypal-secure-login.verify-account.tk/signin", bad: true },
  { url: "http://www.paypal.com@evil-site.ru/login", bad: true },
  { url: "http://bit.ly/2xYz9aB", bad: true },
  { url: "https://p\u0430ypal.com/login", bad: true },
  { url: "https://github.com/pallets/flask", bad: false },
];
const exBox = $("#examples");
EXAMPLES.forEach(e => {
  const b = el("button", "chip " + (e.bad ? "bad" : "ok"), e.url.replace(/^https?:\/\//, "").slice(0, 34) + (e.url.length > 42 ? "..." : ""));
  b.type = "button"; b.title = e.url;
  b.addEventListener("click", () => { $("#url").value = e.url; check(e.url); });
  exBox.append(b);
});

let countTimer = 0;
function renderResult(r, { sample = false } = {}) {
  const box = $("#result");
  box.hidden = false; box.replaceChildren();
  const phish = r.verdict === "phishing";
  document.documentElement.style.setProperty("--glow", phish ? "rgba(255,91,74,.20)" : "rgba(184,243,90,.16)");

  // head
  const head = el("div", "res-head");
  const left = el("div");
  if (sample) left.append(el("span", "sample-tag", "Example result. Paste your own link above."));
  const v = el("div", "verdict " + r.verdict, phish ? "Phishing" : "Looks safe");
  left.append(v, el("p", "verdict-sub", phish
    ? "This link has the marks of a phishing page. Do not enter a password or card number on it."
    : "Nothing in this link looks suspicious. Still be careful with sites that ask for sign-in details."));
  const right = el("div", "risk");
  const num = el("div", "risk-num", "0");
  right.append(num, el("div", "risk-label", "risk score out of 100"));
  const meter = el("div", "meter " + r.verdict); const bar = el("i"); meter.append(bar); right.append(meter);
  head.append(left, right);
  box.append(head);

  // anatomy
  const an = el("div", "anatomy");
  an.append(el("div", "sec-title", "The link, taken apart"),
            el("div", "sec-note", "The part in white is the real website. Marked pieces are what raised or lowered the score."));
  const line = el("div", "url-line");
  const segEls = r.segments.map(s => {
    const sp = el("span", `seg k-${s.kind}${s.flag ? " " + s.flag : ""}`, s.text);
    line.append(sp); return sp;
  });
  an.append(line);
  const notes = el("div", "notes");
  const flagged = r.segments.filter(s => s.flag);
  flagged.forEach(s => {
    const n = el("div", "note " + s.flag);
    n.append(el("code", null, s.text.length > 40 ? s.text.slice(0, 38) + "..." : s.text), el("span", null, s.note || ""));
    notes.append(n);
  });
  if (!flagged.length) notes.append(el("div", "note none", "No part of this link looks out of place."));
  an.append(notes);
  box.append(an);

  // letter check: what you see on screen versus the characters that are really in the address
  const u = r.unicode;
  if (u && (u.spoof || u.chars.length)) {
    const lc = el("div", "letters");
    lc.append(el("div", "sec-title", "The letters, checked one by one"),
              el("div", "sec-note", u.spoof
                ? "Some characters in this address are not what they look like on screen."
                : "This address uses non-English letters. They all belong to one alphabet, so nothing is disguised."));
    const real = el("div", "note " + (u.spoof ? "bad" : "none"));
    real.append(el("code", null, u.ascii_host), el("span", null, "the real address the network uses (punycode)"));
    lc.append(real);
    if (u.skeleton_host && u.skeleton_host !== u.host) {
      const sk = el("div", "note none");
      sk.append(el("code", null, u.skeleton_host), el("span", null, "what it looks like once lookalike characters are read as plain letters"));
      lc.append(sk);
    }
    const tbl = el("div", "char-list");
    u.chars.forEach(c => {
      const row = el("div", "char-row" + (c.suspicious ? " bad" : ""));
      row.append(el("span", "char-glyph", c.char), el("code", null, c.code),
                 el("span", "char-name", c.name.toLowerCase() + (c.looks_like ? ` (looks like "${c.looks_like}")` : "")));
      tbl.append(row);
    });
    lc.append(tbl);
    box.append(lc);
  }

  // signals
  const sg = el("div", "signals");
  if (r.reasons.length) {
    const b = el("div", "banner");
    const strong = el("b", null, "Flagged by a safety rule: ");
    b.append(strong, document.createTextNode(r.reasons.join(". ") + "."));
    sg.append(b);
  }
  sg.append(el("div", "sec-title", "What was checked"),
            el("div", "sec-note", "Everything here is read from the text of the link alone."));
  const grid = el("div", "sig-grid");
  r.signals.forEach(s => {
    const row = el("div", "sig " + s.status);
    row.append(el("span", "dot"), el("b", null, s.name), el("span", null, s.text));
    grid.append(row);
  });
  sg.append(grid);
  box.append(sg);

  // the one motion moment: pieces appear in order, score counts up
  const target = r.risk;
  clearInterval(countTimer);
  if (reduceMotion) {
    segEls.forEach(s => s.classList.add("in")); num.textContent = target; bar.style.width = target + "%";
  } else {
    segEls.forEach((s, i) => setTimeout(() => s.classList.add("in"), 120 + i * 140));
    requestAnimationFrame(() => { bar.style.width = target + "%"; });
    const t0 = performance.now(), dur = 900;
    countTimer = setInterval(() => {
      const k = Math.min(1, (performance.now() - t0) / dur);
      num.textContent = Math.round(target * (1 - Math.pow(1 - k, 3)));
      if (k >= 1) clearInterval(countTimer);
    }, 16);
  }
}

async function check(url) {
  const err = $("#err"), btn = $("#go");
  err.textContent = "";
  if (!url.trim()) { err.textContent = "Enter a link to check."; return; }
  btn.disabled = true; btn.textContent = "Checking";
  try {
    const r = await post("/api/predict", { url });
    renderResult(r);
    $("#result").scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
    refreshActivity(); loadHistory(true);
  } catch (e) { err.textContent = e.message; }
  finally { btn.disabled = false; btn.textContent = "Check link"; }
}
$("#form").addEventListener("submit", e => { e.preventDefault(); check($("#url").value); });

async function showSample() {
  try { renderResult(await post("/api/predict?save=false", { url: EXAMPLES[0].url }), { sample: true }); } catch (_) {}
}

/* ---------------------------------------------------------------- activity */
Chart.defaults.color = MUTED;
Chart.defaults.font.family = "Instrument, system-ui, sans-serif";
Chart.defaults.font.size = 12;
let chDays, chDonut;

async function refreshActivity() {
  const s = await api("/api/stats");
  const nums = $("#bignums"); nums.replaceChildren();
  [
    [fmt(s.total), "Links checked", ""],
    [fmt(s.phishing), `Phishing found (${s.phishing_rate}%)`, "danger"],
    [fmt(s.safe), "Looked safe", ""],
    [fmt(s.today), "Checked today", ""],
  ].forEach(([n, l, c]) => {
    const d = el("div", "big-num " + c); d.append(el("div", "n", n), el("div", "l", l)); nums.append(d);
  });

  const labels = s.series.map(x => x.date.slice(5).replace("-", "/"));
  const days = { labels, datasets: [
    { label: "Safe", data: s.series.map(x => x.safe), backgroundColor: SAFE, borderRadius: 4, borderSkipped: false, stack: "a" },
    { label: "Phishing", data: s.series.map(x => x.phishing), backgroundColor: DANGER, borderRadius: 4, borderSkipped: false, stack: "a" },
  ]};
  const opts = { responsive: true, maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
    plugins: { legend: { display: false }, tooltip: { backgroundColor: "#18181b", borderColor: "rgba(255,255,255,.14)", borderWidth: 1, padding: 12, cornerRadius: 10 } },
    scales: { x: { stacked: true, grid: { display: false }, border: { display: false } },
              y: { stacked: true, beginAtZero: true, grid: { color: "rgba(255,255,255,.06)" }, border: { display: false }, ticks: { precision: 0 } } } };
  if (chDays) { chDays.data = days; chDays.update(); } else chDays = new Chart($("#chDays"), { type: "bar", data: days, options: opts });

  const donut = { labels: ["Safe", "Phishing"], datasets: [{ data: [s.safe, s.phishing], backgroundColor: [SAFE, DANGER], borderWidth: 0, spacing: 3, borderRadius: 6 }] };
  if (chDonut) { chDonut.data = donut; chDonut.update(); }
  else chDonut = new Chart($("#chDonut"), { type: "doughnut", data: donut, options: { responsive: true, maintainAspectRatio: false, cutout: "74%", plugins: { legend: { display: false }, tooltip: { backgroundColor: "#18181b", padding: 10, cornerRadius: 10 } } } });
  $("#donutPct").textContent = Math.round(s.phishing_rate) + "%";
  $(".chart-empty").hidden = s.total > 0;

  $("#sampleNote").hidden = !s.demo;
  if (s.demo) $("#sampleText").textContent = `${fmt(s.demo)} of these checks are sample data added so the charts are not empty.`;
}
$("#clearSample").addEventListener("click", async () => {
  await api("/api/history?source=demo", { method: "DELETE" });
  refreshActivity(); loadHistory(true);
});

/* ---------------------------------------------------------------- batch */
async function showBatch(p) {
  const out = $("#batchOut"); out.replaceChildren();
  try {
    const r = await p;
    out.append(el("b", null, `${r.checked} checked`), document.createTextNode(`: ${r.phishing} phishing, ${r.safe} safe.`));
    if (r.skipped.length) out.append(document.createTextNode(` ${r.skipped.length} skipped because they were not full web links.`));
    out.append(document.createTextNode(" See them in History below."));
    refreshActivity(); loadHistory(true);
  } catch (e) { out.textContent = e.message; }
}
$("#batchGo").addEventListener("click", () => {
  const urls = $("#batchText").value.split(/\r?\n/);
  $("#batchOut").textContent = "Checking...";
  showBatch(post("/api/batch", { urls }));
});
$("#batchFile").addEventListener("change", e => {
  const f = e.target.files[0]; if (!f) return;
  const fd = new FormData(); fd.append("file", f);
  $("#batchOut").textContent = "Checking...";
  showBatch(api("/api/batch/upload", { method: "POST", body: fd }));
  e.target.value = "";
});
$("#batchFileLabel").addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("#batchFile").click(); } });

/* ---------------------------------------------------------------- history */
let hist = { q: "", v: "", offset: 0, total: 0 };
const PAGE = 15;
function timeAgo(iso) {
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return Math.floor(s / 60) + " min ago";
  if (s < 86400) return Math.floor(s / 3600) + " h ago";
  return Math.floor(s / 86400) + " d ago";
}
async function loadHistory(reset) {
  if (reset) hist.offset = 0;
  const qs = new URLSearchParams({ q: hist.q, verdict: hist.v, limit: PAGE, offset: hist.offset });
  const d = await api("/api/history?" + qs);
  hist.total = d.total;
  const body = $("#rows"); if (reset) body.replaceChildren();
  d.rows.forEach(r => {
    const tr = el("tr");
    const u = el("td", "url", r.url); u.title = r.url;
    const v = el("td"); v.append(el("span", "pill " + r.verdict, r.verdict === "phishing" ? "Phishing" : "Safe"));
    const risk = Math.round(r.probability * 100);
    const k = el("td"); const w = el("div", "rk"); const bar = el("i");
    bar.style.setProperty("--w", risk + "%"); bar.style.setProperty("--c", r.verdict === "phishing" ? DANGER : SAFE);
    w.append(bar, el("span", null, String(risk))); k.append(w);
    tr.append(u, v, k, el("td", "when", timeAgo(r.created_at)));
    body.append(tr);
  });
  hist.offset += d.rows.length;
  $("#empty").hidden = d.total > 0;
  $("#more").hidden = hist.offset >= d.total;
}
$("#more").addEventListener("click", () => loadHistory(false));
let qT; $("#q").addEventListener("input", e => { clearTimeout(qT); qT = setTimeout(() => { hist.q = e.target.value.trim(); loadHistory(true); }, 250); });
$("#fCtl").addEventListener("click", e => {
  const b = e.target.closest("button"); if (!b) return;
  hist.v = b.dataset.v;
  $("#fCtl").querySelectorAll("button").forEach(x => x.setAttribute("aria-pressed", x === b));
  loadHistory(true);
});
async function clearAll() {
  if (!confirm("Delete all saved checks? This cannot be undone.")) return;
  await api("/api/history", { method: "DELETE" });
  refreshActivity(); loadHistory(true);
}
$("#clearAll").addEventListener("click", clearAll);

/* ---------------------------------------------------------------- start */
checkHealth(); showSample(); refreshActivity(); loadHistory(true);
