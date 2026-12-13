"use strict";

const $ = (id) => document.getElementById(id);

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

const SAMPLES = [
  ["Fake KYC SMS", "Dear customer, your SBI account will be blocked today. Update KYC immediately: http://sbi-kyc-update.xyz/login"],
  ["Digital arrest call", "This is CBI. A parcel in your name has narcotics. You are under digital arrest. Install AnyDesk and do not tell anyone."],
  ["Lottery prize", "Congratulations! You have won Rs 25,00,000 in the KBC lucky draw. Pay Rs 5000 processing fee to claim your reward."],
  ["Real bank OTP", "Your OTP for login is 483920. Do not share it with anyone. - HDFC Bank"],
];
for (const [label, text] of SAMPLES) {
  const b = el("button", null, label);
  b.type = "button";
  b.addEventListener("click", () => { $("msg").value = text; $("scan").click(); });
  $("chips").append(b);
}

function esc(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }
function pattern(m) {
  return m.split(/[^a-z0-9]+/i).filter(Boolean).map(esc).join("[^a-z0-9]+");
}

// Builds the message with matched phrases and links wrapped in <mark>.
function highlight(text, marks) {
  const box = el("p", "msgbox");
  const pats = [...new Set(marks)].map(pattern).filter(Boolean).sort((a, b) => b.length - a.length);
  if (!pats.length) { box.textContent = text; return box; }
  const re = new RegExp(pats.join("|"), "gi");
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (!m[0].length) { re.lastIndex++; continue; }
    box.append(text.slice(last, m.index), el("mark", null, m[0]));
    last = m.index + m[0].length;
  }
  box.append(text.slice(last));
  return box;
}

const VERDICT = {
  high: "Very likely a scam",
  moderate: "Suspicious",
  low: "No strong scam signs",
};

function render(text, r) {
  const out = $("out");
  const top = el("div", "panel");
  const v = el("div", "verdict " + r.level, VERDICT[r.level] || r.level);
  v.append(el("small", null, "  risk score " + r.score + " / 100"));
  const meter = el("div", "meter");
  const fill = el("div", "fill-" + r.level);
  fill.style.width = Math.max(r.score, 3) + "%";
  meter.append(fill);
  top.append(v, meter);
  if (r.level === "low") top.append(el("p", "muted", "That does not prove it is safe. Never share an OTP or PIN, and do not pay because of a message."));
  out.append(top);

  const marks = r.reasons.flatMap((x) => x.marks);
  const msg = el("div", "panel");
  msg.append(el("h2", null, "Your message, with warning signs marked"), highlight(text, marks));
  out.append(msg);

  for (const x of r.reasons) {
    const c = el("div", "reason " + x.severity);
    c.append(el("h3", null, x.title), el("p", null, x.detail));
    out.append(c);
  }
  if (r.advice.length) {
    const tips = el("div", "panel");
    tips.append(el("h2", null, "What to do"));
    const ul = el("ul", "tips");
    for (const t of r.advice) ul.append(el("li", null, t));
    tips.append(ul);
    out.append(tips);
  }
}

$("scan").addEventListener("click", async () => {
  const out = $("out");
  out.replaceChildren();
  const text = $("msg").value.trim();
  if (text.length < 5) { out.append(el("p", "err", "Paste a message first.")); return; }
  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "Request failed");
    render(text, data);
  } catch (e) {
    out.append(el("p", "err", e.message));
  }
});