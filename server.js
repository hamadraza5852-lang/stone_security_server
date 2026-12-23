const express = require("express");
const cors = require("cors");
const dns = require("dns").promises;
const tls = require("tls");

const app = express();
app.use(cors());
app.use(express.json());

function isPrivateHost(host) {
  return (
    host === "localhost" ||
    host.startsWith("127.") ||
    host.startsWith("10.") ||
    host.startsWith("192.168.") ||
    host.startsWith("172.16.") ||
    host.startsWith("172.17.") ||
    host.startsWith("172.18.") ||
    host.startsWith("172.19.") ||
    host.startsWith("172.2") ||
    host.startsWith("172.30.") ||
    host.startsWith("172.31.")
  );
}

async function getPage(url) {
  try {
    const res = await fetch(url, {
      redirect: "follow",
      signal: AbortSignal.timeout(8000),
      headers: { "User-Agent": "STONE-SECURITY-Scanner" }
    });
    const text = await res.text();
    return { ok: true, status: res.status, headers: res.headers, text: text.slice(0, 5000) };
  } catch (e) {
    return { ok: false, status: 0, headers: new Headers(), text: "" };
  }
}

function checkSSL(host) {
  return new Promise((resolve) => {
    const socket = tls.connect(443, host, { servername: host, timeout: 6000 }, () => {
      const cert = socket.getPeerCertificate();
      socket.end();
      if (!cert || !cert.valid_to) return resolve({ valid: false, daysLeft: null });
      const daysLeft = Math.floor((new Date(cert.valid_to) - new Date()) / 86400000);
      resolve({ valid: daysLeft > 0, daysLeft });
    });
    socket.on("error", () => resolve({ valid: false, daysLeft: null }));
    socket.on("timeout", () => { socket.destroy(); resolve({ valid: false, daysLeft: null }); });
  });
}

app.get("/", (req, res) => {
  res.send("STONE SECURITY Server is running");
});

app.get("/check", async (req, res) => {
  let raw = (req.query.url || "").trim();
  if (!raw) return res.json({ error: "Enter the link" });
  if (!raw.startsWith("http")) raw = "https://" + raw;

  let url;
  try { url = new URL(raw); } catch (e) { return res.json({ error: "Wrong link" }); }

  const host = url.hostname.toLowerCase();
  if (isPrivateHost(host)) return res.json({ error: "This website cannot be checked" });

  const base = url.origin;
  const page = await getPage(base);
  const h = page.headers;

  const envFile = await getPage(base + "/.env");
  const gitFile = await getPage(base + "/.git/HEAD");
  const robots = await getPage(base + "/robots.txt");
  const sitemap = await getPage(base + "/sitemap.xml");

  let spf = false, dmarc = false;
  try {
    const txt = await dns.resolveTxt(host);
    spf = txt.flat().join(" ").includes("v=spf1");
  } catch (e) {}
  try {
    const txt = await dns.resolveTxt("_dmarc." + host);
    dmarc = txt.flat().join(" ").includes("v=DMARC1");
  } catch (e) {}

  const ssl = url.protocol === "https:" ? await checkSSL(host) : { valid: false, daysLeft: null };
  const cookie = h.get("set-cookie") || "";

  function result(name, status) { return { name, status }; }
  const S = "SECURE", C = "CHECK", R = "RISK";

  const checks = [
    result("HTTPS Check", url.protocol === "https:" ? S : R),
    result("SSL Valid Check", ssl.valid ? S : R),
    result("SSL Certificate Expiring", ssl.daysLeft === null ? C : ssl.daysLeft > 30 ? S : ssl.daysLeft > 0 ? C : R),
    result("Security Headers Basic Check",
      h.get("x-frame-options") && h.get("x-content-type-options") ? S : R),
    result("XSS Protection Check", h.get("content-security-policy") ? S : C),
    result("SPF Record Missing", spf ? S : R),
    result("DMARC Policy Missing", dmarc ? S : R),
    result("Exposed .env File", envFile.status === 200 && envFile.text.includes("=") ? R : S),
    result("Exposed Git Repository", gitFile.status === 200 && gitFile.text.includes("ref:") ? R : S),
    result("Directory Listing Enabled", page.text.toLowerCase().includes("index of /") ? R : S),
    result("Server Information Disclosure", h.get("server") ? C : S),
    result("Cookie Secure Flag Missing", !cookie ? C : cookie.toLowerCase().includes("secure") ? S : R),
    result("Cookie HttpOnly Missing", !cookie ? C : cookie.toLowerCase().includes("httponly") ? S : R),
    result("Cookie SameSite Missing", !cookie ? C : cookie.toLowerCase().includes("samesite") ? S : C),
    result("Robots.txt Check", robots.status === 200 ? S : C),
    result("Sitemap Check", sitemap.status === 200 ? S : C)
  ];

  res.json({ website: base, host, sslDaysLeft: ssl.daysLeft, checks });
});

if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, () => console.log("Server running on " + PORT));
}
module.exports = app;
