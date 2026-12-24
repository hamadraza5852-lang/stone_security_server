const 【entity-express¦canonical_name=express】 = require("【entity-express¦canonical_name=express】");
const cors = require("cors");
const dns = require("dns").promises;
const tls = require("tls");

const app = 【entity-express¦canonical_name=express】();
app.use(cors());
app.use(【entity-express¦canonical_name=express】.json());

function isPrivateHost(host) {
  return host === "localhost" || host.startsWith("127.") || host.startsWith("10.") ||
    host.startsWith("192.168.") || host.startsWith("172.16.") || host.startsWith("172.17.") ||
    host.startsWith("172.18.") || host.startsWith("172.19.") || host.startsWith("172.2") ||
    host.startsWith("172.30.") || host.startsWith("172.31.");
}

async function getPage(url) {
  try {
    const res = await fetch(url, {
      redirect: "follow",
      signal: AbortSignal.timeout(8000),
      headers: { "User-Agent": "STONE-SECURITY-Scanner" }
    });
    const text = await res.text();
    return { ok: true, status: res.status, headers: res.headers, text: text.slice(0, 200000), finalUrl: res.url };
  } catch (e) {
    return { ok: false, status: 0, headers: new Headers(), text: "", finalUrl: url };
  }
}

async function getPageFast(url) {
  try {
    const res = await fetch(url, {
      redirect: "manual",
      signal: AbortSignal.timeout(3000),
      headers: { "User-Agent": "STONE-SECURITY-Scanner" }
    });
    const text = await res.text();
    return { ok: true, status: res.status, headers: res.headers, text: text.slice(0, 50000), finalUrl: res.url };
  } catch (e) {
    return { ok: false, status: 0, headers: new Headers(), text: "", finalUrl: url };
  }
}

function checkSSL(host) {
  return new Promise((resolve) => {
    const socket = tls.connect(443, host, { servername: host, timeout: 6000 }, () => {
      const cert = socket.getPeerCertificate();
      const version = socket.getProtocol();
      socket.end();
      if (!cert || !cert.valid_to) return resolve({ valid: false, daysLeft: null, version });
      const daysLeft = Math.floor((new Date(cert.valid_to) - new Date()) / 86400000);
      resolve({ valid: daysLeft > 0, daysLeft, version });
    });
    socket.on("error", () => resolve({ valid: false, daysLeft: null, version: null }));
    socket.on("timeout", () => { socket.destroy(); resolve({ valid: false, daysLeft: null, version: null }); });
  });
}

app.get("/", (req, res) => res.send("STONE SECURITY Server is running"));

app.get("/check", async (req, res) => {
  let raw = (req.query.url || "").trim();
  if (!raw) return res.json({ error: "Enter the link" });
  if (!raw.startsWith("http")) raw = "https://" + raw;
  let url;
  try { url = new URL(raw); } catch (e) { return res.json({ error: "Wrong link" }); }
  const host = url.hostname.toLowerCase();
  if (isPrivateHost(host)) return res.json({ error: "This website cannot be checked" });
  const base = url.origin;
  const isHttps = url.protocol === "https:";

  const page = await getPage(base);
  const h = page.headers;
  const html = page.text.toLowerCase();

  const [envFile, gitFile, robots, sitemap, backup, apiDocs, errorPage] = await Promise.all([
    getPage(base + "/.env"),
    getPage(base + "/.git/HEAD"),
    getPage(base + "/robots.txt"),
    getPage(base + "/sitemap.xml"),
    getPage(base + "/backup.zip"),
    getPage(base + "/api/docs"),
    getPage(base + "/stone-security-test-page-404")
  ]);

  const [
    adminPage, configFile, databaseFile, logFile, phpInfo, serverStatus, uploadFolder, testPage,
    wpLogin, wpAuthor, wpXmlrpc, wpReadme, wpUploads, wpPlugins
  ] = await Promise.all([
    getPageFast(base + "/admin"),
    getPageFast(base + "/config.php.bak"),
    getPageFast(base + "/database.sql"),
    getPageFast(base + "/error.log"),
    getPageFast(base + "/phpinfo.php"),
    getPageFast(base + "/server-status"),
    getPageFast(base + "/uploads/"),
    getPageFast(base + "/test.php"),
    getPageFast(base + "/wp-login.php"),
    getPageFast(base + "/?author=1"),
    getPageFast(base + "/xmlrpc.php"),
    getPageFast(base + "/readme.html"),
    getPageFast(base + "/wp-content/uploads/"),
    getPageFast(base + "/wp-content/plugins/")
  ]);

  let spf = false, dmarc = false, dkim = false, dnssec = false, domainAgeDays = null;
  let hasMx = false, hasCaa = false, cnameList = [];
  try { spf = (await dns.resolveTxt(host)).flat().join(" ").includes("v=spf1"); } catch (e) {}
  try { dmarc = (await dns.resolveTxt("_dmarc." + host)).flat().join(" ").includes("v=DMARC1"); } catch (e) {}
  for (const sel of ["google", "default", "selector1", "selector2", "k1"]) {
    try {
      const t = (await dns.resolveTxt(sel + "._domainkey." + host)).flat().join(" ");
      if (t.includes("v=DKIM1") || t.includes("p=")) { dkim = true; break; }
    } catch (e) {}
  }
  try { hasMx = (await dns.resolveMx(host)).length > 0; } catch (e) {}
  try { hasCaa = (await dns.resolveCaa(host)).length > 0; } catch (e) {}
  try { cnameList = await dns.resolveCname(host); } catch (e) {}
  try {
    const r = await fetch("https://dns.google/resolve?name=" + host + "&type=A&do=1", { signal: AbortSignal.timeout(6000) });
    const j = await r.json();
    dnssec = j.AD === true;
  } catch (e) {}
  try {
    const r = await fetch("https://rdap.org/domain/" + host, { signal: AbortSignal.timeout(6000) });
    const j = await r.json();
    const reg = (j.events || []).find(e => e.eventAction === "registration");
    if (reg) domainAgeDays = Math.floor((Date.now() - new Date(reg.eventDate)) / 86400000);
  } catch (e) {}

  const ssl = isHttps ? await checkSSL(host) : { valid: false, daysLeft: null, version: null };
  const cookie = h.get("set-cookie") || "";
  const csp = h.get("content-security-policy") || "";

  const hasAt = raw.includes("@");
  const hasIP = /\d+\.\d+\.\d+\.\d+/.test(host);
  const hasDash = host.includes("-");
  const triple = /(.)\1\1/.test(host);
  const fakeBrand = /goooogle|goggle|gooogle|facebok|amazom/.test(host);
  const phishing = hasAt || fakeBrand || hasIP;
  const suspicious = /free|login|secure|verify|price|1000/.test(host);
  const externalLinks = (html.match(/href="https?:\/\//g) || []).length;
  const hasLogin = html.includes("login") || html.includes("sign in");
  const hasPassword = html.includes('type="password"') || html.includes("type='password'");
  const mixed = isHttps && html.includes('src="http://');
  const redirected = page.finalUrl && new URL(page.finalUrl).hostname.toLowerCase() !== host;

  const isWordPress = html.includes("wp-content") || html.includes("wp-includes") ||
    wpLogin.text.toLowerCase().includes("wordpress");
  const wpVersion = /name=["']generator["'][^>]*wordpress\s*[0-9]/i.test(page.text);
  const takeoverServices = /github\.io|herokuapp\.com|azurewebsites\.net|cloudfront\.net|s3\.amazonaws\.com|netlify\.app|vercel\.app/;
  const takeoverRisk = cnameList.some(c => takeoverServices.test(c.toLowerCase())) && page.status === 404;

  const S = "SECURE", C = "CHECK", R = "RISK";
  const result = (name, status) => ({ name, status });
  const low = (p) => p.text.toLowerCase();

  const checks = [
    result("HTTPS Check", isHttps ? S : R),
    result("Phishing Check", phishing ? R : S),
    result("Dash Typosquat Check", hasDash ? C : S),
    result("Typosquat Domain Check", triple || fakeBrand || hasAt ? R : S),
    result("Long URL Attack Check", raw.length > 75 ? R : S),
    result("Subdomain Attack Check", host.split(".").length > 3 ? R : S),
    result("IP-Based URL Check", hasIP ? R : S),
    result("Short Link Check", host.length < 10 ? C : S),
    result("Double Slash Check", raw.indexOf("//", 8) > -1 ? C : S),
    result("Port Check", /:8080|:8000/.test(raw) ? R : S),
    result("SSL Valid Check", ssl.valid ? S : R),
    result("Domain Age Check", domainAgeDays === null ? C : domainAgeDays > 180 ? S : R),
    result("Suspicious Words Check", suspicious ? R : S),
    result("Multiple Dots Check", (host.match(/\./g) || []).length > 3 ? R : S),
    result("Numbers in Domain Check", /[0-9]/.test(host) ? C : S),
    result("Homograph Check", host.includes("_") || /xn--/.test(host) ? R : S),
    result("Redirect Check", redirected ? C : S),
    result("Login Page Check", hasLogin && !isHttps ? R : S),
    result("Password Form Check", hasPassword && !isHttps ? R : hasPassword ? S : C),
    result("Popup Check", html.includes("window.open") ? C : S),
    result("Ads Check", /googlesyndication|doubleclick/.test(html) ? C : S),
    result("External Links Check", externalLinks > 50 ? C : S),
    result("Image Links Check", html.includes("<img") ? S : C),
    result("Contact Page Check", html.includes("contact") ? S : C),
    result("Privacy Policy Check", html.includes("privacy") ? S : C),
    result("Terms Page Check", html.includes("terms") ? S : C),
    result("Social Links Check", /facebook\.com|instagram\.com|linkedin\.com|twitter\.com|x\.com/.test(html) ? S : C),
    result("Copyright Check", html.includes("copyright") || html.includes("©") ? S : C),
    result("Sitemap Check", sitemap.status === 200 ? S : C),
    result("Robots.txt Check", robots.status === 200 ? S : C),
    result("Security Headers Basic Check", h.get("x-frame-options") && h.get("x-content-type-options") ? S : R),
    result("XSS Protection Check", csp ? S : C),
    result("DNSSEC Missing", dnssec ? S : C),
    result("SPF Record Missing", spf ? S : R),
    result("DKIM Missing", dkim ? S : C),
    result("DMARC Policy Missing", dmarc ? S : R),
    result("Mixed Content", mixed ? R : S),
    result("Weak TLS Version", ssl.version === "TLSv1.2" || ssl.version === "TLSv1.3" ? S : ssl.version ? R : C),
    result("SSL Certificate Expiring", ssl.daysLeft === null ? C : ssl.daysLeft > 30 ? S : ssl.daysLeft > 0 ? C : R),
    result("Directory Listing Enabled", html.includes("index of /") ? R : S),
    result("Exposed .env File", envFile.status === 200 && envFile.text.includes("=") ? R : S),
    result("Exposed Git Repository", gitFile.status === 200 && gitFile.text.includes("ref:") ? R : S),
    result("Backup Files Exposed", backup.status === 200 ? R : S),
    result("Server Information Disclosure", h.get("server") ? C : S),
    result("Error Message Information Leak", /stack trace|sql syntax|exception in/.test(errorPage.text.toLowerCase()) ? R : S),
    result("Cookie Secure Flag Missing", !cookie ? C : cookie.toLowerCase().includes("secure") ? S : R),
    result("Cookie HttpOnly Missing", !cookie ? C : cookie.toLowerCase().includes("httponly") ? S : R),
    result("Cookie SameSite Missing", !cookie ? C : cookie.toLowerCase().includes("samesite") ? S : C),
    result("Subresource Integrity Missing", html.includes("integrity=") ? S : C),
    result("Weak Cache Control", h.get("cache-control") ? S : C),
    result("API Documentation Exposure", apiDocs.status === 200 && /swagger|openapi/.test(apiDocs.text.toLowerCase()) ? R : S),
    result("HSTS Header Check", h.get("strict-transport-security") ? S : R),
    result("X-Frame-Options Check", h.get("x-frame-options") ? S : R),
    result("X-Content-Type-Options Check", h.get("x-content-type-options") ? S : R),
    result("Referrer Policy Check", h.get("referrer-policy") ? S : C),
    result("Permissions Policy Check", h.get("permissions-policy") ? S : C),
    result("Content Security Policy Check", csp ? S : C),
    result("Rate Limiting Missing", C),
    result("Admin Page Exposed", adminPage.status === 200 && /password|admin|login/.test(low(adminPage)) ? C : S),
    result("Config File Exposed", configFile.status === 200 && /db_|database|password|<\?php/.test(low(configFile)) ? R : S),
    result("Database File Exposed", databaseFile.status === 200 && /create table|insert into|mysql dump/.test(low(databaseFile)) ? R : S),
    result("Log File Exposed", logFile.status === 200 && /error|warning|fatal|stack trace/.test(low(logFile)) ? R : S),
    result("PHP Info Exposed", phpInfo.status === 200 && low(phpInfo).includes("php version") ? R : S),
    result("Server Status Page Exposed", serverStatus.status === 200 && low(serverStatus).includes("apache server status") ? R : S),
    result("Upload Folder Exposed", uploadFolder.status === 200 && low(uploadFolder).includes("index of") ? R : S),
    result("Test Page Exposed", testPage.status === 200 && /php version|phpinfo|test page/.test(low(testPage)) ? R : S),
    result("WordPress Detected", isWordPress ? C : S),
    result("WordPress Version Exposed", !isWordPress ? S : wpVersion ? R : S),
    result("WordPress Login Page Exposed", !isWordPress ? S : wpLogin.status === 200 ? C : S),
    result("WordPress User Enumeration", !isWordPress ? S : wpAuthor.status >= 300 && wpAuthor.status < 400 ? R : C),
    result("WordPress XML-RPC Enabled", !isWordPress ? S : wpXmlrpc.status === 200 && low(wpXmlrpc).includes("xml-rpc") ? R : S),
    result("WordPress Readme Exposed", !isWordPress ? S : wpReadme.status === 200 && low(wpReadme).includes("wordpress") ? R : S),
    result("WordPress Uploads Listing", !isWordPress ? S : wpUploads.status === 200 && low(wpUploads).includes("index of") ? R : S),
    result("WordPress Plugin Folder Exposed", !isWordPress ? S : wpPlugins.status === 200 && low(wpPlugins).includes("index of") ? R : S),
    result("MX Record Missing", hasMx ? S : C),
    result("CAA Record Missing", hasCaa ? S : C),
    result("Subdomain Takeover Risk", takeoverRisk ? R : cnameList.length ? C : S),
    result("Email Spoofing Risk", spf && dmarc ? S : R)
  ];

  res.json({ website: base, host, sslDaysLeft: ssl.daysLeft, domainAgeDays, checks });
});

if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, () => console.log("Server running on " + PORT));
}
module.exports = app;
