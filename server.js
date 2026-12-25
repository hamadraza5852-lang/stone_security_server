const express = require("express");
const cors = require("cors");
const dns = require("dns").promises;
const tls = require("tls");

const app = express();
app.use(cors());
app.use(express.json());

function isPrivateHost(host) {
  return host === "localhost" || host.startsWith("127.") || host.startsWith("10.") ||
    host.startsWith("192.168.") || host.startsWith("172.16.") || host.startsWith("172.17.") ||
    host.startsWith("172.18.") || host.startsWith("172.19.") || host.startsWith("172.2") ||
    host.startsWith("172.30.") || host.startsWith("172.31.");
}

function mainDomain(host) {
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  const twoPart = ["co.uk", "com.pk", "org.pk", "net.pk", "co.in", "com.au", "com.br"];
  const lastTwo = parts.slice(-2).join(".");
  if (twoPart.includes(lastTwo)) return parts.slice(-3).join(".");
  return parts.slice(-2).join(".");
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
  const domain = mainDomain(host);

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
    wpLogin, wpAuthor, wpXmlrpc, wpReadme, wpUploads, wpPlugins,
    httpPage, dsStore, openRedirect, securityTxt, contactPage, contactUsPage, aboutPage, rootSecurityTxt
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
    getPageFast(base + "/wp-content/plugins/"),
    getPage("http://" + host),
    getPageFast(base + "/.DS_Store"),
    getPageFast(base + "/?next=https://example.com"),
    getPageFast(base + "/.well-known/security.txt"),
    getPage(base + "/contact"),
    getPage(base + "/contact-us"),
    getPage(base + "/about"),
    getPageFast(base + "/security.txt")
  ]);

  let spf = false, dmarc = false, dkim = false, dnssec = false, domainAgeDays = null;
  let hasMx = false, hasCaa = false, cnameList = [];
  try { spf = (await dns.resolveTxt(domain)).flat().join(" ").includes("v=spf1"); } catch (e) {}
  try { dmarc = (await dns.resolveTxt("_dmarc." + domain)).flat().join(" ").includes("v=DMARC1"); } catch (e) {}
  for (const sel of ["google", "default", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2", "20230601", "20210112", "20161025", "mandrill", "mxvault", "everlytickey1", "everlytickey2", "eversrv"]) {
    try {
      const t = (await dns.resolveTxt(sel + "._domainkey." + domain)).flat().join(" ");
      if (t.includes("v=DKIM1") || t.includes("p=")) { dkim = true; break; }
    } catch (e) {}
  }
  try { hasMx = (await dns.resolveMx(domain)).length > 0; } catch (e) {}
  try { hasCaa = (await dns.resolveCaa(domain)).length > 0; } catch (e) {}
  try { cnameList = await dns.resolveCname(host); } catch (e) {}
  try {
    const r = await fetch("https://dns.google/resolve?name=" + domain + "&type=A&do=1", { signal: AbortSignal.timeout(6000) });
    const j = await r.json();
    dnssec = j.AD === true;
  } catch (e) {}
  try {
    const r = await fetch("https://rdap.org/domain/" + domain, { signal: AbortSignal.timeout(6000) });
    const j = await r.json();
    const reg = (j.events || []).find(e => e.eventAction === "registration");
    if (reg) domainAgeDays = Math.floor((Date.now() - new Date(reg.eventDate)) / 86400000);
  } catch (e) {}

  const ssl = isHttps ? await checkSSL(host) : { valid: false, daysLeft: null, version: null };
  const cookie = h.get("set-cookie") || "";
  const csp = h.get("content-security-policy") || h.get("content-security-policy-report-only") || "";
  const referrerPolicy = h.get("referrer-policy") || (html.includes('name="referrer"') ? "meta" : "");
  const permissionsPolicy = h.get("permissions-policy") || h.get("feature-policy") || "";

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
  const shortener = /^(bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|rebrand\.ly)$/.test(host);

  const serverName = (h.get("server") || "").toLowerCase();
  const knownProtection = /gws|cloudflare|akamai|cloudfront|fastly|incapsula|sucuri/.test(serverName) || h.get("cf-ray");
  const rateLimit = h.get("x-ratelimit-limit") || h.get("ratelimit-limit") || h.get("retry-after") || h.get("x-rate-limit-limit") || knownProtection;

  const extraHtml = (aboutPage.text + " " + contactPage.text + " " + contactUsPage.text).toLowerCase();
  const allHtml = html + " " + extraHtml;
  const hasAds = /googlesyndication|doubleclick|adsbygoogle|adservice|taboola|outbrain/.test(html);
  const hasHttpImage = /<img[^>]+src=["']http:\/\//.test(html);
  const hasContact = contactPage.status === 200 || contactUsPage.status === 200 ||
    /contact/.test(allHtml) || allHtml.includes("mailto:");
  const hasSocial = /facebook\.com|instagram\.com|twitter\.com|x\.com|linkedin\.com|youtube\.com|tiktok\.com/.test(allHtml);
  const hasCopyright = allHtml.includes("copyright") || page.text.includes("©") || aboutPage.text.includes("©") || allHtml.includes("&copy;");
  const hasSecurityTxt = (securityTxt.status === 200 && securityTxt.text.toLowerCase().includes("contact")) ||
    (rootSecurityTxt.status === 200 && rootSecurityTxt.text.toLowerCase().includes("contact"));

  const isWordPress = html.includes("wp-content") || html.includes("wp-includes") ||
    wpLogin.text.toLowerCase().includes("wordpress");
  const wpVersion = /name=["']generator["'][^>]*wordpress\s*[0-9]/i.test(page.text);
  const takeoverServices = /github\.io|herokuapp\.com|azurewebsites\.net|cloudfront\.net|s3\.amazonaws\.com|netlify\.app|vercel\.app/;
  const takeoverRisk = cnameList.some(c => takeoverServices.test(c.toLowerCase())) && page.status === 404;

  const hsts = (h.get("strict-transport-security") || "").toLowerCase();
  const httpRedirects = (httpPage.finalUrl || "").toLowerCase().startsWith("https://");
  const corsHeader = h.get("access-control-allow-origin") || "";
  const serverHeader = h.get("server") || "";
  const robotsText = robots.text.toLowerCase();
  const redirectLocation = (openRedirect.headers.get("location") || "").toLowerCase();
  const jqueryMatch = html.match(/jquery[-.](\d+)\.(\d+)\.(\d+)/);
  const jqueryOld = jqueryMatch && (Number(jqueryMatch[1]) < 3 || (Number(jqueryMatch[1]) === 3 && Number(jqueryMatch[2]) < 5));
  const externalScripts = (html.match(/<script[^>]+src=["']https?:\/\//g) || []).length;
  const scriptsWithSri = (html.match(/<script[^>]+integrity=/g) || []).length;

  const S = "SECURE", R = "RISK";
  const result = (name, status) => ({ name, status });
  const low = (p) => p.text.toLowerCase();

  const checks = [
    result("HTTPS Check", isHttps ? S : R),
    result("Phishing Check", phishing ? R : S),
    result("Dash Typosquat Check", hasDash && (fakeBrand || suspicious) ? R : S),
    result("Typosquat Domain Check", triple || fakeBrand || hasAt ? R : S),
    result("Long URL Attack Check", raw.length > 75 ? R : S),
    result("Subdomain Attack Check", host.split(".").length > 3 ? R : S),
    result("IP-Based URL Check", hasIP ? R : S),
    result("Short Link Check", shortener ? R : S),
    result("Double Slash Check", raw.indexOf("//", 8) > -1 ? R : S),
    result("Port Check", /:8080|:8000/.test(raw) ? R : S),
    result("SSL Valid Check", ssl.valid ? S : R),
    result("Domain Age Check", domainAgeDays !== null && domainAgeDays > 180 ? S : R),
    result("Suspicious Words Check", suspicious ? R : S),
    result("Multiple Dots Check", (host.match(/\./g) || []).length > 3 ? R : S),
    result("Numbers in Domain Check", (host.match(/[0-9]/g) || []).length >= 4 ? R : S),
    result("Homograph Check", host.includes("_") || /xn--/.test(host) ? R : S),
    result("Redirect Check", redirected ? R : S),
    result("Login Page Check", hasLogin && !isHttps ? R : S),
    result("Password Form Check", hasPassword && !isHttps ? R : S),
    result("Popup Check", html.includes("window.open") ? R : S),
    result("Ads Check", hasAds ? R : S),
    result("External Links Check", externalLinks > 100 ? R : S),
    result("Image Links Check", hasHttpImage ? R : S),
    result("Contact Page Check", hasContact ? S : R),
    result("Privacy Policy Check", html.includes("privacy") ? S : R),
    result("Terms Page Check", html.includes("terms") ? S : R),
    result("Social Links Check", hasSocial ? S : R),
    result("Copyright Check", hasCopyright ? S : R),
    result("Sitemap Check", sitemap.status === 200 ? S : R),
    result("Robots.txt Check", robots.status === 200 ? S : R),
    result("Security Headers Basic Check", h.get("x-frame-options") && h.get("x-content-type-options") ? S : R),
    result("XSS Protection Check", csp ? S : R),
    result("DNSSEC Missing", dnssec ? S : R),
    result("SPF Record Missing", spf ? S : R),
    result("DKIM Missing", dkim ? S : R),
    result("DMARC Policy Missing", dmarc ? S : R),
    result("Mixed Content", mixed ? R : S),
    result("Weak TLS Version", ssl.version === "TLSv1.2" || ssl.version === "TLSv1.3" ? S : R),
    result("SSL Certificate Expiring", ssl.daysLeft !== null && ssl.daysLeft > 30 ? S : R),
    result("Directory Listing Enabled", html.includes("index of /") ? R : S),
    result("Exposed .env File", envFile.status === 200 && envFile.text.includes("=") ? R : S),
    result("Exposed Git Repository", gitFile.status === 200 && gitFile.text.includes("ref:") ? R : S),
    result("Backup Files Exposed", backup.status === 200 ? R : S),
    result("Server Information Disclosure", /[0-9]/.test(serverHeader) ? R : S),
    result("Error Message Information Leak", /stack trace|sql syntax|exception in/.test(errorPage.text.toLowerCase()) ? R : S),
    result("Cookie Secure Flag Missing", cookie && cookie.toLowerCase().includes("secure") ? S : cookie ? R : S),
    result("Cookie HttpOnly Missing", cookie && cookie.toLowerCase().includes("httponly") ? S : cookie ? R : S),
    result("Cookie SameSite Missing", cookie && cookie.toLowerCase().includes("samesite") ? S : cookie ? R : S),
    result("Subresource Integrity Missing", externalScripts === 0 || scriptsWithSri > 0 ? S : R),
    result("Weak Cache Control", h.get("cache-control") ? S : R),
    result("API Documentation Exposure", apiDocs.status === 200 && /swagger|openapi/.test(apiDocs.text.toLowerCase()) ? R : S),
    result("Rate Limiting Missing", rateLimit ? S : R),
    result("HSTS Header Check", h.get("strict-transport-security") ? S : R),
    result("X-Frame-Options Check", h.get("x-frame-options") ? S : R),
    result("X-Content-Type-Options Check", h.get("x-content-type-options") ? S : R),
    result("Referrer Policy Check", referrerPolicy ? S : R),
    result("Permissions Policy Check", permissionsPolicy ? S : R),
    result("Content Security Policy Check", csp ? S : R),
    result("Admin Page Exposed", adminPage.status === 200 && /password|admin|login/.test(low(adminPage)) ? R : S),
    result("Config File Exposed", configFile.status === 200 && /db_|database|password|<\?php/.test(low(configFile)) ? R : S),
    result("Database File Exposed", databaseFile.status === 200 && /create table|insert into|mysql dump/.test(low(databaseFile)) ? R : S),
    result("Log File Exposed", logFile.status === 200 && /error|warning|fatal|stack trace/.test(low(logFile)) ? R : S),
    result("PHP Info Exposed", phpInfo.status === 200 && low(phpInfo).includes("php version") ? R : S),
    result("Server Status Page Exposed", serverStatus.status === 200 && low(serverStatus).includes("apache server status") ? R : S),
    result("Upload Folder Exposed", uploadFolder.status === 200 && low(uploadFolder).includes("index of") ? R : S),
    result("Test Page Exposed", testPage.status === 200 && /php version|phpinfo|test page/.test(low(testPage)) ? R : S),
    result("WordPress Detected", isWordPress ? R : S),
    result("WordPress Version Exposed", !isWordPress ? S : wpVersion ? R : S),
    result("WordPress Login Page Exposed", !isWordPress ? S : wpLogin.status === 200 ? R : S),
    result("WordPress User Enumeration", !isWordPress ? S : wpAuthor.status >= 300 && wpAuthor.status < 400 ? R : S),
    result("WordPress XML-RPC Enabled", !isWordPress ? S : wpXmlrpc.status === 200 && low(wpXmlrpc).includes("xml-rpc") ? R : S),
    result("WordPress Readme Exposed", !isWordPress ? S : wpReadme.status === 200 && low(wpReadme).includes("wordpress") ? R : S),
    result("WordPress Uploads Listing", !isWordPress ? S : wpUploads.status === 200 && low(wpUploads).includes("index of") ? R : S),
    result("WordPress Plugin Folder Exposed", !isWordPress ? S : wpPlugins.status === 200 && low(wpPlugins).includes("index of") ? R : S),
    result("MX Record Missing", hasMx ? S : R),
    result("CAA Record Missing", hasCaa ? S : R),
    result("Subdomain Takeover Risk", takeoverRisk ? R : S),
    result("Email Spoofing Risk", spf && dmarc ? S : R),
    result("HTTP to HTTPS Redirect Missing", httpRedirects ? S : R),
    result("HSTS Preload Missing", hsts ? S : R),
    result("Clickjacking Frame Protection Missing", h.get("x-frame-options") || csp.toLowerCase().includes("frame-ancestors") ? S : R),
    result("CORS Wildcard Exposure", corsHeader === "*" ? R : S),
    result("Server Version Exposed", /[0-9]/.test(serverHeader) ? R : S),
    result("X-Powered-By Exposed", h.get("x-powered-by") ? R : S),
    result("DS Store File Exposed", dsStore.status === 200 && dsStore.text.includes("Bud1") ? R : S),
    result("Robots Sensitive Path Exposed", /disallow:\s*\/(admin|backup|private|config)/.test(robotsText) ? R : S),
    result("Open Redirect Risk", redirectLocation.includes("example.com") ? R : S),
    result("Insecure Form Action", /<form[^>]+action=["']http:\/\//.test(html) ? R : S),
    result("Password Form GET Method", hasPassword && /<form[^>]+method=["']get["']/.test(html) ? R : S),
    result("Password Autocomplete Enabled", hasPassword && /autocomplete=["']on["']/.test(html) ? R : S),
    result("External Script Without SRI", externalScripts > 0 && scriptsWithSri === 0 ? R : S),
    result("Outdated jQuery Version", jqueryOld ? R : S),
    result("Meta Generator Exposed", /name=["']generator["']/.test(html) ? R : S),
    result("Email Address Exposed", /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/.test(html) ? R : S),
    result("Internal IP Exposed in Page", /(192\.168\.|10\.\d+\.|172\.(1[6-9]|2\d|3[01])\.)/.test(html) ? R : S),
    result("API Key Pattern Exposed", /akia[0-9a-z]{16}|sk-[a-z0-9]{20,}|api[_-]?key\s*[:=]/.test(html) ? R : S),
    result("Private Key Exposed in Page", html.includes("begin private key") || html.includes("begin rsa private key") ? R : S),
    result("Debug Mode Enabled", /debug\s*[:=]\s*true|ignition|whoops, looks like something went wrong/.test(html) ? R : S),
    result("Source Map Exposed", html.includes(".js.map") || html.includes("sourcemappingurl") ? R : S),
    result(".well-known Security.txt Missing", hasSecurityTxt ? S : R)
  ];

  res.json({ website: base, host, sslDaysLeft: ssl.daysLeft, domainAgeDays, checks });
});

app.get("/verify-site", async (req, res) => {
  try {
    let raw = String(req.query.url || "").trim();
    const code = String(req.query.code || "").trim();
    if (!raw || !code) {
      return res.json({ ok: false, error: "url and code required" });
    }
    if (!raw.startsWith("http")) raw = "https://" + raw;
    const u = new URL(raw);
    const host = u.hostname.toLowerCase();
    if (isPrivateHost(host)) {
      return res.json({ ok: false, error: "private host not allowed" });
    }
    const base = "https://" + host;
    async function getText(url) {
      try {
        const c = new AbortController();
        setTimeout(() => c.abort(), 8000);
        const r = await fetch(url, {
          signal: c.signal,
          headers: { "User-Agent": "STONE-SECURITY-Verify/1.0" }
        });
        if (!r.ok) return "";
        return await r.text();
      } catch (e) {
        return "";
      }
    }
    const fileText = await getText(base + "/stone-security.txt");
    if (fileText.includes(code)) {
      return res.json({ ok: true, method: "file", website: base });
    }
    const homeText = await getText(base + "/");
    if (homeText.includes(code)) {
      return res.json({ ok: true, method: "meta", website: base });
    }
    try {
      const txtRecords = await dns.resolveTxt(host);
      const allTxt = txtRecords.map((parts) => parts.join("")).join(" ");
      if (allTxt.includes(code)) {
        return res.json({ ok: true, method: "dns", website: base });
      }
    } catch (e) {}
    return res.json({ ok: false, error: "code not found" });
  } catch (e) {
    return res.json({ ok: false, error: "verify failed" });
  }
});

if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, () => console.log("Server running on " + PORT));
}
module.exports = app;
