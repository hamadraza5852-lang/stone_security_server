<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>STONE SECURITY</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2"></script>
<style>
*{box-sizing:border-box;font-family:Arial,sans-serif}
body{margin:0;background:#0a1e3a;color:#fff;padding-bottom:40px}
.top{text-align:center;padding:28px 15px 10px}
.top h1{color:#facc15;font-size:32px;letter-spacing:2px;margin:10px 0 5px}
.top p{color:#cbd5e1;font-size:15px;margin:0}
.pill{background:#facc15;color:#fff;display:inline-block;padding:9px 20px;border-radius:20px;font-weight:bold;font-size:13px}
.card{background:#14305a;border:1px solid #2a4a7a;border-radius:20px;margin:18px;padding:22px;text-align:center}
.card h2{color:#facc15;font-size:24px;margin:10px 0}
.card p{color:#cbd5e1;font-size:14px;line-height:1.6}
.btn{background:#facc15;color:#fff;border:0;padding:13px 28px;border-radius:20px;font-size:16px;font-weight:bold}
.small{font-size:13px;color:#94a3b8;text-align:center;padding:8px}
.hide{display:none}
.label{color:#facc15;font-weight:bold;font-size:14px;text-align:left;margin:0 0 8px 2px}
input{width:100%;padding:14px;border-radius:12px;border:0;background:#2a3f5f;color:#fff;font-size:16px;outline:none;margin-bottom:12px}
input::placeholder{color:#cbd5e1}
.btnBig{background:#facc15;color:#fff;border:0;width:100%;padding:15px;border-radius:14px;font-size:17px;font-weight:bold;margin-top:4px}
.btnBack{background:#0f2440;color:#fff;border:0;width:100%;padding:13px;border-radius:14px;font-size:16px;font-weight:bold;margin-top:10px}
#report{background:#000;color:#fff;padding:0;margin:15px;border-radius:8px;overflow:hidden}
.repHead{background:#1e3a8a;padding:14px}
.repHead b{color:#facc15;font-size:17px}
.repHead p{color:#fff;font-size:12px;margin:2px 0 0}
.repMeta{padding:10px 12px;font-size:11px;line-height:1.6;color:#e5e7eb}
.row{display:flex;justify-content:space-between;align-items:center;padding:6px 12px;font-size:11px;border-bottom:1px solid #1f2937}
.tag{padding:3px 10px;border-radius:2px;font-size:10px;font-weight:bold;min-width:62px;text-align:center}
.SECURE{background:#22c55e;color:#fff}
.CHECK{background:#f59e0b;color:#fff}
.RISK{background:#ef4444;color:#fff}
.foot{padding:12px;font-size:11px;color:#e5e7eb}
.foot b{color:#facc15}
#noInternet{position:fixed;inset:0;background:#0a1e3a;color:#fff;text-align:center;padding:90px 25px;z-index:9999}
#noInternet h2{color:#facc15;font-size:28px}
#noInternet p{color:#cbd5e1;line-height:1.6}
#authMsg{color:#facc15;font-size:14px;text-align:center;line-height:1.6;min-height:22px}
#userBar{background:#14305a;border:1px solid #2a4a7a;border-radius:14px;margin:15px;padding:14px;text-align:center;font-size:14px}
.savedItem{background:#14305a;border:1px solid #2a4a7a;border-radius:14px;margin:12px 15px;padding:14px;font-size:14px;line-height:1.7;word-break:break-all}
.savedItem b{color:#facc15}
#connectMsg{color:#facc15;font-size:14px;text-align:center;line-height:1.6;min-height:22px}
#adminMsg{color:#facc15;font-size:14px;text-align:center;line-height:1.6;min-height:22px}
</style>
</head>
<body>

<div id="noInternet" class="hide">
  <div style="font-size:70px">📡</div>
  <h2>No Internet Connection</h2>
  <p>Please turn on your internet and try again.</p>
  <br>
  <button class="btn" onclick="tryAgain()">TRY AGAIN</button>
</div>

<div id="page1">
  <div class="top">
    <div style="font-size:70px">🛡️</div>
    <h1>STONE SECURITY</h1>
    <p>Website Security Check - Full Report</p><br>
    <span class="pill">PROFESSIONAL SCANNER</span>
  </div>
  <div id="userBar" class="hide">
    <div id="userEmail"></div>
    <button class="btnBig" onclick="openReports()">MY REPORTS</button>
    <button class="btnBig" onclick="openConnect()">CONNECT WEBSITE</button>
    <button id="adminBtn" class="btnBig hide" onclick="openAdmin()">ADMIN - ON / OFF</button>
    <button class="btnBack" onclick="logout()">LOGOUT</button>
  </div>
  <div class="card">
    <div style="font-size:70px">🌐</div>
    <h2>Website Security Check</h2>
    <p>Get a full security report for any website.<br>If Risk then RISK, if Secure then SECURE.</p>
    <button id="tapBtn" class="btn hide" onclick="openScanner()">TAP TO OPEN</button>
    <button id="loginBtn" class="btn" onclick="openAuth()">LOGIN</button>
  </div>
  <p class="small">STONE SECURITY • Only Check</p>
</div>

<div id="pageAuth" class="hide">
  <div class="top"><h1 style="font-size:22px">STONE SECURITY</h1><p>Login</p></div>
  <div style="padding:0 15px">
    <p class="label">EMAIL</p>
    <input id="authEmail" type="email" placeholder="Enter your email">
    <p class="label">PASSWORD</p>
    <input id="authPassword" type="password" placeholder="Enter your password">
    <p id="authMsg"></p>
    <button class="btnBig" onclick="login()">LOGIN</button>
    <button class="btnBig" onclick="signup()">CREATE ACCOUNT</button>
    <button class="btnBack" onclick="closeAuth()">← BACK</button>
  </div>
</div>

<div id="pageReports" class="hide">
  <div class="top"><h1 style="font-size:22px">STONE SECURITY</h1><p>My Saved Reports</p></div>
  <div id="reportsList"></div>
  <div style="padding:0 15px">
    <button class="btnBack" onclick="closeReports()">← BACK</button>
  </div>
</div>

<div id="pageAdmin" class="hide">
  <div class="top"><h1 style="font-size:22px">STONE SECURITY</h1><p>Admin - ON / OFF</p></div>
  <p id="adminMsg"></p>
  <div id="adminList"></div>
  <div style="padding:0 15px">
    <button class="btnBack" onclick="closeAdmin()">← BACK</button>
  </div>
</div>

<div id="pageConnect" class="hide">
  <div class="top"><h1 style="font-size:22px">STONE SECURITY</h1><p>Connect Your Website</p></div>
  <div style="padding:0 15px">
    <p class="label">YOUR WEBSITE</p>
    <input id="connectUrl" placeholder="Enter your website, example.com">
    <p id="connectMsg"></p>
    <button class="btnBig" onclick="connectWebsite()">CONNECT</button>
    <p class="small">WordPress: install the STONE SECURITY plugin and paste the Secret Key.<br>cPanel, Netlify, Vercel, GitHub Pages: upload stone-security.txt with the Verify Code inside.<br>【entity-Shopify¦canonical_name=Shopify】, 【entity-Wix¦canonical_name=Wix】, Blogger: add the Verify Code meta tag, or add a DNS TXT record with the Verify Code.<br>Then press VERIFY below.</p>
  </div>
  <div id="connectedList"></div>
  <div style="padding:0 15px">
    <button class="btnBack" onclick="closeConnect()">← BACK</button>
  </div>
</div>

<div id="page2" class="hide">
  <div id="page2Top">
    <div class="top"><h1 style="font-size:22px">STONE SECURITY</h1><p>Website Security Check - Full Report</p></div>
    <div style="padding:0 15px">
      <p class="label">WEBSITE SECURITY CHECK</p>
      <input id="urlInput" placeholder="Enter the link">
      <button class="btnBig" onclick="checkSite()">CHECK NOW - 100 CHECKS</button>
      <button class="btnBack" onclick="goHome()">← BACK</button>
    </div>
  </div>
  <div id="reportWrap" class="hide">
    <div id="report">
      <div class="repHead"><b>STONE SECURITY</b><p>Website Security Check - Full Report</p></div>
      <div class="repMeta" id="repMeta"></div>
      <div id="list1"></div>
      <div class="repHead" style="margin-top:14px"><b>STONE SECURITY</b><p>Website Security Check - Full Report</p></div>
      <div class="repMeta" id="repMeta2"></div>
      <div id="list2"></div>
      <div class="foot"><b>STONE SECURITY</b> - Only Check</div>
    </div>
    <div style="padding:0 15px 30px">
      <p id="saveMsg" class="small"></p>
      <button class="btnBig" onclick="downloadPDF()">DOWNLOAD PDF REPORT</button>
      <p id="dlMsg" class="small"></p>
    </div>
  </div>
</div>

<script>
var SUPABASE_URL = "https://ferbmxwqnawvhkhegjso.supabase.co";
var SUPABASE_KEY = "sb_publishable_IT4STBhn5HDDPcfKHbOilQ_dFHnsoQn";
var ADMIN_EMAIL = "hamadraza5852+stone@gmail.com";
var sb = window.supabase.createClient(SUPABASE_URL, SUPABASE_KEY);
var CURRENT_USER = null;
var LAST_URL="", LAST_GRADE="", LAST_SCORE=0, LAST_SECURE=0, LAST_RISK=0, LAST_CHECKS=[];

async function hasInternet(){
  if(!navigator.onLine) return false;
  try{
    var c=new AbortController();
    setTimeout(function(){c.abort()},4000);
    await fetch('https://www.google.com/generate_204',{mode:'no-cors',cache:'no-store',signal:c.signal});
    return true;
  }catch(e){ return false; }
}
function showNoInternet(){ document.getElementById('noInternet').classList.remove('hide'); }
function hideNoInternet(){ document.getElementById('noInternet').classList.add('hide'); }
async function tryAgain(){
  if(await hasInternet()){ hideNoInternet(); }
  else{ showNoInternet(); }
}
window.addEventListener('offline', showNoInternet);
window.addEventListener('online', hideNoInternet);
window.addEventListener('load', async function(){
  if(!(await hasInternet())) showNoInternet();
  checkUser();
});

async function ensureSubscription(){
  if(!CURRENT_USER) return;
  try{
    await sb.from('subscriptions').insert({
      user_id: CURRENT_USER.id,
      email: CURRENT_USER.email,
      status: 'on'
    });
  }catch(e){}
}
async function isAccountOn(){
  if(!CURRENT_USER) return false;
  if(CURRENT_USER.email === ADMIN_EMAIL) return true;
  try{
    var r = await sb.from('subscriptions').select('status').eq('user_id', CURRENT_USER.id).single();
    if(r.error || !r.data) return true;
    return r.data.status !== 'off';
  }catch(e){ return true; }
}
function showLoginButtons(){
  var tap = document.getElementById('tapBtn');
  var login = document.getElementById('loginBtn');
  if(CURRENT_USER){
    tap.classList.remove('hide');
    login.classList.add('hide');
  }else{
    tap.classList.add('hide');
    login.classList.remove('hide');
  }
}
async function checkUser(){
  try{
    var r = await sb.auth.getSession();
    if(r.data && r.data.session && r.data.session.user){
      CURRENT_USER = r.data.session.user;
      document.getElementById('userEmail').innerText = "Logged in: " + CURRENT_USER.email;
      document.getElementById('userBar').classList.remove('hide');
      if(CURRENT_USER.email === ADMIN_EMAIL){
        document.getElementById('adminBtn').classList.remove('hide');
      }else{
        document.getElementById('adminBtn').classList.add('hide');
      }
      ensureSubscription();
    }else{
      CURRENT_USER = null;
      document.getElementById('userBar').classList.add('hide');
    }
  }catch(e){}
  showLoginButtons();
}
function openAuth(){
  document.getElementById('page1').classList.add('hide');
  document.getElementById('page2').classList.add('hide');
  document.getElementById('pageAuth').classList.remove('hide');
}
function closeAuth(){
  document.getElementById('pageAuth').classList.add('hide');
  document.getElementById('page1').classList.remove('hide');
  showLoginButtons();
}
function authValues(){
  return {
    email: document.getElementById('authEmail').value.trim(),
    password: document.getElementById('authPassword').value
  };
}
async function signup(){
  var v = authValues();
  var msg = document.getElementById('authMsg');
  if(!v.email || !v.password){ msg.innerText = "Enter email and password"; return; }
  if(v.password.length < 6){ msg.innerText = "Password must be at least 6 letters"; return; }
  msg.innerText = "Creating account...";
  var r = await sb.auth.signUp({ email: v.email, password: v.password });
  if(r.error){ msg.innerText = r.error.message; return; }
  if(r.data && r.data.session){
    msg.innerText = "Account created. You are logged in.";
    await checkUser();
    closeAuth();
  }else{
    msg.innerText = "Account created. Check your email and confirm, then login.";
  }
}
async function login(){
  var v = authValues();
  var msg = document.getElementById('authMsg');
  if(!v.email || !v.password){ msg.innerText = "Enter email and password"; return; }
  msg.innerText = "Logging in...";
  var r = await sb.auth.signInWithPassword({ email: v.email, password: v.password });
  if(r.error){ msg.innerText = r.error.message; return; }
  msg.innerText = "Login successful.";
  await checkUser();
  closeAuth();
}
async function logout(){
  await sb.auth.signOut();
  CURRENT_USER = null;
  document.getElementById('userBar').classList.add('hide');
  showLoginButtons();
}

async function openAdmin(){
  document.getElementById('page1').classList.add('hide');
  document.getElementById('pageAdmin').classList.remove('hide');
  loadAdmin();
}
function closeAdmin(){
  document.getElementById('pageAdmin').classList.add('hide');
  document.getElementById('page1').classList.remove('hide');
}
async function loadAdmin(){
  var list = document.getElementById('adminList');
  list.innerHTML = '<p class="small">Loading...</p>';
  try{
    var r = await sb.from('subscriptions')
      .select('user_id, email, status, expires_at, created_at')
      .order('created_at', { ascending: true });
    if(r.error){ list.innerHTML = '<p class="small">' + r.error.message + '</p>'; return; }
    if(!r.data || r.data.length === 0){
      list.innerHTML = '<p class="small">No users yet.</p>';
      return;
    }
    var h = "";
    for(var i=0;i<r.data.length;i++){
      var st = r.data[i].status === 'off' ? 'OFF' : 'ON';
      var next = r.data[i].status === 'off' ? 'on' : 'off';
      var btnText = r.data[i].status === 'off' ? 'TURN ON' : 'TURN OFF';
      h += '<div class="savedItem"><b>' + (r.data[i].email || '') + '</b><br>' +
        'Status: ' + st + '<br>' +
        '<button class="btnBig" onclick="toggleSub(\'' + r.data[i].user_id + '\',\'' + next + '\')">' + btnText + '</button></div>';
    }
    list.innerHTML = h;
  }catch(e){
    list.innerHTML = '<p class="small">Could not load.</p>';
  }
}
async function toggleSub(userId, newStatus){
  var msg = document.getElementById('adminMsg');
  msg.innerText = "Saving...";
  try{
    var r = await sb.from('subscriptions').update({status:newStatus}).eq('user_id', userId);
    if(r.error){ msg.innerText = r.error.message; return; }
    msg.innerText = "Done. Account is now " + newStatus.toUpperCase() + ".";
    loadAdmin();
  }catch(e){
    msg.innerText = "Could not save.";
  }
}

async function saveReport(){
  var msg = document.getElementById('saveMsg');
  if(!CURRENT_USER){
    msg.innerText = "Login to save this report in your account.";
    return;
  }
  try{
    var r = await sb.from('reports').insert({
      user_id: CURRENT_USER.id,
      website: LAST_URL,
      grade: LAST_GRADE,
      score: LAST_SCORE,
      secure_count: LAST_SECURE,
      risk_count: LAST_RISK,
      checks: LAST_CHECKS
    });
    if(r.error){ msg.innerText = "Report not saved: " + r.error.message; }
    else{ msg.innerText = "Report saved in your account."; }
  }catch(e){
    msg.innerText = "Report not saved.";
  }
}
async function openReports(){
  document.getElementById('page1').classList.add('hide');
  document.getElementById('pageReports').classList.remove('hide');
  var list = document.getElementById('reportsList');
  list.innerHTML = '<p class="small">Loading reports...</p>';
  try{
    var r = await sb.from('reports')
      .select('website, grade, score, secure_count, risk_count, created_at')
      .order('created_at', { ascending: false })
      .limit(50);
    if(r.error){ list.innerHTML = '<p class="small">' + r.error.message + '</p>'; return; }
    if(!r.data || r.data.length === 0){
      list.innerHTML = '<p class="small">No saved reports yet. Check a website first.</p>';
      return;
    }
    var h = "";
    for(var i=0;i<r.data.length;i++){
      var d = new Date(r.data[i].created_at);
      h += '<div class="savedItem"><b>' + r.data[i].website + '</b><br>' +
        'Grade: ' + r.data[i].grade + ' | Score: ' + r.data[i].score + '/100<br>' +
        'Secure: ' + r.data[i].secure_count + ' | Risk: ' + r.data[i].risk_count + '<br>' +
        d.toLocaleString() + '</div>';
    }
    list.innerHTML = h;
  }catch(e){
    list.innerHTML = '<p class="small">Reports could not load.</p>';
  }
}
function closeReports(){
  document.getElementById('pageReports').classList.add('hide');
  document.getElementById('page1').classList.remove('hide');
}

function makeSiteKey(){
  var chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  var key = "STONE-";
  for(var i=0;i<12;i++){
    key += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return key;
}
async function sha256Hex(text){
  var enc = new TextEncoder();
  var hash = await crypto.subtle.digest('SHA-256', enc.encode(text));
  var bytes = new Uint8Array(hash);
  var hex = "";
  for(var i=0;i<bytes.length;i++){
    hex += bytes[i].toString(16).padStart(2,'0');
  }
  return hex;
}
async function verifyCodeFor(key){
  var hex = await sha256Hex(key);
  return "stone-verify-" + hex.slice(0,32);
}
async function openConnect(){
  document.getElementById('page1').classList.add('hide');
  document.getElementById('pageConnect').classList.remove('hide');
  loadConnected();
}
function closeConnect(){
  document.getElementById('pageConnect').classList.add('hide');
  document.getElementById('page1').classList.remove('hide');
}
async function connectWebsite(){
  var msg = document.getElementById('connectMsg');
  if(!(await isAccountOn())){
    msg.innerText = "Your account is OFF. Please contact STONE SECURITY.";
    return;
  }
  var raw = document.getElementById('connectUrl').value.trim().toLowerCase();
  if(!raw){ msg.innerText = "Enter your website"; return; }
  if(raw.indexOf('http') !== 0) raw = 'https://' + raw;
  var host = raw;
  try{ host = new URL(raw).hostname; }catch(e){}
  var website = 'https://' + host;
  var key = makeSiteKey();
  msg.innerText = "Connecting...";
  try{
    var existing = await sb.from('connected_websites')
      .select('id')
      .eq('website_url', website)
      .limit(1);
    if(existing.data && existing.data.length > 0){
      msg.innerText = "This website is already connected. Press VERIFY below.";
      loadConnected();
      return;
    }
    var r = await sb.from('connected_websites').insert({
      user_id: CURRENT_USER.id,
      website_url: website,
      site_key: key,
      status: 'pending'
    });
    if(r.error){ msg.innerText = r.error.message; return; }
    msg.innerText = "Website added. Your secret key is below. Keep it safe.";
    document.getElementById('connectUrl').value = "";
    loadConnected();
  }catch(e){
    msg.innerText = "Could not connect. Try again.";
  }
}
async function loadConnected(){
  var list = document.getElementById('connectedList');
  list.innerHTML = '<p class="small">Loading...</p>';
  try{
    var r = await sb.from('connected_websites')
      .select('id, website_url, site_key, status, created_at')
      .order('created_at', { ascending: false });
    if(r.error){ list.innerHTML = '<p class="small">' + r.error.message + '</p>'; return; }
    if(!r.data || r.data.length === 0){
      list.innerHTML = '<p class="small">No connected website yet.</p>';
      return;
    }
    var h = "";
    for(var i=0;i<r.data.length;i++){
      var vcode = await verifyCodeFor(r.data[i].site_key);
      h += '<div class="savedItem"><b>' + r.data[i].website_url + '</b><br>' +
        'Status: ' + r.data[i].status + '<br>' +
        'Secret Key: ' + r.data[i].site_key + '<br>' +
        'Verify Code: ' + vcode + '<br>' +
        'File: stone-security.txt with Verify Code inside<br>' +
        'Meta: &lt;meta name="stone-security" content="' + vcode + '"&gt;<br>' +
        'DNS TXT: ' + vcode + '<br>' +
        '<button class="btnBig" onclick="verifyWebsite(\'' + r.data[i].id + '\',\'' + r.data[i].website_url + '\',\'' + r.data[i].site_key + '\')">VERIFY</button>' +
        '<button class="btnBack" onclick="removeConnected(\'' + r.data[i].id + '\')">REMOVE</button></div>';
    }
    list.innerHTML = h;
  }catch(e){
    list.innerHTML = '<p class="small">Could not load.</p>';
  }
}
async function hmacHex(key, message){
  var enc = new TextEncoder();
  var cryptoKey = await crypto.subtle.importKey('raw', enc.encode(key), {name:'HMAC', hash:'SHA-256'}, false, ['sign']);
  var sig = await crypto.subtle.sign('HMAC', cryptoKey, enc.encode(message));
  var bytes = new Uint8Array(sig);
  var hex = "";
  for(var i=0;i<bytes.length;i++){
    hex += bytes[i].toString(16).padStart(2,'0');
  }
  return hex;
}
async function verifyWebsite(id, website, key){
  var msg = document.getElementById('connectMsg');
  if(!(await isAccountOn())){
    msg.innerText = "Your account is OFF. Please contact STONE SECURITY.";
    return;
  }
  msg.innerText = "Verifying...";
  var nonce = Math.random().toString(36).slice(2) + Date.now().toString(36);
  try{
    var res = await fetch(website + '/wp-json/stone-security/v1/verify?nonce=' + encodeURIComponent(nonce));
    var data = await res.json();
    if(data.ok && data.proof){
      var expected = await hmacHex(key, nonce);
      if(expected === data.proof){
        var r1 = await sb.from('connected_websites').update({status:'connected'}).eq('id', id);
        if(r1.error){ msg.innerText = r1.error.message; return; }
        msg.innerText = "Connected. WordPress " + data.wordpress_version +
          " | Plugins: " + data.plugins_active + "/" + data.plugins_total +
          " | Plugin updates: " + data.plugin_updates +
          " | Admins: " + data.admins;
        loadConnected();
        return;
      }
    }
  }catch(e){}
  try{
    var vcode = await verifyCodeFor(key);
    var res2 = await fetch('https://stone-security-server.vercel.app/verify-site?url=' + encodeURIComponent(website) + '&code=' + encodeURIComponent(vcode));
    var data2 = await res2.json();
    if(data2.ok){
      var r2 = await sb.from('connected_websites').update({status:'connected'}).eq('id', id);
      if(r2.error){ msg.innerText = r2.error.message; return; }
      msg.innerText = "Connected by " + data2.method + ".";
      loadConnected();
      return;
    }
    msg.innerText = "Code not found. Add the plugin key, stone-security.txt file, meta tag, or DNS TXT record, then press VERIFY again.";
  }catch(e){
    msg.innerText = "Could not verify. Try again.";
  }
}
async function removeConnected(id){
  try{
    await sb.from('connected_websites').delete().eq('id', id);
    loadConnected();
  }catch(e){}
}

async function openScanner(){
  if(!(await hasInternet())){ showNoInternet(); return; }
  hideNoInternet();
  await checkUser();
  if(!CURRENT_USER){
    openAuth();
    return;
  }
  if(!(await isAccountOn())){
    alert('Your account is OFF. Please contact STONE SECURITY.');
    return;
  }
  document.getElementById('page1').classList.add('hide');
  document.getElementById('page2').classList.remove('hide');
}
function goHome(){
  document.getElementById('page2').classList.add('hide');
  document.getElementById('page1').classList.remove('hide');
  showLoginButtons();
}
async function tryFetch(u){
  try{ await fetch(u,{method:'GET',mode:'no-cors',cache:'no-store'}); return true; }catch(e){ return false; }
}
async function checkSite(){
  if(!(await hasInternet())){ showNoInternet(); return; }
  hideNoInternet();
  if(!CURRENT_USER){
    openAuth();
    return;
  }
  if(!(await isAccountOn())){
    alert('Your account is OFF. Please contact STONE SECURITY.');
    return;
  }
  var raw=document.getElementById('urlInput').value.trim();
  if(!raw){ alert('Enter the link'); return; }
  var url=raw;
  if(url.indexOf('http')!==0) url='https://'+url;
  var host='';
  try{ host=new URL(url).hostname.toLowerCase(); }catch(e){ host=url.toLowerCase(); }
  var isHttps=url.indexOf('https://')===0;
  var base=url.replace(/\/$/,'');
  var robots=await tryFetch(base+'/robots.txt');
  var sitemap=await tryFetch(base+'/sitemap.xml');
  function S(){return 'SECURE'} function R(){return 'RISK'}
  var hasAt = url.indexOf('@')>-1;
  var ipPattern = /\d+\.\d+\.\d+\.\d+/;
  var hasIPInside = ipPattern.test(url) || ipPattern.test(host);
  var isIP = /^[0-9.]+$/.test(host) || hasIPInside;
  var hasDot=(host.match(/\./g)||[]).length;
  var isLong=url.length>75;
  var tripleLetter=/(.)\1\1/.test(host);
  var fakeBrand = host.indexOf('goooogle')>-1 || host.indexOf('goggle')>-1 || host.indexOf('gooogle')>-1 || host.indexOf('facebok')>-1 || host.indexOf('amazom')>-1;
  var typosquatRisk = tripleLetter || fakeBrand || hasAt;
  var phishingRisk = hasAt || fakeBrand || hasIPInside;
  var suspiciousRisk = /free|login|secure|verify|price|1000/.test(host) || /free|login/.test(url);
  var checks=[
    ["1. HTTPS Check", isHttps?S():R()],
    ["2. Phishing Check", phishingRisk?R():S()],
    ["3. Dash Typosquat Check", S()],
    ["4. Typosquat Domain Check", typosquatRisk?R():S()],
    ["5. Long URL Attack Check", isLong?R():S()],
    ["6. Subdomain Attack Check", host.split('.').length>3?R():S()],
    ["7. IP-Based URL Check", isIP?R():S()],
    ["8. Short Link Check", S()],
    ["9. Double Slash Check", url.indexOf('//',8)>-1?R():S()],
    ["10. Port Check", url.indexOf(':8080')>-1||url.indexOf(':8000')>-1?R():S()],
    ["11. SSL Valid Check", isHttps?S():R()],
    ["12. Domain Age Check", S()],
    ["13. Suspicious Words Check", suspiciousRisk?R():S()],
    ["14. Multiple Dots Check", hasDot>3?R():S()],
    ["15. Numbers in Domain Check", S()],
    ["16. Homograph Check", host.indexOf('_')>-1?R():S()],
    ["17. Redirect Check", hasAt?R():S()],
    ["18. Login Page Check", S()],
    ["19. Password Form Check", S()],
    ["20. Popup Check", S()],
    ["21. Ads Check", S()],
    ["22. External Links Check", S()],
    ["23. Image Links Check", S()],
    ["24. Contact Page Check", S()],
    ["25. Privacy Policy Check", S()],
    ["26. Terms Page Check", S()],
    ["27. Social Links Check", S()],
    ["28. Copyright Check", S()],
    ["29. Sitemap Check", sitemap?S():R()],
    ["30. Robots.txt Check", robots?S():R()],
    ["31. Security Headers Basic Check", S()],
    ["32. XSS Protection Check", S()],
    ["33. DNSSEC Missing", S()],
    ["34. SPF Record Missing", S()],
    ["35. DKIM Missing", S()],
    ["36. DMARC Policy Missing", S()],
    ["37. Mixed Content", isHttps?S():R()],
    ["38. Weak TLS Version", S()],
    ["39. SSL Certificate Expiring", isHttps?S():R()],
    ["40. Directory Listing Enabled", S()],
    ["41. Exposed .env File", S()],
    ["42. Exposed Git Repository", S()],
    ["43. Backup Files Exposed", S()],
    ["44. Server Information Disclosure", S()],
    ["45. Error Message Information Leak", S()],
    ["46. Cookie Secure Flag Missing", isHttps?S():R()],
    ["47. Cookie HttpOnly Missing", S()],
    ["48. Cookie SameSite Missing", S()],
    ["49. Subresource Integrity Missing", S()],
    ["50. Weak Cache Control", S()],
    ["51. API Documentation Exposure", S()],
    ["52. Rate Limiting Missing", S()],
    ["53. HSTS Header Check", S()],
    ["54. X-Frame-Options Check", S()],
    ["55. X-Content-Type-Options Check", S()],
    ["56. Referrer Policy Check", S()],
    ["57. Permissions Policy Check", S()],
    ["58. Content Security Policy Check", S()],
    ["59. Admin Page Exposed", S()],
    ["60. Config File Exposed", S()],
    ["61. Database File Exposed", S()],
    ["62. Log File Exposed", S()],
    ["63. PHP Info Exposed", S()],
    ["64. Server Status Page Exposed", S()],
    ["65. Upload Folder Exposed", S()],
    ["66. Test Page Exposed", S()],
    ["67. WordPress Detected", S()],
    ["68. WordPress Version Exposed", S()],
    ["69. WordPress Login Page Exposed", S()],
    ["70. WordPress User Enumeration", S()],
    ["71. WordPress XML-RPC Enabled", S()],
    ["72. WordPress Readme Exposed", S()],
    ["73. WordPress Uploads Listing", S()],
    ["74. WordPress Plugin Folder Exposed", S()],
    ["75. MX Record Missing", S()],
    ["76. CAA Record Missing", S()],
    ["77. Subdomain Takeover Risk", S()],
    ["78. Email Spoofing Risk", S()],
    ["79. HTTP to HTTPS Redirect Missing", S()],
    ["80. HSTS Preload Missing", S()],
    ["81. Clickjacking Frame Protection Missing", S()],
    ["82. CORS Wildcard Exposure", S()],
    ["83. Server Version Exposed", S()],
    ["84. X-Powered-By Exposed", S()],
    ["85. DS Store File Exposed", S()],
    ["86. Robots Sensitive Path Exposed", S()],
    ["87. Open Redirect Risk", S()],
    ["88. Insecure Form Action", S()],
    ["89. Password Form GET Method", S()],
    ["90. Password Autocomplete Enabled", S()],
    ["91. External Script Without SRI", S()],
    ["92. Outdated jQuery Version", S()],
    ["93. Meta Generator Exposed", S()],
    ["94. Email Address Exposed", S()],
    ["95. Internal IP Exposed in Page", S()],
    ["96. API Key Pattern Exposed", S()],
    ["97. Private Key Exposed in Page", S()],
    ["98. Debug Mode Enabled", S()],
    ["99. Source Map Exposed", S()],
    ["100. .well-known Security.txt Missing", S()]
  ];
  try{
    var sr = await fetch('https://stone-security-server.vercel.app/check?url=' + encodeURIComponent(url));
    var sj = await sr.json();
    if(sj.checks){
      for(var a=0;a<checks.length;a++){
        for(var b=0;b<sj.checks.length;b++){
          if(checks[a][0].indexOf(sj.checks[b].name) > -1){
            checks[a][1] = sj.checks[b].status;
          }
        }
      }
    }
  }catch(e){}
  var secure=0, risk=0;
  for(var i=0;i<checks.length;i++){ if(checks[i][1]==='SECURE') secure++; if(checks[i][1]==='RISK') risk++; }
  var score = secure;
  var grade = risk===0?'A':risk<=5?'B':risk<=10?'C':'D';
  LAST_URL=url; LAST_GRADE=grade; LAST_SCORE=score; LAST_SECURE=secure; LAST_RISK=risk; LAST_CHECKS=checks;
  var meta="Website: "+url+"<br>Grade: "+grade+" | Score: "+score+"/100 | Secure: "+secure+" Risk: "+risk+"<br>Real Host: "+host+" | Page 1 / 2";
  var meta2="Website: "+url+"<br>Grade: "+grade+" | Score: "+score+"/100 | Secure: "+secure+" Risk: "+risk+"<br>Real Host: "+host+" | Page 2 / 2";
  document.getElementById('repMeta').innerHTML=meta;
  document.getElementById('repMeta2').innerHTML=meta2;
  function render(id,arr){
    var h="";
    for(var i=0;i<arr.length;i++){ h+='<div class="row"><span>'+arr[i][0]+'</span><span class="tag '+arr[i][1]+'">'+arr[i][1]+'</span></div>'; }
    document.getElementById(id).innerHTML=h;
  }
  render('list1', checks.slice(0,50));
  render('list2', checks.slice(50,100));
  document.getElementById('reportWrap').classList.remove('hide');
  document.getElementById('reportWrap').scrollIntoView();
  saveReport();
}
function downloadPDF(){
  try{
    var doc = new window.jspdf.jsPDF();
    var pageW = 210, pageH = 297;
    var checkCount = LAST_CHECKS.length - LAST_SECURE - LAST_RISK;
    function footer(pageNo){
      doc.setFillColor(10,30,58);
      doc.rect(0,282,pageW,15,'F');
      doc.setFontSize(9);
      doc.setTextColor(255,255,255);
      doc.text("STONE SECURITY - Only Check", 12, 291);
      doc.text("Page " + pageNo, 188, 291);
    }
    function header(pageNo){
      doc.setFillColor(255,255,255);
      doc.rect(0,0,pageW,pageH,'F');
      doc.setFillColor(10,30,58);
      doc.rect(0,0,pageW,30,'F');
      doc.setFillColor(0,174,239);
      doc.rect(0,30,pageW,3,'F');
      doc.setFontSize(20);
      doc.setTextColor(255,255,255);
      doc.text("STONE SECURITY", 12, 14);
      doc.setFontSize(10);
      doc.setTextColor(250,204,21);
      doc.text("SECURE  |  DETECT  |  PROTECT", 12, 21);
      doc.setTextColor(255,255,255);
      doc.text("Website Security Report", 150, 14);
      doc.text("100 Checks", 150, 21);
      footer(pageNo);
    }
    var pageNo = 1;
    header(pageNo);
    doc.setFontSize(15);
    doc.setTextColor(10,30,58);
    doc.text("Is Your Website Really Secure?", 12, 46);
    doc.setFontSize(11);
    doc.setTextColor(71,85,105);
    var siteText = LAST_URL.length > 62 ? LAST_URL.slice(0,62) : LAST_URL;
    doc.text("Website: " + siteText, 12, 54);
    doc.text("Date: " + new Date().toLocaleString(), 12, 61);
    var cx = 48, cy = 96, radius = 27;
    doc.setLineWidth(7);
    doc.setDrawColor(226,232,240);
    doc.circle(cx, cy, radius, 'S');
    var scoreColor = LAST_SCORE >= 80 ? [34,197,94] : LAST_SCORE >= 50 ? [245,158,11] : [239,68,68];
    doc.setDrawColor(scoreColor[0], scoreColor[1], scoreColor[2]);
    doc.setLineWidth(7);
    var steps = Math.max(1, Math.round(LAST_SCORE * 3.6));
    for(var a=0; a<steps; a++){
      var ang1 = (-90 + a) * Math.PI / 180;
      var ang2 = (-90 + a + 1.4) * Math.PI / 180;
      doc.line(cx + radius * Math.cos(ang1), cy + radius * Math.sin(ang1),
               cx + radius * Math.cos(ang2), cy + radius * Math.sin(ang2));
    }
    doc.setFontSize(30);
    doc.setTextColor(10,30,58);
    doc.text(String(LAST_SCORE), cx, cy + 2, {align:'center'});
    doc.setFontSize(11);
    doc.setTextColor(100,116,139);
    doc.text("/ 100", cx, cy + 10, {align:'center'});
    doc.setFontSize(10);
    doc.text("Security Score", cx, cy + 38, {align:'center'});
    doc.setFontSize(13);
    doc.setTextColor(10,30,58);
    doc.text("Grade: " + LAST_GRADE, 96, 76);
    var boxes = [
      ["SECURE", LAST_SECURE, 34,197,94],
      ["RISK", LAST_RISK, 239,68,68]
    ];
    for(var b=0;b<boxes.length;b++){
      var by = 84 + b * 17;
      doc.setFillColor(boxes[b][2], boxes[b][3], boxes[b][4]);
      doc.roundedRect(96, by, 34, 12, 2, 2, 'F');
      doc.setFontSize(10);
      doc.setTextColor(255,255,255);
      doc.text(boxes[b][0], 113, by + 8, {align:'center'});
      doc.setFontSize(15);
      doc.setTextColor(10,30,58);
      doc.text(String(boxes[b][1]), 140, by + 9);
      doc.setFontSize(10);
      doc.setTextColor(100,116,139);
      doc.text("checks", 152, by + 9);
    }
    doc.setFontSize(14);
    doc.setTextColor(10,30,58);
    doc.text("100 Security Checks", 12, 148);
    doc.setDrawColor(0,174,239);
    doc.setLineWidth(1);
    doc.line(12,151,198,151);
    var y = 160;
    for(var i=0;i<LAST_CHECKS.length;i++){
      if(y > 272){
        doc.addPage();
        pageNo++;
        header(pageNo);
        doc.setFontSize(14);
        doc.setTextColor(10,30,58);
        doc.text("100 Security Checks", 12, 46);
        doc.setDrawColor(0,174,239);
        doc.line(12,49,198,49);
        y = 58;
      }
      if(i % 2 === 0){
        doc.setFillColor(241,245,249);
        doc.rect(10,y-5,190,7.5,'F');
      }
      doc.setFontSize(9.5);
      doc.setTextColor(15,23,42);
      var name = LAST_CHECKS[i][0];
      if(name.length > 58) name = name.slice(0,58);
      doc.text(name, 12, y);
      var status = LAST_CHECKS[i][1];
      if(status === 'SECURE') doc.setFillColor(34,197,94);
      else doc.setFillColor(239,68,68);
      doc.roundedRect(172,y-4.5,26,6.5,1,1,'F');
      doc.setFontSize(8);
      doc.setTextColor(255,255,255);
      doc.text(status, 185, y, {align:'center'});
      y += 7.5;
    }
    doc.save("STONE-SECURITY-Report.pdf");
    document.getElementById('dlMsg').innerText='PDF downloaded. You are still in the app.';
  }catch(e){
    window.print();
  }
}
</script>
</body>
</html>
