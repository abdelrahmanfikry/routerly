#!/usr/bin/env node
/*
 * Routerly Bridge 2 — جسر محلي بين صفحة Routerly وراوترك
 *
 *   node bridge.js                                 يكتشف الراوتر لوحده
 *   ROUTER=https://192.168.0.1 node bridge.js      راوتر بعنوان محدد
 *   APP_PORT=8080 PROXY_PORT=8081 node bridge.js   منافذ تانية
 *   NO_OPEN=1 node bridge.js                       من غير ما يفتح المتصفح
 *
 * حدود الأمان (مقصودة، متشيلهاش):
 *  - بيسمع على 127.0.0.1 بس: محدش على الشبكة يوصله.
 *  - بيرفض أي Host أو Origin غريب (حماية من DNS rebinding ومن المواقع التانية).
 *  - كل تشغيلة ليها رمز عشوائي جديد، والطلب اللي من غيره مرفوض.
 *  - صفحة الراوتر: عناوين الشبكات المنزلية الخاصة بس (10/8 و172.16/12 و192.168/16).
 *  - عدّاد المواقع بالعكس: للنت بس، ومابيوصّلش لأي عنوان محلي.
 *  - مابيسجّلش أي طلب ولا كوكي ولا باسورد. عدّاد الاستهلاك بيحفظ اسم الموقع وعدد البايتات بس، على جهازك.
 */
'use strict';
const http = require('http');
const https = require('https');
const tls = require('tls');
const net = require('net');
const dns = require('dns');
const dgram = require('dgram');
const os = require('os');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFile, spawn, spawnSync } = require('child_process');

const VERSION = '2.1.0';
const LOOPBACK = '127.0.0.1';
const API_BODY_LIMIT = 4096;

/* ---------- قواعد العناوين ---------- */
function isPrivateIPv4(ip) {
  if (net.isIPv4(ip) === false) return false;
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

/* بيتنادى وقت الاتصال نفسه، فالاسم مايقدرش يتحوّل لعنوان عام بعد الفحص */
function privateLookup(hostname, options, cb) {
  if (typeof options === 'function') { cb = options; options = {}; }
  dns.lookup(hostname, { family: 4, all: true }, (err, list) => {
    if (err) return cb(err);
    if (!list.length || !list.every((r) => isPrivateIPv4(r.address))) {
      return cb(Object.assign(new Error('not a private address'), { code: 'NOT_PRIVATE' }));
    }
    if (options && options.all) cb(null, [list[0]]);
    else cb(null, list[0].address, 4);
  });
}

function fail(code) { return Object.assign(new Error(code), { code }); }

/* "192.168.1.1" أو "https://router.home:8443" ← {protocol, host, port} أو خطأ */
function parseAddress(raw) {
  const m = /^(?:(https?):\/\/)?([a-z0-9.-]{1,253})(?::(\d{1,5}))?\/?$/i.exec(String(raw || '').trim());
  if (!m) throw fail('BAD_ADDRESS');
  const host = m[2].toLowerCase();
  const port = m[3] ? Number(m[3]) : null;
  if (port !== null && (port < 1 || port > 65535)) throw fail('BAD_ADDRESS');
  if (/^[\d.]+$/.test(host)) {
    if (!net.isIPv4(host)) throw fail('BAD_ADDRESS');
    if (!isPrivateIPv4(host)) throw fail('NOT_PRIVATE');
  } else if (host === 'localhost' || host.endsWith('.localhost') || !/(^|\.)[a-z][a-z0-9-]*$/.test(host)) {
    throw fail('NOT_PRIVATE');
  }
  return { protocol: m[1] ? m[1].toLowerCase() + ':' : null, host, port };
}

/* ---------- الاتصال بالراوتر ---------- */
const pins = new Map();         // host:port -> بصمة الشهادة أول مرة
const legacyHosts = new Set();  // راوترات محتاجة TLS قديم

function tlsOnce(opts, legacy, cb) {
  let done = false;
  const finish = (e, s) => { if (!done) { done = true; cb(e, s); } };
  const o = {
    host: opts.host, port: opts.port, lookup: privateLookup,
    rejectUnauthorized: false,  // شهادة الراوتر ذاتية التوقيع، فبنثبّت بصمتها بدل كده
  };
  if (!net.isIP(opts.host)) o.servername = opts.host;
  if (legacy) {
    o.minVersion = 'TLSv1';
    o.ciphers = 'DEFAULT:@SECLEVEL=0';
    o.secureOptions = crypto.constants.SSL_OP_LEGACY_SERVER_CONNECT;
  }
  const s = tls.connect(o);
  s.setTimeout(8000, () => s.destroy(fail('ETIMEDOUT')));
  s.once('error', finish);
  s.once('secureConnect', () => {
    s.setTimeout(0);
    s.removeListener('error', finish);
    finish(null, s);
  });
}

/* البصمة بتتراجع قبل ما أي بايت من الطلب (كوكيز أو باسورد) يتبعت */
function routerTls(opts, cb) {
  const key = opts.host + ':' + opts.port;
  const verify = (s) => {
    const cert = s.getPeerCertificate();
    const fp = (cert && cert.fingerprint256) || '';
    if (!pins.has(key)) pins.set(key, fp);
    if (pins.get(key) !== fp) { s.destroy(); return cb(fail('CERT_CHANGED')); }
    cb(null, s);
  };
  tlsOnce(opts, legacyHosts.has(key), (e, s) => {
    if (!e) return verify(s);
    const isTls = /SSL|TLS|EPROTO|ECONNRESET/.test(String(e.code));
    if (legacyHosts.has(key) || !isTls) return cb(e);
    tlsOnce(opts, true, (e2, s2) => {
      if (e2) return cb(e);
      legacyHosts.add(key);
      verify(s2);
    });
  });
}
class RouterAgent extends https.Agent {
  createConnection(opts, cb) { routerTls(opts, cb); }
}
const tlsAgent = new RouterAgent({ keepAlive: true, maxSockets: 8 });

const defaultPort = (p) => (p === 'https:' ? 443 : 80);
function originOf(t) {
  return t.protocol + '//' + t.host + (t.port === defaultPort(t.protocol) ? '' : ':' + t.port);
}
function requestOptions(t, extra) {
  const secure = t.protocol === 'https:';
  return Object.assign(
    { protocol: t.protocol, hostname: t.host, host: t.host, port: t.port, lookup: privateLookup },
    secure ? { agent: tlsAgent } : {}, extra);
}

/* طلب قراءة واحد لصفحة الراوتر الأولى */
function fetchFront(t, urlPath = '/') {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const lib = t.protocol === 'https:' ? https : http;
    const rq = lib.request(requestOptions(t, { method: 'GET', path: urlPath, headers: { host: new URL(originOf(t)).host, accept: 'text/html' }, timeout: 8000 }), (rs) => {
      const ms = Date.now() - started;
      let body = '';
      rs.setEncoding('utf8');
      const finish = () => resolve({ status: rs.statusCode, headers: rs.headers, body, ms });
      rs.on('data', (d) => { body += d; if (body.length > 65536) { rs.destroy(); finish(); } });
      rs.on('end', finish);
      rs.on('error', finish);
    });
    rq.on('timeout', () => rq.destroy(fail('ETIMEDOUT')));
    rq.on('error', reject);
    rq.end();
  });
}

function identify(front) {
  const text = (front.headers.server || '') + ' ' + (front.headers['www-authenticate'] || '') + ' ' + front.body;
  const kinds = [
    ['zyxel', /zyxel|zycoo|VMG\d{4}/i], ['mikrotik', /mikrotik|routeros|webfig/i], ['openwrt', /openwrt|\bluci\b/i],
    ['tplink', /tp-?link|tplinkwifi/i], ['huawei', /huawei|HG\d{3}|EchoLife/i], ['zte', /\bZTE\b|ZXHN/i],
    ['asus', /asuswrt|\bASUS\b/i], ['dlink', /d-link/i], ['netgear', /netgear/i], ['tenda', /tenda/i],
  ];
  const hit = kinds.find(([, re]) => re.test(text));
  const m = /<title[^>]*>([^<]{0,120})/i.exec(front.body);
  return { kind: hit ? hit[0] : null, title: m ? m[1].trim() : '' };
}

/* يجرّب https الأول وبعده http، ويمشي ورا التحويل لو على نفس الجهاز */
async function connectTo(raw) {
  const a = parseAddress(raw);
  const tries = a.protocol ? [a.protocol] : ['https:', 'http:'];
  let lastErr;
  for (const protocol of tries) {
    let t = { protocol, host: a.host, port: a.port || defaultPort(protocol) };
    try {
      let front = await fetchFront(t);
      for (let i = 0; i < 4 && front.status >= 300 && front.status < 400 && front.headers.location; i++) {
        const u = new URL(front.headers.location, originOf(t));
        if (u.hostname !== t.host || !/^https?:$/.test(u.protocol)) break;
        t = { protocol: u.protocol, host: t.host, port: Number(u.port) || defaultPort(u.protocol) };
        front = await fetchFront(t, u.pathname + u.search);
      }
      return { target: t, info: identify(front), ms: front.ms };
    } catch (e) {
      lastErr = e;
      if (e.code === 'CERT_CHANGED' || e.code === 'NOT_PRIVATE' || e.code === 'ENOTFOUND') break;
    }
  }
  throw lastErr;
}

/* ---------- معلومات الشبكة من نظام التشغيل ---------- */
function run(cmd, args) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: 6000, windowsHide: true, maxBuffer: 1 << 20 }, (e, out) => resolve(e ? '' : String(out)));
  });
}
function parseGateway(platform, text) {
  if (platform === 'win32') {
    const m = /^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s/m.exec(text);
    return m ? m[1] : null;
  }
  if (platform === 'linux') {
    for (const line of text.split('\n').slice(1)) {
      const c = line.trim().split(/\s+/);
      if (c[1] === '00000000' && /^[0-9A-F]{8}$/i.test(c[2] || '') && c[2] !== '00000000') {
        return c[2].match(/../g).reverse().map((h) => parseInt(h, 16)).join('.');
      }
    }
    return null;
  }
  const m = /gateway:\s*(\d+\.\d+\.\d+\.\d+)/.exec(text);
  return m ? m[1] : null;
}
async function findGateway() {
  const p = process.platform;
  let text = '';
  if (p === 'win32') text = await run('route', ['print', '-4', '0.0.0.0']);
  else if (p === 'linux') { try { text = fs.readFileSync('/proc/net/route', 'utf8'); } catch (e) { /* مش متاح */ } }
  else text = await run('route', ['-n', 'get', 'default']);
  const gw = parseGateway(p, text);
  return gw && isPrivateIPv4(gw) ? gw : null;
}

const ipToInt = (ip) => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);
const intToIp = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');

/* الكارت اللي على نفس شبكة الراوتر، ولو مفيش فأول كارت خاص حقيقي */
function pickInterface(near) {
  const all = [];
  for (const [name, list] of Object.entries(os.networkInterfaces())) {
    for (const i of list || []) {
      if ((i.family === 'IPv4' || i.family === 4) && !i.internal && isPrivateIPv4(i.address)) all.push({ name, address: i.address, netmask: i.netmask, mac: i.mac });
    }
  }
  if (near && net.isIPv4(near)) {
    const same = all.find((i) => {
      const size = 2 ** 32 - ipToInt(i.netmask);
      return Math.floor(ipToInt(i.address) / size) === Math.floor(ipToInt(near) / size);
    });
    if (same) return same;
  }
  return all.find((i) => !/docker|veth|vmware|virtualbox|vethernet|hyper-v|wsl|tailscale|zerotier|^br-|^tun|^utun/i.test(i.name)) || null;
}

function parseArp(text) {
  const seen = new Map();
  for (const line of text.split('\n')) {
    const ip = /(?:^|[\s(])(\d{1,3}(?:\.\d{1,3}){3})(?=[\s)]|$)/.exec(line);
    const mac = /\b([0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5})\b/i.exec(line);
    if (!ip || !mac || !isPrivateIPv4(ip[1])) continue;
    const m = mac[1].split(/[:-]/).map((h) => h.padStart(2, '0').toLowerCase()).join(':');
    if (m === '00:00:00:00:00:00' || parseInt(m.slice(0, 2), 16) & 1) continue; // ناقص أو بث جماعي
    seen.set(ip[1], m);
  }
  return seen;
}
async function readArp() {
  if (process.platform === 'linux') {
    try { return parseArp(fs.readFileSync('/proc/net/arp', 'utf8')); } catch (e) { /* نجرّب الأمر */ }
  }
  return parseArp(await run('arp', process.platform === 'win32' ? ['-a'] : ['-an']));
}

/* رسالة UDP فاضية لكل عنوان في نفس الـ/24 تخلّي النظام يسأل عن الـMAC بتاعه */
function nudge(iface) {
  return new Promise((resolve) => {
    const size = Math.min(256, 2 ** 32 - ipToInt(iface.netmask));
    const self = ipToInt(iface.address);
    const base = Math.floor(self / size) * size;
    const sock = dgram.createSocket('udp4');
    sock.on('error', () => { /* عناوين مابتردش: متوقع */ });
    sock.bind(0, iface.address, () => {
      let n = 1;
      const tick = setInterval(() => {
        for (let k = 0; k < 32 && n < size - 1; k++, n++) {
          if (base + n !== self) sock.send(Buffer.alloc(0), 9, intToIp(base + n), () => {});
        }
        if (n >= size - 1) { clearInterval(tick); setTimeout(() => { sock.close(); resolve(); }, 1200); }
      }, 60);
    });
    setTimeout(resolve, 5000);
  });
}

function reverseNames(ips, server) {
  if (!server || !net.isIPv4(server)) return Promise.resolve({});
  const r = new dns.Resolver({ timeout: 900, tries: 1 });
  r.setServers([server]);
  const out = {};
  return Promise.all(ips.map((ip) => new Promise((res) => {
    r.reverse(ip, (e, names) => { if (!e && names && names[0]) out[ip] = String(names[0]).slice(0, 80); res(); });
  }))).then(() => out);
}

/* ---------- عدّاد الاستهلاك ----------
 * 3 أرقام مستقلة:
 *  - sites: بايتات كل موقع، من بروكسي محلي بيعدّي الاتصال زي ما هو (CONNECT). مابيفكّش تشفير ومابيشوفش غير اسم الموقع.
 *  - total: عدّاد كارت الشبكة في الجهاز (كل البرامج).
 *  - home:  عدّاد خط النت في الراوتر عن طريق UPnP، لو الراوتر بيسمح.
 * الأرقام في ملف على الجهاز بس، ومفيش عناوين صفحات بتتحفظ، أسماء مواقع بس.
 */
const localNets = new net.BlockList();
for (const [ip, bits] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.168.0.0', 16]]) localNets.addSubnet(ip, bits, 'ipv4');
for (const [ip, bits] of [['::', 127], ['fc00::', 7], ['fe80::', 10]]) localNets.addSubnet(ip, bits, 'ipv6');
function isLocalAddress(ip) {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
  if (mapped) ip = mapped[1];
  const v = net.isIP(ip);
  return v === 0 || /^::ffff:/i.test(ip) || localNets.check(ip, v === 6 ? 'ipv6' : 'ipv4');
}
/* عكس privateLookup: البروكسي للنت بس، فمفيش صفحة تستعمله عشان توصل لشبكة البيت */
function publicLookup(hostname, options, cb) {
  dns.lookup(hostname, { all: true, family: options.family || 0 }, (err, list) => {
    if (err) return cb(err);
    const ok = list.filter((r) => !isLocalAddress(r.address));
    if (!ok.length) return cb(fail('LOCAL_ADDRESS'));
    if (options.all) cb(null, ok); else cb(null, ok[0].address, ok[0].family);
  });
}

/* سيرفرات التخزين بتتحسب على صاحبها: فيديو يوتيوب بييجي من googlevideo.com */
const OWNERS = Object.entries({
  'youtube.com': 'googlevideo.com ytimg.com youtu.be youtube-nocookie.com ggpht.com youtubei.googleapis.com youtube.googleapis.com',
  'google.com': 'gstatic.com googleapis.com googleusercontent.com google.com.eg google.com.sa gvt1.com gvt2.com googletagmanager.com google-analytics.com doubleclick.net googlesyndication.com',
  'instagram.com': 'cdninstagram.com', 'facebook.com': 'fbcdn.net facebook.net fbsbx.com fb.com messenger.com', 'whatsapp.com': 'whatsapp.net',
  'tiktok.com': 'tiktokcdn.com tiktokcdn-us.com tiktokcdn-eu.com tiktokv.com ttwstatic.com ibytedtos.com byteoversea.com',
  'x.com': 'twitter.com twimg.com t.co', 'netflix.com': 'nflxvideo.net nflximg.net nflximg.com nflxext.com nflxso.net',
  'github.com': 'githubusercontent.com githubassets.com', 'spotify.com': 'scdn.co spotifycdn.com', 'reddit.com': 'redd.it redditmedia.com redditstatic.com',
  'twitch.tv': 'ttvnw.net jtvnw.net', 'steampowered.com': 'steamcontent.com steamstatic.com steamcommunity.com steamserver.net', 'telegram.org': 't.me telegram.me telesco.pe',
  'chatgpt.com': 'openai.com oaistatic.com oaiusercontent.com', 'claude.ai': 'claudeusercontent.com', 'amazon.com': 'media-amazon.com ssl-images-amazon.com',
  'windowsupdate.com': 'delivery.mp.microsoft.com update.microsoft.com', 'linkedin.com': 'licdn.com', 'pinterest.com': 'pinimg.com', 'discord.com': 'discordapp.com discordapp.net discord.gg',
}).flatMap(([site, list]) => list.split(' ').map((d) => [d, site])).sort((a, b) => b[0].length - a[0].length);
const HOSTED = /(?:^|\.)([a-z0-9-]+\.(?:github\.io|pages\.dev|workers\.dev|web\.app|firebaseapp\.com|netlify\.app|vercel\.app|blogspot\.com))$/;
function siteOf(host) {
  host = String(host).toLowerCase().replace(/\.$/, '');
  if (net.isIP(host)) return host;
  if (/^(instagram|scontent[^.]*\.cdninstagram)\..*fbcdn\.net$/.test(host)) return 'instagram.com';
  for (const [d, site] of OWNERS) if (host === d || host.endsWith('.' + d)) return site;
  const hosted = HOSTED.exec(host);
  if (hosted) return hosted[1];
  const p = host.split('.');
  const two = p.length > 2 && p[p.length - 1].length === 2 && /^(com|co|net|org|gov|edu|ac|mil|sch|or|ne|go|gob)$/.test(p[p.length - 2]);
  return p.slice(two ? -3 : -2).join('.');
}

const dayKey = (t) => { const d = new Date(t); return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); };
/* أول يوم في الباقة الحالية. يوم 31 في شهر أقصر = آخر يوم فيه */
function cycleOf(now, day) {
  const at = (y, m) => new Date(y, m, Math.min(day, new Date(y, m + 1, 0).getDate()));
  const d = new Date(now), y = d.getFullYear(), m = d.getMonth();
  const start = at(y, m) <= d ? at(y, m) : at(y, m - 1);
  return { start, end: at(start.getFullYear(), start.getMonth() + 1) };
}
/* عدّاد الراوتر 32 بت: بيلف كل 4 جيجا، وبيرجع صفر مع الريستارت */
function wanDelta(last, cur, seconds) {
  if (cur >= last) return cur - last;
  const limit = Math.max(1, seconds) * 125e6; // 1Gbps
  const wrapped = cur + 2 ** 32 - last;
  if (wrapped <= limit) return wrapped;
  return cur <= limit ? cur : 0;
}

/* عدّاد كارت الشبكة. في ويندوز PowerShell واحد بيفضل مفتوح ويقفل لوحده لو البرنامج وقف */
function createCounter() {
  let ps = null, buf = '', waiting = null;
  const script = "$ErrorActionPreference='SilentlyContinue'\nwhile($null -ne ($m=[Console]::In.ReadLine())){$r=[int64]-1;$s=[int64]-1\n" +
    "foreach($n in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()){if($n.GetPhysicalAddress().ToString() -eq $m -and $n.OperationalStatus -eq 'Up'){$i=$n.GetIPStatistics();if($i.BytesReceived -gt $r){$r=$i.BytesReceived;$s=$i.BytesSent}}}\n" +
    "[Console]::Out.WriteLine(\"$r $s\");[Console]::Out.Flush()}";
  function windows(mac) {
    if (!ps) {
      const p = ps = spawn(process.env.ROUTERLY_PS || 'powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], { windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] });
      const gone = () => { if (ps === p) { ps = null; buf = ''; if (waiting) waiting(null); } };
      p.on('error', gone); p.on('exit', gone); p.stdin.on('error', gone);
      p.stdout.on('data', (d) => { buf += d; const i = buf.indexOf('\n'); if (i >= 0) { const line = buf.slice(0, i); buf = buf.slice(i + 1); if (waiting) waiting(line); } });
    }
    return new Promise((resolve) => {
      const t = setTimeout(() => { const p = ps; if (waiting) waiting(null); ps = null; buf = ''; if (p) p.kill(); }, 20000);
      waiting = (line) => { clearTimeout(t); waiting = null; const m = /(\d+) (\d+)/.exec(line || ''); resolve(m && !/-1/.test(line) ? [Number(m[1]), Number(m[2])] : null); };
      ps.stdin.write(mac.replace(/[:-]/g, '').toUpperCase() + '\n');
    });
  }
  return {
    async read(iface) {
      if (process.platform === 'win32' || process.env.ROUTERLY_PS) return windows(iface.mac);
      if (process.platform === 'linux') {
        try { return ['rx', 'tx'].map((k) => Number(fs.readFileSync('/sys/class/net/' + iface.name + '/statistics/' + k + '_bytes', 'utf8'))); } catch (e) { return null; }
      }
      const row = (await run('netstat', ['-ibn', '-I', iface.name])).split('\n').find((l) => l.includes('<Link#'));
      const c = row ? row.trim().split(/\s+/) : [];
      return c.length >= 11 ? [Number(c[c.length - 5]), Number(c[c.length - 2])] : null;
    },
    stop() { if (ps) { ps.stdin.end(); ps = null; } },
  };
}

/* UPnP: بنسأل راوتر البيت بس، وأي رد من جهاز تاني بيتهمل */
function httpText(url, options, body) {
  return new Promise((resolve, reject) => {
    const rq = http.request({ host: url.hostname, port: url.port || 80, path: url.pathname + url.search, lookup: privateLookup, timeout: 5000, agent: false, ...options }, (rs) => {
      let s = ''; rs.setEncoding('utf8');
      rs.on('data', (d) => { s += d; if (s.length > 262144) rq.destroy(fail('TOO_LARGE')); });
      rs.on('end', () => (rs.statusCode === 200 ? resolve(s) : reject(fail('HTTP_' + rs.statusCode)))); rs.on('error', reject);
    });
    rq.on('timeout', () => rq.destroy(fail('ETIMEDOUT'))); rq.on('error', reject); rq.end(body);
  });
}
function createWan(ssdp = { host: '239.255.255.250', port: 1900 }) {
  let service = null, nextTry = 0;
  function discover(ip, from) {
    return new Promise((resolve) => {
      const sock = dgram.createSocket('udp4'); let done = false;
      const finish = (v) => { if (!done) { done = true; clearTimeout(t); try { sock.close(); } catch (e) { /* مقفول */ } resolve(v); } };
      const t = setTimeout(() => finish(null), 3500);
      sock.on('error', () => finish(null));
      sock.on('message', (m, r) => { const l = /^location:\s*(\S+)/im.exec(String(m)); if (r.address === ip && l) finish(l[1]); });
      sock.bind(0, from, () => {
        for (const st of ['urn:schemas-upnp-org:device:InternetGatewayDevice:1', 'urn:schemas-upnp-org:device:InternetGatewayDevice:2', 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1']) {
          const q = Buffer.from('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: ' + st + '\r\n\r\n');
          sock.send(q, ssdp.port, ssdp.host, () => {}); sock.send(q, ssdp.port, ip, () => {});
        }
      });
    });
  }
  async function ask(action) {
    const xml = '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:' + action + ' xmlns:u="' + service.type + '"/></s:Body></s:Envelope>';
    const r = await httpText(service.url, { method: 'POST', headers: { 'content-type': 'text/xml; charset="utf-8"', soapaction: '"' + service.type + '#' + action + '"', 'content-length': Buffer.byteLength(xml) } }, xml);
    const m = /<(?:\w+:)?NewTotalBytes(?:Received|Sent)[^>]*>\s*(\d+)\s*</i.exec(r);
    if (!m) throw fail('NO_COUNTER');
    return Number(m[1]);
  }
  return {
    async read(ip, from) {
      if (service && service.ip !== ip) { service = null; nextTry = 0; }
      if (!service) {
        if (Date.now() < nextTry) return null;
        nextTry = Date.now() + 3e5;
        try {
          const loc = await discover(ip, from); if (!loc) return null;
          const base = new URL(loc); if (base.protocol !== 'http:' || base.hostname !== ip) return null;
          const s = (await httpText(base, { method: 'GET' })).match(/<service>[\s\S]*?<\/service>/gi) || [];
          const hit = s.find((x) => /WANCommonInterfaceConfig/i.test(x)); if (!hit) return null;
          const url = new URL(/<controlURL>\s*([^<]+?)\s*</i.exec(hit)[1], base); if (url.protocol !== 'http:' || url.hostname !== ip) return null;
          service = { ip, url, type: /<serviceType>\s*([\w:.-]+)\s*</i.exec(hit)[1] };
        } catch (e) { return null; }
      }
      try { const v = [await ask('GetTotalBytesReceived'), await ask('GetTotalBytesSent')]; return v[0] + v[1] > 0 ? v : null; }
      catch (e) { service = null; return null; }
    },
  };
}

/* إعداد «سكربت البروكسي» لليوزر الحالي في ويندوز. لو البرنامج وقف فجأة المتصفح بيكمّل مباشر */
const REG = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
function windowsProxy(url) {
  const reg = (...a) => { const r = spawnSync('reg.exe', a, { windowsHide: true, encoding: 'utf8', timeout: 8000 }); return { ok: r.status === 0, out: String(r.stdout || '') }; };
  const current = () => { const m = /AutoConfigURL\s+REG_\w+\s+(\S+)/i.exec(reg('query', REG, '/v', 'AutoConfigURL').out); return m ? m[1] : ''; };
  const ours = (u) => u.startsWith(url);
  return {
    supported: process.platform === 'win32',
    on() {
      const c = current();
      if ((c && !ours(c)) || /ProxyEnable\s+REG_DWORD\s+0x1/i.test(reg('query', REG, '/v', 'ProxyEnable').out)) throw fail('PROXY_EXISTS');
      if (!reg('add', REG, '/v', 'AutoConfigURL', '/t', 'REG_SZ', '/d', url + '?' + Date.now(), '/f').ok) throw fail('PROXY_SET_FAILED');
    },
    off() { if (ours(current()) && !reg('delete', REG, '/v', 'AutoConfigURL', '/f').ok) throw fail('PROXY_SET_FAILED'); },
  };
}
function dataDir() {
  return process.platform === 'win32' && process.env.APPDATA ? path.join(process.env.APPDATA, 'Routerly') : path.join(os.homedir(), '.routerly');
}

function createMeter(o) {
  const port = o.port, file = o.file, now = o.now || Date.now;
  const pacUrl = 'http://' + LOOPBACK + ':' + port + '/proxy.pac';
  const proxy = o.systemProxy || windowsProxy(pacUrl), counter = o.counter || createCounter(), wan = o.wan || createWan();
  const blank = () => ({ v: 1, since: now(), track: false, plan: { gb: 0, day: 1, before: 0, beforeCycle: '' }, days: {}, last: null });
  const count = (x) => Array.isArray(x) && x.length === 2 && x.every((n) => Number.isFinite(n) && n >= 0);
  let data = blank(), dirty = false, saveError = '', listening = false, active = false, trackError = '', homeLast = null, homeOk = false, totalOk = false, ticking = false, timers = [], wanAt = 0;
  const live = new Set(), sum = (a) => (a ? a[0] + a[1] : 0);

  function load() {
    let text; try { text = fs.readFileSync(file, 'utf8'); } catch (e) { return; }
    try {
      const d = JSON.parse(text); if (d.v !== 1 || !d.days || typeof d.days !== 'object') throw fail('BAD_FILE');
      const days = {};
      for (const [k, x] of Object.entries(d.days)) {
        if (!/^\d{4}-\d\d-\d\d$/.test(k) || !x) continue;
        days[k] = { sites: Object.fromEntries(Object.entries(x.sites || {}).filter(([, n]) => count(n))) };
        for (const f of ['total', 'home']) if (count(x[f])) days[k][f] = x[f];
      }
      data = { ...blank(), ...d, plan: { ...blank().plan, ...d.plan }, days };
    } catch (e) { try { fs.renameSync(file, file + '.damaged-' + now()); } catch (e2) { /* بنبدأ من جديد */ } }
  }
  function save(force) {
    if (!dirty && !force) return true;
    try {
      const keep = Object.keys(data.days).sort().slice(-400), old = dayKey(now() - 62 * 864e5);
      data.days = Object.fromEntries(keep.map((k) => {
        const d = data.days[k]; if (k >= old || !Object.keys(d.sites).length) return [k, d];
        const s = Object.values(d.sites).reduce((a, n) => [a[0] + n[0], a[1] + n[1]], [0, 0]); // بعد شهرين بيفضل إجمالي اليوم بس
        return [k, { ...d, total: sum(d.total) >= sum(s) ? d.total : s, sites: {} }];
      }));
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file + '.tmp', JSON.stringify(data), { mode: 0o600 }); fs.renameSync(file + '.tmp', file);
      dirty = false; saveError = ''; return true;
    } catch (e) { saveError = e.code || 'ERROR'; return false; }
  }
  function add(kind, down, up, site) {
    if (!(down > 0 || up > 0)) return;
    const k = dayKey(now()), d = data.days[k] || (data.days[k] = { sites: {} });
    const box = site ? d.sites : d, key = site || kind;
    if (site && !Object.hasOwn(d.sites, site) && Object.keys(d.sites).length >= 2000) return;
    if (!Object.hasOwn(box, key)) box[key] = [0, 0];
    box[key][0] += down; box[key][1] += up; dirty = true;
  }

  /* --- البروكسي --- */
  const flush = (c) => { const d = c.s.bytesRead, u = c.s.bytesWritten; add('site', d - c.d, u - c.u, c.site); c.d = d; c.u = u; };
  function open(host, p) {
    if (net.isIP(host) && isLocalAddress(host) && !o.allowLocal) throw fail('LOCAL_ADDRESS');
    return net.connect({ host, port: p, lookup: o.allowLocal ? undefined : publicLookup, allowHalfOpen: true, autoSelectFamily: true, autoSelectFamilyAttemptTimeout: 800, noDelay: true, keepAlive: true });
  }
  function meterSocket(s, host) { const c = { s, site: siteOf(host), d: 0, u: 0 }; live.add(c); s.once('close', () => { flush(c); live.delete(c); }); }
  function onConnect(req, client, first) {
    client.on('error', () => client.destroy());
    const m = /^(?:\[([0-9a-f:.]+)\]|([^:[\]]+)):(\d{1,5})$/i.exec(req.url), p = m ? Number(m[3]) : 0;
    if (!m || p < 1 || p > 65535) return client.end('HTTP/1.1 400 Bad Request\r\n\r\n');
    const host = m[1] || m[2];
    let up; try { up = open(host, p); } catch (e) { return client.end('HTTP/1.1 403 Forbidden\r\n\r\n'); }
    meterSocket(up, host); client.setTimeout(0); client.setNoDelay(true);
    let ready = false;
    const t = setTimeout(() => up.destroy(fail('ETIMEDOUT')), 30000);
    up.once('connect', () => {
      ready = true; clearTimeout(t);
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (first.length) up.write(first);
      up.pipe(client); client.pipe(up);
    });
    up.on('error', () => { clearTimeout(t); if (!ready && client.writable) client.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'); else client.destroy(); });
    client.once('close', () => { clearTimeout(t); up.destroy(); });
    up.once('close', () => { if (ready && !client.writableEnded) client.end(); });
  }
  const HOP = ['proxy-connection', 'proxy-authorization', 'connection', 'keep-alive', 'te', 'trailer', 'upgrade'];
  function onRequest(req, res) {
    const plain = (code, body, type) => { res.writeHead(code, { 'content-type': type || 'text/plain', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }); res.end(body); };
    if (req.url.startsWith('/')) {
      if (req.headers.host !== LOOPBACK + ':' + port || req.url.split('?')[0] !== '/proxy.pac') return plain(404, 'not found');
      return plain(200, pac(), 'application/x-ns-proxy-autoconfig');
    }
    let u; try { u = new URL(req.url); if (u.protocol !== 'http:') throw 0; } catch (e) { return plain(400, 'bad request'); }
    const headers = { ...req.headers, host: u.host }; for (const k of HOP) delete headers[k];
    const host = u.hostname.replace(/^\[|\]$/g, '');
    const out = http.request({ method: req.method, path: u.pathname + u.search, headers, createConnection: () => { const s = open(host, Number(u.port) || 80); meterSocket(s, host); return s; } });
    out.on('response', (rs) => { const h = { ...rs.headers }; for (const k of HOP) delete h[k]; res.writeHead(rs.statusCode, h); rs.pipe(res); rs.on('error', () => res.destroy()); });
    out.on('error', () => (res.headersSent ? res.destroy() : plain(502, 'Routerly: the site did not answer')));
    res.on('close', () => { if (!res.writableFinished) out.destroy(); });
    req.pipe(out);
  }
  function pac() {
    return `function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || host.indexOf(':') >= 0 || /\\.(local|localhost|test|internal|lan|home)$/i.test(host)) return 'DIRECT';
  var ip = /^[0-9.]+$/.test(host) ? host : dnsResolve(host);
  if (ip && (isInNet(ip, '10.0.0.0', '255.0.0.0') || isInNet(ip, '172.16.0.0', '255.240.0.0') || isInNet(ip, '192.168.0.0', '255.255.0.0') || isInNet(ip, '127.0.0.0', '255.0.0.0') || isInNet(ip, '169.254.0.0', '255.255.0.0') || isInNet(ip, '100.64.0.0', '255.192.0.0'))) return 'DIRECT';
  return 'PROXY ${LOOPBACK}:${port}; DIRECT';
}
`;
  }
  const server = http.createServer(onRequest);
  server.on('connect', onConnect); server.on('clientError', (e, s) => s.destroy());

  /* --- الإجماليات --- */
  async function tick() {
    if (ticking) return; ticking = true;
    try {
      for (const c of live) flush(c);
      const iface = o.getIface();
      const cur = iface && await counter.read(iface), t = now(), boot = t - os.uptime() * 1000, last = data.last;
      totalOk = !!cur;
      if (cur) {
        const sameRun = last && last.run === runId, sameBoot = last && dayKey(last.t) === dayKey(t) && Math.abs(last.boot - boot) < 12e4;
        if (last && last.mac === iface.mac && (sameRun || sameBoot)) {
          const d = cur.map((n, i) => (n >= last.n[i] ? n - last.n[i] : sameRun ? n : 0)); add('total', d[0], d[1]);
        }
        if (!last || last.run !== runId) dirty = true;
        data.last = { mac: iface.mac, n: cur, t, boot, run: runId };
      }
      if (!o.manual && Date.now() - wanAt < 14000) return; // الراوتر كل 15 ثانية كفاية
      wanAt = Date.now();
      const ip = await o.getRouterIp(), w = ip && iface ? await wan.read(ip, iface.address) : null, t2 = now();
      homeOk = !!w;
      if (w) {
        if (homeLast && homeLast.ip === ip) { const s = (t2 - homeLast.t) / 1000; add('home', wanDelta(homeLast.n[0], w[0], s), wanDelta(homeLast.n[1], w[1], s)); }
        homeLast = { ip, n: w, t: t2 };
      }
    } finally { ticking = false; }
  }
  const runId = crypto.randomBytes(6).toString('hex');

  function track(on) {
    if (on) {
      if (!listening) throw fail('METER_PORT_BUSY');
      if (proxy.supported) proxy.on();
      active = proxy.supported; trackError = '';
    } else { if (proxy.supported) proxy.off(); active = false; trackError = ''; }
    data.track = !!on; save(true);
  }
  function range(from) {
    const r = { down: 0, up: 0, total: 0, home: null, sites: {} };
    for (const [k, d] of Object.entries(data.days)) {
      if (k < from) continue;
      const sites = Object.values(d.sites).reduce((a, n) => [a[0] + n[0], a[1] + n[1]], [0, 0]);
      const all = sum(d.total) >= sum(sites) ? d.total : sites; // عدّاد الكارت بيتقرا كل كام ثانية
      r.down += (all || [0, 0])[0]; r.up += (all || [0, 0])[1];
      if (d.home) r.home = (r.home || 0) + sum(d.home);
      for (const [s, n] of Object.entries(d.sites)) { const x = Object.hasOwn(r.sites, s) ? r.sites[s] : (r.sites[s] = [0, 0]); x[0] += n[0]; x[1] += n[1]; }
    }
    r.total = r.down + r.up;
    const list = Object.entries(r.sites).sort((a, b) => sum(b[1]) - sum(a[1]));
    r.measured = list.reduce((a, [, n]) => a + sum(n), 0); r.count = list.length;
    r.sites = list.slice(0, 200).map(([site, n]) => ({ site, down: n[0], up: n[1] }));
    return r;
  }
  function report() {
    for (const c of live) flush(c);
    const t = now(), cy = cycleOf(t, data.plan.day), start = dayKey(cy.start), wk = new Date(t); wk.setDate(wk.getDate() - 6);
    const days = []; for (const d = new Date(cy.start); dayKey(d) <= dayKey(t); d.setDate(d.getDate() + 1)) { const k = dayKey(d), r = data.days[k]; const s = r ? Object.values(r.sites).reduce((a, n) => a + sum(n), 0) : 0; days.push({ d: k, total: r ? Math.max(sum(r.total), s) : 0, home: r && r.home ? sum(r.home) : null }); }
    const before = data.plan.beforeCycle === start ? data.plan.before : 0;
    // الباقة على البيت كله: لو يوم مافيهوش رقم من الراوتر بناخد رقم الجهاز
    const used = days.reduce((a, x) => a + Math.max(x.total, x.home || 0), 0);
    return {
      since: data.since, today: range(dayKey(t)), week: range(dayKey(wk)), month: range(start), days,
      plan: { gb: data.plan.gb, day: data.plan.day, before, used: used + before * 2 ** 30, start, end: dayKey(cy.end), left: Math.round((new Date(cy.end) - new Date(cy.start.getFullYear(), cy.start.getMonth(), cy.start.getDate())) / 864e5) - days.length + 1 },
      track: { on: data.track, active, auto: proxy.supported, error: trackError, pac: pacUrl, open: live.size }, home: homeOk, computer: totalOk, saveError,
    };
  }
  return {
    report, tick, track, save, pac, address: () => server.address(),
    setPlan(b) {
      const gb = Number(b.gb), day = Number(b.day), before = Number(b.before || 0);
      if (!(gb >= 0 && gb <= 100000) || !Number.isInteger(day) || day < 1 || day > 31 || !(before >= 0 && before <= 100000)) throw fail('BAD_PLAN');
      data.plan = { gb, day, before, beforeCycle: dayKey(cycleOf(now(), day).start) };
      if (!save(true)) throw fail('SAVE_FAILED');
    },
    clear() { for (const c of live) flush(c); data.days = {}; data.since = now(); data.plan.before = 0; if (!save(true)) throw fail('SAVE_FAILED'); },
    async start() {
      load();
      await new Promise((ok) => { server.once('error', () => ok()); server.listen(port, LOOPBACK, () => { listening = true; ok(); }); });
      if (data.track) { try { track(true); } catch (e) { trackError = e.code || 'ERROR'; } }
      if (!o.manual) { tick(); timers = [setInterval(tick, 3000), setInterval(() => { for (const c of live) flush(c); save(); }, 20000)]; }
    },
    stop() {
      timers.forEach(clearInterval);
      for (const c of live) flush(c);
      if (active) { try { proxy.off(); } catch (e) { /* المتصفح هيكمّل مباشر */ } active = false; }
      save(true); counter.stop(); server.close(); for (const c of [...live]) c.s.destroy();
    },
  };
}

/* ---------- الجسر ---------- */
function createBridge(options = {}) {
  const appPort = options.appPort || 7777;
  const proxyPort = options.proxyPort || 7788;
  const token = crypto.randomBytes(24).toString('hex');        // للـAPI: جوه الصفحة بس
  const cookieToken = crypto.randomBytes(24).toString('hex');  // لبروكسي الراوتر: كوكي HttpOnly
  const cookieName = 'routerly_bridge_' + appPort;
  const pageDir = options.pageDir || __dirname;

  let target = null;
  let info = { kind: null, title: '' };
  let lastError = null;
  let scanning = null;

  const appHosts = [LOOPBACK + ':' + appPort, 'localhost:' + appPort];
  const proxyHosts = [LOOPBACK + ':' + proxyPort, 'localhost:' + proxyPort];
  const appOrigins = appHosts.map((h) => 'http://' + h);
  const proxyOrigins = proxyHosts.map((h) => 'http://' + h);
  const same = (a, b) => {
    const x = Buffer.from(String(a || '')), y = Buffer.from(b);
    return x.length === y.length && crypto.timingSafeEqual(x, y);
  };
  const hasCookie = (req) => String(req.headers.cookie || '').split(';').some((c) => {
    const i = c.indexOf('=');
    return i > 0 && c.slice(0, i).trim() === cookieName && same(c.slice(i + 1).trim(), cookieToken);
  });
  const text = (res, code, msg) => {
    res.writeHead(code, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    res.end(msg);
  };
  const json = (res, code, obj) => {
    res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    res.end(JSON.stringify(obj));
  };

  async function setTarget(address) {
    const r = await connectTo(address);
    target = r.target; info = r.info; lastError = null;
    return r.ms;
  }
  function describe(ms) {
    if (!target) return null;
    const key = target.host + ':' + target.port;
    return {
      origin: originOf(target), host: target.host, kind: info.kind, title: info.title,
      ms: ms === undefined ? null : ms, reachable: ms !== undefined,
      fingerprint: target.protocol === 'https:' ? pins.get(key) || null : null,
      encrypted: target.protocol === 'https:', legacyTls: legacyHosts.has(key),
    };
  }
  const routerIp = () => new Promise((resolve) => {
    if (!target) return resolve(null);
    if (net.isIPv4(target.host)) return resolve(target.host);
    privateLookup(target.host, {}, (e, ip) => resolve(e ? null : ip));
  });

  const meter = createMeter({
    port: options.meterPort || 7799, file: options.usageFile || path.join(dataDir(), 'usage.json'),
    getIface: () => pickInterface(target && target.host), getRouterIp: routerIp, ...options.meter,
  });

  const api = {
    'GET /api/usage': async () => meter.report(),
    'POST /api/usage/track': async (body) => { meter.track(body.on === true); return meter.report(); },
    'POST /api/usage/plan': async (body) => { meter.setPlan(body); return meter.report(); },
    'POST /api/usage/clear': async () => { meter.clear(); return meter.report(); },
    'GET /api/status': async () => {
      let ms;
      if (target) { try { ms = (await fetchFront(target)).ms; lastError = null; } catch (e) { lastError = e.code || 'ERROR'; } }
      const iface = pickInterface(target && target.host);
      return { version: VERSION, router: describe(ms), error: lastError, systemDns: dns.getServers(), device: iface && { ip: iface.address, mac: iface.mac } };
    },
    'GET /api/gateway': async () => ({ gateway: await findGateway() }),
    'POST /api/router': async (body) => {
      const a = parseAddress(body.address);
      if (body.trustNewCertificate === true) {
        for (const k of [...pins.keys()]) if (k.startsWith(a.host + ':')) pins.delete(k);
        tlsAgent.destroy(); // الاتصالات المفتوحة ماتعدّيش من غير بصمة جديدة
      }
      try { return { router: describe(await setTarget(body.address)) }; } catch (e) { lastError = e.code || 'ERROR'; throw e; }
    },
    'POST /api/scan': async () => {
      if (!scanning) scanning = (async () => {
        const rip = await routerIp();
        const iface = pickInterface(rip);
        if (!iface) throw fail('NO_LAN');
        await nudge(iface);
        const size = 2 ** 32 - ipToInt(iface.netmask);
        const net0 = Math.floor(ipToInt(iface.address) / size);
        const arp = [...await readArp()].filter(([ip]) => Math.floor(ipToInt(ip) / size) === net0);
        if (!arp.some(([ip]) => ip === iface.address)) arp.push([iface.address, iface.mac]);
        const names = await reverseNames(arp.map(([ip]) => ip), rip);
        const devices = arp.map(([ip, mac]) => ({
          ip, mac, name: names[ip] || '', self: ip === iface.address, router: ip === rip,
          randomMac: (parseInt(mac.slice(0, 2), 16) & 2) === 2,
        })).sort((x, y) => ipToInt(x.ip) - ipToInt(y.ip));
        return { devices, limited: size > 256 };
      })().finally(() => { scanning = null; });
      return scanning;
    },
    'POST /api/dns': async () => {
      const ip = await routerIp();
      if (!ip) throw fail('NO_ROUTER');
      const r = new dns.Resolver({ timeout: 2000, tries: 1 });
      r.setServers([ip]);
      const times = [];
      for (const name of ['example.com', 'wikipedia.org', 'cloudflare.com', 'example.com', 'wikipedia.org', 'cloudflare.com']) {
        const s = process.hrtime.bigint();
        const ok = await new Promise((res) => r.resolve4(name, (e) => res(!e)));
        times.push(ok ? Number(process.hrtime.bigint() - s) / 1e6 : null);
      }
      return { server: ip, times };
    },
  };

  function readBody(req) {
    return new Promise((resolve, reject) => {
      let size = 0; const parts = [];
      req.on('data', (d) => { size += d.length; if (size > API_BODY_LIMIT) { reject(fail('TOO_LARGE')); req.destroy(); } else parts.push(d); });
      req.on('end', () => { try { const o = size ? JSON.parse(Buffer.concat(parts)) : {}; resolve(o && typeof o === 'object' ? o : {}); } catch (e) { reject(fail('BAD_JSON')); } });
      req.on('error', reject);
    });
  }

  async function handleApp(req, res) {
    if (!appHosts.includes(req.headers.host)) return text(res, 403, 'forbidden host');
    const p = req.url.split('?')[0];

    if (p.startsWith('/api/')) {
      const o = req.headers.origin, site = req.headers['sec-fetch-site'];
      if ((o && !appOrigins.includes(o)) || (site && site !== 'same-origin') || !same(req.headers['x-routerly-token'], token)) return json(res, 403, { error: 'FORBIDDEN' });
      const fn = api[req.method + ' ' + p];
      if (!fn) return json(res, 404, { error: 'NOT_FOUND' });
      try { return json(res, 200, await fn(req.method === 'POST' ? await readBody(req) : {})); }
      catch (e) { return json(res, ['BAD_ADDRESS', 'NOT_PRIVATE', 'BAD_JSON', 'TOO_LARGE', 'BAD_PLAN'].includes(e.code) ? 400 : 502, { error: e.code || 'ERROR' }); }
    }

    if (req.method !== 'GET' && req.method !== 'HEAD') return text(res, 405, 'method not allowed');
    if (!['/', '/index.html', '/routerly.html'].includes(p)) return text(res, 404, 'not found');
    fs.readFile(path.join(pageDir, 'index.html'), 'utf8', (e, html) => {
      if (e) return text(res, 500, 'index.html is missing: keep it in the same folder as bridge.js');
      const cfg = JSON.stringify({ token, proxyPort, version: VERSION }).replace(/"/g, '&quot;');
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
        'referrer-policy': 'same-origin', 'content-security-policy': "frame-ancestors 'none'", 'x-frame-options': 'DENY',
        'set-cookie': cookieName + '=' + cookieToken + '; Path=/; HttpOnly; SameSite=Strict',
      });
      res.end(req.method === 'HEAD' ? '' : html.replace('<head>', () => '<head>\n<meta name="routerly-bridge" content="' + cfg + '">'));
    });
  }

  function handleProxy(req, res) {
    if (!proxyHosts.includes(req.headers.host)) return text(res, 403, 'forbidden host');
    const o = req.headers.origin, site = req.headers['sec-fetch-site'];
    const nav = req.headers['sec-fetch-mode'] === 'navigate';
    const originOk = !o || proxyOrigins.includes(o) || (o === 'null' && site === 'same-origin');
    if (!originOk || site === 'cross-site' || (site === 'same-site' && !nav) || !hasCookie(req)) {
      return text(res, 403, 'افتح الراوتر من جوه Routerly: http://' + appHosts[0] + '\nOpen the router from inside Routerly.');
    }
    if (!target) return text(res, 502, 'NO_ROUTER');

    const base = target;
    const headers = Object.assign({}, req.headers, { host: new URL(originOf(base)).host });
    if (o) headers.origin = originOf(base);
    if (headers.referer) {
      try { const r = new URL(headers.referer); headers.referer = originOf(base) + (proxyOrigins.includes(r.origin) ? r.pathname + r.search : '/'); } catch (e) { delete headers.referer; }
    }
    // رمز الجسر مايوصلش للراوتر
    const kept = String(headers.cookie || '').split(';').map((c) => c.trim()).filter((c) => c && !/^routerly_bridge_/.test(c));
    if (kept.length) headers.cookie = kept.join('; '); else delete headers.cookie;
    for (const h of ['connection', 'keep-alive', 'proxy-connection', 'proxy-authorization', 'upgrade', 'te', 'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest', 'sec-fetch-user']) delete headers[h];

    const lib = base.protocol === 'https:' ? https : http;
    let out;
    try { out = lib.request(requestOptions(base, { method: req.method, path: req.url, headers, timeout: 120000 })); }
    catch (e) { return text(res, 400, 'bad request'); }
    out.on('response', (rs) => {
      const h = Object.assign({}, rs.headers);
      delete h['x-frame-options'];
      delete h['strict-transport-security'];
      delete h['content-security-policy-report-only'];
      for (const k of Object.keys(h)) if (k.startsWith('access-control-')) delete h[k];
      // سياسة الراوتر بتفضل زي ما هي، بس Routerly وحده اللي يقدر يعرض الصفحة
      const csp = String(h['content-security-policy'] || '').split(';').filter((d) => d.trim() && !/^\s*(frame-ancestors|upgrade-insecure-requests)\b/i.test(d));
      h['content-security-policy'] = csp.concat('frame-ancestors ' + appOrigins.concat(proxyOrigins).join(' ')).join('; ');
      if (h['set-cookie']) {
        h['set-cookie'] = [].concat(h['set-cookie']).filter((c) => !/^\s*routerly_bridge_/.test(c))
          .map((c) => c.replace(/;\s*(Secure|SameSite=[^;]*|Domain=[^;]*)/ig, '') + '; SameSite=Lax');
      }
      if (h.location) {
        try {
          const u = new URL(h.location, originOf(base) + req.url);
          if (u.hostname === base.host && /^https?:$/.test(u.protocol)) {
            target = { protocol: u.protocol, host: base.host, port: Number(u.port) || defaultPort(u.protocol) };
            h.location = u.pathname + u.search + u.hash;
          }
        } catch (e) { delete h.location; }
      }
      res.writeHead(rs.statusCode, h);
      rs.pipe(res);
      rs.on('error', () => res.destroy());
    });
    out.on('timeout', () => out.destroy(fail('ETIMEDOUT')));
    out.on('error', (e) => { if (res.headersSent) return res.destroy(); text(res, 502, 'Routerly: ' + (e.code || 'ERROR')); });
    res.on('close', () => { if (!res.writableEnded) out.destroy(); });
    req.pipe(out);
  }

  const app = http.createServer((q, s) => { handleApp(q, s).catch(() => { if (!s.headersSent) json(s, 500, { error: 'ERROR' }); }); });
  const proxy = http.createServer(handleProxy);
  const listen = (srv, port) => new Promise((ok, no) => { srv.once('error', no); srv.listen(port, LOOPBACK, ok); });
  return {
    app, proxy, meter, token, cookie: cookieName + '=' + cookieToken, setTarget,
    start: async () => { await listen(app, appPort); await listen(proxy, proxyPort); await meter.start(); },
    stop: () => { meter.stop(); app.close(); proxy.close(); tlsAgent.destroy(); },
  };
}

/* ---------- التشغيل ---------- */
function openBrowser(url) {
  const [cmd, args] = process.platform === 'win32' ? ['cmd', ['/c', 'start', '', url]] : process.platform === 'darwin' ? ['open', [url]] : ['xdg-open', [url]];
  execFile(cmd, args, { windowsHide: true }, () => {});
}
async function main() {
  const appPort = Number(process.env.APP_PORT) || 7777;
  const proxyPort = Number(process.env.PROXY_PORT) || 7788;
  const bridge = createBridge({ appPort, proxyPort, meterPort: Number(process.env.METER_PORT) || 7799 });
  try { await bridge.start(); } catch (e) {
    console.error(e.code === 'EADDRINUSE'
      ? 'المنفذ ' + e.port + ' مشغول. يمكن Routerly شغّال بالفعل، أو شغّله بمنافذ تانية:\n  APP_PORT=8080 PROXY_PORT=8081 node bridge.js'
      : 'الجسر ماشتغلش: ' + (e.code || 'ERROR'));
    process.exit(1);
  }
  // القفل الطبيعي بيرجّع إعداد البروكسي زي ما كان وبيحفظ آخر أرقام
  let closing = false;
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGBREAK']) {
    try { process.on(sig, () => { if (!closing) { closing = true; bridge.stop(); process.exit(0); } }); } catch (e) { /* الإشارة مش موجودة على النظام ده */ }
  }
  const url = 'http://' + LOOPBACK + ':' + appPort;
  console.log('Routerly ' + VERSION + ' شغّال على جهازك بس.');
  console.log('افتح: ' + url + '   (وقف البرنامج: Ctrl + C)');
  const wanted = process.env.ROUTER || await findGateway() || '192.168.1.1';
  try { await bridge.setTarget(wanted); console.log('الراوتر: ' + wanted); }
  catch (e) { console.log('الراوتر ' + wanted + ' مش بيرد (' + (e.code || 'ERROR') + '). تقدر تكتب عنوانه من الصفحة.'); }
  if (!process.env.NO_OPEN) openBrowser(url);
}

module.exports = { createBridge, createMeter, createCounter, createWan, siteOf, cycleOf, wanDelta, isLocalAddress, isPrivateIPv4, parseAddress, parseGateway, parseArp, privateLookup, pins };
if (require.main === module || process.pkg) main();
