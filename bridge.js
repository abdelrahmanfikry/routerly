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
 *  - بيكلم عناوين الشبكات المنزلية الخاصة بس (10/8 و172.16/12 و192.168/16).
 *  - مابيسجّلش أي طلب ولا كوكي ولا باسورد، لا في ملف ولا على الشاشة.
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
const { execFile } = require('child_process');

const VERSION = '2.0.0';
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

  const api = {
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
      catch (e) { return json(res, ['BAD_ADDRESS', 'NOT_PRIVATE', 'BAD_JSON', 'TOO_LARGE'].includes(e.code) ? 400 : 502, { error: e.code || 'ERROR' }); }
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
    app, proxy, token, cookie: cookieName + '=' + cookieToken, setTarget,
    start: async () => { await listen(app, appPort); await listen(proxy, proxyPort); },
    stop: () => { app.close(); proxy.close(); tlsAgent.destroy(); },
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
  const bridge = createBridge({ appPort, proxyPort });
  try { await bridge.start(); } catch (e) {
    console.error(e.code === 'EADDRINUSE'
      ? 'المنفذ ' + e.port + ' مشغول. يمكن Routerly شغّال بالفعل، أو شغّله بمنافذ تانية:\n  APP_PORT=8080 PROXY_PORT=8081 node bridge.js'
      : 'الجسر ماشتغلش: ' + (e.code || 'ERROR'));
    process.exit(1);
  }
  const url = 'http://' + LOOPBACK + ':' + appPort;
  console.log('Routerly ' + VERSION + ' شغّال على جهازك بس.');
  console.log('افتح: ' + url + '   (وقف البرنامج: Ctrl + C)');
  const wanted = process.env.ROUTER || await findGateway() || '192.168.1.1';
  try { await bridge.setTarget(wanted); console.log('الراوتر: ' + wanted); }
  catch (e) { console.log('الراوتر ' + wanted + ' مش بيرد (' + (e.code || 'ERROR') + '). تقدر تكتب عنوانه من الصفحة.'); }
  if (!process.env.NO_OPEN) openBrowser(url);
}

module.exports = { createBridge, isPrivateIPv4, parseAddress, parseGateway, parseArp, privateLookup, pins };
if (require.main === module || process.pkg) main();
