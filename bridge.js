#!/usr/bin/env node
/*
 * Routerly Bridge — جسر محلي بين Routerly وراوترك الحقيقي
 * بيحل مشكلة حماية المتصفح (mixed-content / X-Frame / CORS) عشان Routerly
 * يقدر يفتح صفحة راوترك ويتحكم فيها فعليًا.
 *
 * التشغيل:   node bridge.js
 * لراوتر بعنوان مختلف:   ROUTER=https://192.168.0.1 node bridge.js
 *
 * بعدها افتح:  http://localhost:7777
 * ادخل «وضع المتصفح» واضغط «الجسر المحلي».
 */
'use strict';
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

const ROUTER    = process.env.ROUTER || 'https://192.168.1.1';
const APP_PORT  = Number(process.env.APP_PORT || 7777);   // Routerly نفسه
const PROXY_PORT= Number(process.env.PROXY_PORT || 7788);  // بروكسي الراوتر
const target    = new URL(ROUTER);
const insecure  = new https.Agent({ rejectUnauthorized: false }); // الراوتر بشهادة داخلية

/* ---------- بروكسي شفّاف للراوتر ---------- */
function proxy(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', '*');
  res.setHeader('Access-Control-Allow-Methods', '*');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }

  const headers = Object.assign({}, req.headers, { host: target.host, origin: target.origin, referer: target.origin + '/' });
  const lib = target.protocol === 'https:' ? https : http;
  const opts = {
    protocol: target.protocol,
    hostname: target.hostname,
    port: target.port || (target.protocol === 'https:' ? 443 : 80),
    method: req.method,
    path: req.url,
    headers,
    agent: target.protocol === 'https:' ? insecure : undefined,
  };

  const preq = lib.request(opts, (pres) => {
    const h = Object.assign({}, pres.headers);
    // شيل الهيدرزات اللي بتمنع العرض جوه Routerly
    delete h['x-frame-options'];
    delete h['content-security-policy'];
    delete h['content-security-policy-report-only'];
    delete h['strict-transport-security'];
    // خلّي الكوكيز تتخزن على http://localhost
    if (h['set-cookie']) {
      h['set-cookie'] = [].concat(h['set-cookie']).map((c) =>
        c.replace(/;\s*Secure/ig, '').replace(/;\s*SameSite=None/ig, '; SameSite=Lax')
      );
    }
    // رجّع الـ redirects كمسارات نسبية
    if (h['location']) h['location'] = h['location'].replace(target.origin, '');
    h['access-control-allow-origin'] = '*';
    res.writeHead(pres.statusCode, h);
    pres.pipe(res);
  });
  preq.on('error', (e) => { res.writeHead(502); res.end('Bridge error: ' + e.message); });
  req.pipe(preq);
}

http.createServer(proxy).listen(PROXY_PORT, () =>
  console.log('• بروكسي الراوتر : http://localhost:' + PROXY_PORT + '   ->  ' + ROUTER)
);

/* ---------- سيرفر Routerly نفسه ---------- */
const MIME = { html: 'text/html', js: 'text/javascript', css: 'text/css', png: 'image/png', svg: 'image/svg+xml', json: 'application/json' };
http.createServer((req, res) => {
  let rel = req.url.split('?')[0];
  if (rel === '/' ) rel = '/routerly.html';
  const safe = path.normalize(rel).replace(/^(\.\.[\/\\])+/, '');
  const file = path.join(__dirname, safe);
  fs.readFile(file, (e, d) => {
    if (e) { res.writeHead(404); return res.end('not found'); }
    const ext = path.extname(file).slice(1);
    res.writeHead(200, { 'content-type': (MIME[ext] || 'text/plain') + '; charset=utf-8' });
    res.end(d);
  });
}).listen(APP_PORT, () =>
  console.log('• Routerly       : http://localhost:' + APP_PORT)
);

console.log('\n==========================================================');
console.log('  Routerly Bridge صغّال ✓');
console.log('  1) افتح: http://localhost:' + APP_PORT);
console.log('  2) ادخل «وضع المتصفح» واضغط «الجسر المحلي»');
console.log('  3) هتظهر صفحة راوترك الحقيقية — ادخل بباسوردك وتحكّم');
console.log('  وقف البرنامغ: Ctrl + C');
console.log('==========================================================\n');
