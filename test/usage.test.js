'use strict';
const test = require('node:test'), assert = require('node:assert'), http = require('http'), net = require('net'), fs = require('fs'), os = require('os'), path = require('path'), dgram = require('dgram'), crypto = require('crypto');
const B = require('../bridge.js');
const tmp = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'rtly-')), 'usage.json');
const fakeProxy = () => ({ supported: true, state: '', on() { this.state = 'on'; }, off() { this.state = ''; } });
function meter(o = {}) {
  return B.createMeter({ port: o.port || 0, file: o.file || tmp(), manual: true, allowLocal: true, systemProxy: fakeProxy(), getIface: () => ({ mac: 'aa', address: '127.0.0.1' }), getRouterIp: async () => null, counter: { read: async () => null, stop() {} }, wan: { read: async () => null }, ...o });
}
function tunnel(port, target) {
  return new Promise((ok, no) => { const r = http.request({ host: '127.0.0.1', port, method: 'CONNECT', path: target }); r.on('connect', (res, s) => ok([res.statusCode, s])); r.on('error', no); r.end(); });
}
const listen = (s) => new Promise((ok) => s.listen(0, '127.0.0.1', () => ok(s.address().port)));

test('كل بايت بيعدّي بيتعدّ بالظبط، رايح وجاي', async () => {
  const down = crypto.randomBytes(7654321), up = crypto.randomBytes(1234567); let got = 0;
  const srv = net.createServer({ allowHalfOpen: true }, (s) => { s.on('data', (d) => { got += d.length; }); s.on('end', () => s.end(down)); });
  const p = await listen(srv), m = meter(); await m.start();
  await Promise.all([1, 2, 3].map(async () => {
    const [code, s] = await tunnel(m.address().port, 'localhost:' + p); assert.equal(code, 200);
    const parts = []; s.on('data', (d) => parts.push(d)); s.end(up);
    await new Promise((r) => s.on('close', r).on('end', r)); assert.ok(Buffer.concat(parts).equals(down));
  }));
  await new Promise((r) => setTimeout(r, 100));
  const r = m.report().today; assert.equal(got, up.length * 3);
  assert.equal(r.sites.length, 1); assert.equal(r.sites[0].down, down.length * 3); assert.equal(r.sites[0].up, up.length * 3);
  m.stop(); srv.close();
});
test('اتصال لسه مفتوح بيظهر أول بأول ومابيتعدّش مرتين', async () => {
  let peer; const srv = net.createServer((s) => { peer = s; s.on('error', () => {}); }), p = await listen(srv), m = meter(); await m.start();
  const [, s] = await tunnel(m.address().port, 'localhost:' + p); s.resume(); s.on('error', () => {});
  peer.write(Buffer.alloc(5000)); await new Promise((r) => setTimeout(r, 80));
  assert.equal(m.report().today.sites[0].down, 5000); assert.equal(m.report().today.sites[0].down, 5000);
  peer.write(Buffer.alloc(700)); await new Promise((r) => setTimeout(r, 80)); assert.equal(m.report().today.sites[0].down, 5700);
  s.destroy(); m.stop(); srv.close();
});
test('http العادي', async () => {
  const srv = http.createServer((q, r) => { q.resume(); q.on('end', () => r.end('hi ' + q.url + ' ' + (q.headers['proxy-connection'] || 'clean'))); }), p = await listen(srv), m = meter(); await m.start();
  const body = await new Promise((ok) => http.request({ host: '127.0.0.1', port: m.address().port, path: 'http://localhost:' + p + '/a?b=1', headers: { 'proxy-connection': 'x' } }, (r) => { let s = ''; r.on('data', (d) => { s += d; }).on('end', () => ok(s)); }).end());
  assert.equal(body, 'hi /a?b=1 clean'); await new Promise((r) => setTimeout(r, 50)); assert.ok(m.report().today.sites[0].down > body.length); m.stop(); srv.close();
});
test('البروكسي مابيوصّلش لشبكة البيت', async () => {
  const m = meter({ allowLocal: false }); await m.start();
  for (const t of ['127.0.0.1:80', '192.168.1.1:443', '[::1]:80', '[::ffff:192.168.1.1]:80', '[::ffff:c0a8:101]:80', 'localhost:80']) { const [c] = await tunnel(m.address().port, t); assert.ok(c === 403 || c === 502, t + ' ' + c); }
  m.stop();
  assert.equal(B.isLocalAddress('8.8.8.8'), false); assert.equal(B.isLocalAddress('2606:4700::1111'), false); assert.equal(B.isLocalAddress('172.32.0.1'), false);
});
test('اسم صاحب الموقع', () => {
  const t = { 'rr3---sn-abc.googlevideo.com': 'youtube.com', 'scontent.fcai1-2.fna.fbcdn.net': 'facebook.com', 'instagram.fcai1-2.fna.fbcdn.net': 'instagram.com', 'scontent.cdninstagram.com': 'instagram.com', 'www.bbc.co.uk': 'bbc.co.uk', 'a.b.meshkati.sa': 'meshkati.sa', 'my.te.eg': 'te.eg', 'x.gov.eg': 'x.gov.eg', 'notfbcdn.net': 'notfbcdn.net', 'abdelrahmanfikry.github.io': 'abdelrahmanfikry.github.io', '1.1.1.1': '1.1.1.1', 'com.eg': 'com.eg' };
  for (const [a, b] of Object.entries(t)) assert.equal(B.siteOf(a), b);
});
test('دورة الباقة', () => {
  const f = (d, day) => { const c = B.cycleOf(+new Date(d), day), k = (x) => x.toLocaleDateString('en-CA'); return k(c.start) + ' ' + k(c.end); };
  assert.equal(f('2026-12-23T12:00', 1), '2026-12-01 2027-01-01'); assert.equal(f('2026-12-23T12:00', 25), '2026-11-25 2026-12-25');
  assert.equal(f('2027-02-28T00:00', 31), '2027-02-28 2027-03-31'); assert.equal(f('2027-03-30T12:00', 31), '2027-02-28 2027-03-31'); assert.equal(f('2028-02-29T12:00', 30), '2028-02-29 2028-03-30');
  for (let i = 0; i < 800; i++) for (const day of [1, 15, 29, 30, 31]) { const t = +new Date(2026, 0, 1 + i, 13), c = B.cycleOf(t, day); assert.ok(c.start <= t && t < c.end); assert.equal(+B.cycleOf(+c.end, day).start, +c.end); }
});
test('عدّاد الراوتر: لفّة 4 جيجا وريستارت', () => {
  assert.equal(B.wanDelta(100, 350, 15), 250); assert.equal(B.wanDelta(2 ** 32 - 100, 50, 15), 150); assert.equal(B.wanDelta(1e9, 5000, 15), 5000);
});
test('كارت الشبكة: البداية ماتتحسبش، والريستارت والحفظ صح، واليوم بيتغيّر', async () => {
  let n = [1000, 100], t = +new Date(2026, 11, 23, 23, 59, 0); const file = tmp(), o = { file, now: () => t, counter: { read: async () => n, stop() {} } };
  let m = meter(o); await m.start(); await m.tick(); assert.equal(m.report().today.total, 0);
  n = [6000, 300]; await m.tick(); assert.equal(m.report().today.total, 5200);
  n = [40, 10]; await m.tick(); assert.equal(m.report().today.total, 5250);
  m.stop(); n = [140, 10]; m = meter(o); await m.start(); await m.tick(); assert.equal(m.report().today.total, 5350, 'قفل وفتح في نفس اليوم');
  t += 120000; n = [240, 10]; await m.tick(); const r = m.report(); assert.equal(r.today.total, 100); assert.equal(r.month.total, 5450); assert.equal(r.days.length, 24); assert.equal(r.plan.used, 5450); assert.equal(r.plan.left, 8);
  m.setPlan({ gb: 140, day: 1, before: 2 }); assert.equal(m.report().plan.used, 5450 + 2 * 2 ** 30);
  t = +new Date(2027, 0, 2); assert.equal(m.report().plan.used, 0, 'اللي قبل العدّاد للدورة دي بس');
  assert.throws(() => m.setPlan({ gb: 1, day: 32 })); m.stop();
});
test('ملف تالف مابيتمسحش، وفشل الحفظ بيبان', async () => {
  const file = tmp(); fs.writeFileSync(file, '{bad'); const m = meter({ file }); await m.start(); assert.ok(fs.readdirSync(path.dirname(file)).some((f) => f.includes('damaged'))); m.stop();
  const dir = path.dirname(tmp()); fs.writeFileSync(dir + '/f', ''); const q = meter({ file: dir + '/f/usage.json' }); await q.start(); assert.throws(() => q.setPlan({ gb: 1, day: 1 })); assert.ok(q.report().saveError); q.stop();
});
test('البروكسي بيرجع زي ما كان عند القفل، ويشتغل تاني مع التشغيل', async () => {
  const file = tmp(), p = fakeProxy(); let m = meter({ file, systemProxy: p }); await m.start(); m.track(true); assert.equal(p.state, 'on'); m.stop(); assert.equal(p.state, '');
  m = meter({ file, systemProxy: p }); await m.start(); assert.equal(p.state, 'on'); m.track(false); assert.equal(p.state, ''); m.stop();
});
test('PAC', () => {
  const m = meter({ port: 7799 }), ips = { 'erp.lan-only.com': '10.1.2.3', 'youtube.com': '142.250.1.1' };
  const inNet = (a, b, c) => { const n = (x) => x.split('.').reduce((s, o) => s * 256 + +o, 0) >>> 0; return ((n(a) & n(c)) >>> 0) === ((n(b) & n(c)) >>> 0); };
  const f = new Function('isPlainHostName', 'dnsResolve', 'isInNet', m.pac() + 'return FindProxyForURL')((x) => !x.includes('.'), (x) => ips[x] || null, inNet);
  assert.equal(f('', 'youtube.com'), 'PROXY 127.0.0.1:7799; DIRECT'); for (const x of ['localhost', '127.0.0.1', '192.168.1.1', 'router.home', 'erp.lan-only.com', '::1']) assert.equal(f('', x), 'DIRECT', x);
});
test('UPnP من الراوتر نفسه', async () => {
  const c = { GetTotalBytesReceived: 5000, GetTotalBytesSent: 70 };
  const web = http.createServer((q, r) => { let b = ''; q.on('data', (d) => { b += d; }).on('end', () => { if (q.method === 'GET') return r.end('<root><service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType><controlURL>/ctl</controlURL></service></root>'); const a = /#(\w+)"/.exec(q.headers.soapaction)[1]; r.end('<s:Envelope><s:Body><u:' + a + 'Response><New' + a.slice(3) + '>' + c[a] + '</New' + a.slice(3) + '></u:x></s:Body></s:Envelope>'); }); });
  const p = await listen(web), u = dgram.createSocket('udp4'); await new Promise((ok) => u.bind(0, '127.0.0.1', ok));
  const own = Object.values(os.networkInterfaces()).flat().find((i) => i.family === 'IPv4' && !i.internal && B.isPrivateIPv4(i.address));
  u.on('message', (m, r) => u.send('HTTP/1.1 200 OK\r\nLOCATION: http://10.255.0.1:' + p + '/d.xml\r\n\r\n', r.port, r.address));
  const w = B.createWan({ host: '127.0.0.1', port: u.address().port }); assert.equal(await w.read('127.0.0.1', '127.0.0.1'), null, 'عنوان غير الراوتر مرفوض');
  u.close(); web.close();
  if (own) { // راوتر وهمي على عنوان خاص حقيقي
    const web2 = http.createServer(web.listeners('request')[0]); await new Promise((ok) => web2.listen(0, own.address, ok)); const u2 = dgram.createSocket('udp4'); await new Promise((ok) => u2.bind(0, own.address, ok));
    u2.on('message', (m, r) => u2.send('HTTP/1.1 200 OK\r\nLocation: http://' + own.address + ':' + web2.address().port + '/d.xml\r\n\r\n', r.port, r.address));
    assert.deepEqual(await B.createWan({ host: own.address, port: u2.address().port }).read(own.address, own.address), [5000, 70]); u2.close(); web2.close(); web2.closeAllConnections();
  }
});
test('API: من غير الرمز أو من موقع غريب مرفوض', async () => {
  const b = B.createBridge({ appPort: 17777, proxyPort: 17788, meterPort: 17799, usageFile: tmp(), meter: { manual: true, systemProxy: fakeProxy() } }); await b.start();
  const f = (h, m = 'GET', p = '/api/usage', body) => fetch('http://127.0.0.1:17777' + p, { method: m, headers: h, body });
  assert.equal((await f({})).status, 403); assert.equal((await f({ 'x-routerly-token': b.token, origin: 'https://evil.com' }, 'POST', '/api/usage/clear', '{}')).status, 403);
  assert.equal((await f({ 'x-routerly-token': b.token })).status, 200); assert.equal((await f({ 'x-routerly-token': b.token }, 'POST', '/api/usage/plan', '{"gb":-1,"day":1}')).status, 400);
  assert.equal((await fetch('http://127.0.0.1:17799/proxy.pac')).headers.get('content-type'), 'application/x-ns-proxy-autoconfig'); assert.equal((await fetch('http://127.0.0.1:17799/')).status, 404); b.stop();
});
test('بعد شهرين الإجمالي بيفضل زي ما هو والملف بيصغر', async () => {
  const file = tmp(); let t = +new Date(2026, 5, 1, 12); fs.writeFileSync(file, JSON.stringify({ v: 1, days: { '2026-06-01': { total: [10, 1], sites: { 'a.com': [500, 5], 'b.com': [5, 5] } } } }));
  const m = meter({ file, now: () => t }); await m.start(); t = +new Date(2026, 11, 1); m.save(true); m.stop();
  assert.deepEqual(JSON.parse(fs.readFileSync(file)).days['2026-06-01'], { sites: {}, total: [505, 10] });
});
