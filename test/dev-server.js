'use strict';
// Local dev/e2e server: serves index.html + /api backed by in-memory Postgres (PGlite). Not used in production.
const http = require('http'), fs = require('fs');
const { PGlite } = require('@electric-sql/pglite');
const { createApp, hashPin } = require('../server/core');
(async () => {
  const pg = new PGlite(); await pg.exec(fs.readFileSync(__dirname + '/../schema.sql', 'utf8'));
  const query = async (t, p) => (await pg.query(t, p || [])).rows;
  const put = (store, key, o) => query('insert into docs(store,key,data) values($1,$2,$3)', [store, key, JSON.stringify(o)]);
  const bkk = new Date(Date.now() + 7 * 3600e3).toISOString().slice(0, 10), pin = hashPin('123456');
  await put('branch', 'b1', { branch_id: 'b1', name_en: 'Central World', name_th: 'เซ็นทรัลเวิลด์', is_active: true });
  await put('shift_template', 's_all', { shift_id: 's_all', name: 'ทั้งวัน', start_time: '00:00', end_time: '23:59', crosses_midnight: false });
  const E = (id, role, br, ph) => put('employee', id, { employee_id: id, full_name: id, nickname: id, phone: ph, role, org_type: 'internal', home_branch_id: br, start_date: '2025-01-01', employee_status: 'active', schedule_mode: 'fixed', pin_hash: pin });
  await E('hr', 'hr', null, '0800000001'); await E('s1', 'staff_sales', 'b1', '0800000004');
  await put('roster_entry', `s1_${bkk}`, { roster_id: `s1_${bkk}`, employee_id: 's1', branch_id: 'b1', work_date: bkk, shift_id: 's_all', is_day_off: false, entry_type: 'regular', roster_status: 'published', published_at: new Date().toISOString() });
  const app = createApp({ query, secret: 'y'.repeat(40) });
  http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://x');
    if (u.pathname === '/' || u.pathname === '/index.html') { res.setHeader('Content-Type', 'text/html; charset=utf-8'); return res.end(fs.readFileSync(__dirname + '/../index.html')); }
    let body = ''; for await (const c of req) body += c;
    const out = await app.handle({ method: req.method, path: u.pathname, query: Object.fromEntries(u.searchParams), body: body ? JSON.parse(body) : undefined, headers: req.headers, ip: '127.0.0.1' });
    res.statusCode = out.status; for (const [k, v] of Object.entries(out.headers || {})) res.setHeader(k, v);
    if (out.raw) return res.end(out.raw); res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(out.json));
  }).listen(8766, () => console.log('dev server on 8766'));
})();
