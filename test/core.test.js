'use strict';
const assert = require('assert');
const { PGlite } = require('@electric-sql/pglite');
const fs = require('fs');
const { createApp, hashPin } = require('../server/core');

(async () => {
  const pg = new PGlite();
  await pg.exec(fs.readFileSync(__dirname + '/../schema.sql', 'utf8'));
  const query = async (t, p) => (await pg.query(t, p || [])).rows;
  let clockNow = new Date('2026-12-17T03:00:00Z'); // 10:00 Bangkok
  const app = createApp({ query, secret: 'x'.repeat(40), now: () => clockNow });
  const put = (store, obj) => query('insert into docs(store,key,data) values($1,$2,$3)', [store, obj[{ employee:'employee_id', branch:'branch_id', shift_template:'shift_id', roster_entry:'roster_id', penalty_rule:'rule_id' }[store]], JSON.stringify(obj)]);
  const emp = (id, role, branch, phone, extra) => put('employee', { employee_id: id, full_name: id, nickname: id, phone, role, org_type: 'internal', home_branch_id: branch, start_date: '2025-01-01', employee_status: 'active', schedule_mode: 'fixed', pin_hash: hashPin('123456'), ...extra });
  await put('branch', { branch_id: 'b1', name_en: 'B1', name_th: 'บ1', is_active: true });
  await put('branch', { branch_id: 'b2', name_en: 'B2', name_th: 'บ2', is_active: true });
  await put('shift_template', { shift_id: 's_am', name: 'เช้า', start_time: '10:00', end_time: '19:00', crosses_midnight: false });
  await emp('hr', 'hr', null, '0800000001'); await emp('m1', 'branch_manager', 'b1', '0800000002'); await emp('m2', 'branch_manager', 'b2', '0800000003');
  await emp('s1', 'staff_sales', 'b1', '0800000004'); await emp('s2', 'staff_sales', 'b2', '0800000005'); await emp('ceo', 'ceo', null, '0800000006');
  const ro = (e, br, st) => ({ roster_id: `${e}_2026-12-17`, employee_id: e, branch_id: br, work_date: '2026-12-17', shift_id: 's_am', is_day_off: false, entry_type: 'regular', event_name: null, roster_status: st });
  await put('roster_entry', { ...ro('s1', 'b1', 'published'), published_at: 'x' }); await put('roster_entry', ro('s2', 'b2', 'draft'));

  const call = (method, path, o = {}) => app.handle({ method, path, query: o.query, body: o.body, headers: { 'x-requested-with': 'hra', cookie: o.cookie || '', ...(o.headers || {}) }, ip: o.ip || '1.1.1.1' });
  const login = async (phone, pin = '123456') => { const r = await call('POST', '/api/login', { body: { phone, pin } }); return r.status === 200 ? r.headers['Set-Cookie'].split(';')[0] : r; };
  const jpeg = 'data:image/jpeg;base64,' + Buffer.concat([Buffer.from([0xff, 0xd8, 0xff]), Buffer.alloc(2000, 1)]).toString('base64');

  // auth
  assert.strictEqual((await call('GET', '/api/data')).status, 401, 'no session -> 401');
  assert.strictEqual((await login('0800000004', '000000')).status, 401, 'wrong pin');
  assert.strictEqual((await call('POST', '/api/login', { body: { phone: '0800000004', pin: '123456' }, headers: { 'x-requested-with': '' } })).status, 403, 'csrf header required');
  const S1 = await login('080-000-0004'), M1 = await login('0800000002'), M2 = await login('0800000003'), HR = await login('0800000001'), CEO = await login('0800000006');
  assert(typeof S1 === 'string');
  // throttle
  for (let i = 0; i < 5; i++) await call('POST', '/api/login', { body: { phone: '0800000005', pin: 'bad' }, ip: '9.9.9.9' });
  assert.strictEqual((await call('POST', '/api/login', { body: { phone: '0800000005', pin: '123456' }, ip: '9.9.9.9' })).status, 429, 'locked after 5 fails');
  // data scoping
  const d1 = (await call('GET', '/api/data', { cookie: S1 })).json;
  assert(d1.employee.every(e => !('pin_hash' in e)), 'no pin_hash leak');
  assert(d1.employee.filter(e => e.employee_id !== 's1').every(e => !e.phone), 'phones hidden from staff');
  assert(!d1.roster_entry.some(r => r.roster_status === 'draft'), 'staff cannot see drafts');
  const dm2 = (await call('GET', '/api/data', { cookie: M2 })).json;
  assert(dm2.roster_entry.some(r => r.roster_id === 's2_2026-12-17'), 'manager sees own-branch drafts');
  assert(!(await call('GET', '/api/data', { cookie: M1 })).json.roster_entry.some(r => r.roster_id === 's2_2026-12-17'), 'manager1 cannot see branch2 drafts');
  // permissions
  assert.strictEqual((await call('PUT', '/api/doc', { cookie: S1, body: { store: 'shift_template', obj: { shift_id: 'x', name: 'x', start_time: '09:00', end_time: '18:00' } } })).status, 403, 'staff cannot write shifts');
  assert.strictEqual((await call('PUT', '/api/doc', { cookie: M1, body: { store: 'roster_entry', obj: { ...ro('s2', 'b2', 'draft'), roster_status: 'published' } } })).status, 403, 'manager cannot edit other branch');
  const w = await call('PUT', '/api/doc', { cookie: M1, body: { store: 'roster_entry', obj: { ...ro('s1', 'b1', 'draft'), roster_id: 's1_2026-12-18', work_date: '2026-12-18' } } });
  assert.strictEqual(w.status, 200, JSON.stringify(w.json));
  assert.strictEqual((await call('PUT', '/api/doc', { cookie: M1, body: { store: 'roster_entry', obj: { ...ro('s1', 'b2', 'draft'), roster_id: 's1_2026-12-19', work_date: '2026-12-19' } } })).status, 403, 'manager cannot assign into other branch');
  assert.strictEqual((await call('PUT', '/api/doc', { cookie: HR, body: { store: 'employee', obj: { employee_id: 'n1', full_name: 'N', phone: '0811111111', role: 'staff_sales', org_type: 'internal', home_branch_id: 'b1', employee_status: 'active', schedule_mode: 'fixed', pin: '12' } } })).status, 400, 'short password rejected');
  assert.strictEqual((await call('PUT', '/api/doc', { cookie: HR, body: { store: 'employee', obj: { employee_id: 'n1', full_name: 'N', phone: '0811111111', role: 'staff_sales', org_type: 'internal', home_branch_id: 'b1', employee_status: 'active', schedule_mode: 'fixed', pin: 'longpass99' } } })).status, 200);
  assert(typeof await login('0811111111', 'longpass99') === 'string', 'new employee can log in');
  assert.strictEqual((await call('PUT', '/api/doc', { cookie: HR, body: { store: 'employee', obj: { employee_id: 'hr', full_name: 'HR', phone: '0800000001', role: 'staff_sales', org_type: 'internal', employee_status: 'active', schedule_mode: 'fixed', home_branch_id: 'b1' } } })).status, 400, 'cannot demote self');
  // clock
  assert.strictEqual((await call('POST', '/api/clock', { cookie: M1, body: { kind: 'in', photo: jpeg } })).status, 400, 'no shift -> cannot clock in');
  assert.strictEqual((await call('POST', '/api/clock', { cookie: S1, body: { kind: 'in', photo: 'data:image/png;base64,AAAA' } })).status, 400, 'photo required');
  clockNow = new Date('2026-12-17T03:12:00Z'); // 10:12 -> late 12 min (grace 0)
  const ci = await call('POST', '/api/clock', { cookie: S1, body: { kind: 'in', photo: jpeg } });
  assert.strictEqual(ci.status, 200, JSON.stringify(ci.json)); assert.strictEqual(ci.json.record.late_minutes, 12); assert.strictEqual(ci.json.record.attendance_status, 'late');
  assert.strictEqual((await call('POST', '/api/clock', { cookie: S1, body: { kind: 'in', photo: jpeg } })).status, 400, 'double clock-in blocked');
  clockNow = new Date('2026-12-17T12:05:00Z');
  const co = await call('POST', '/api/clock', { cookie: S1, body: { kind: 'out', photo: jpeg } }); assert.strictEqual(co.status, 200);
  // photo access
  const pid = ci.json.record.clock_in_photo_ref;
  assert.strictEqual((await call('GET', '/api/photo', { cookie: S1, query: { id: pid } })).status, 200, 'own photo');
  assert.strictEqual((await call('GET', '/api/photo', { cookie: M1, query: { id: pid } })).status, 200, 'branch manager photo');
  assert.strictEqual((await call('GET', '/api/photo', { cookie: M2, query: { id: pid } })).status, 403, 'other branch manager denied');
  assert.strictEqual((await call('GET', '/api/photo', { cookie: HR, query: { id: pid } })).status, 200);
  const raw = (await call('GET', '/api/photo', { cookie: CEO, query: { id: pid } })).raw; assert(raw[0] === 0xff && raw[1] === 0xd8, 'jpeg bytes intact');
  // attendance scoping
  assert((await call('GET', '/api/data', { cookie: M2 })).json.attendance_record.length === 0, 'branch2 manager sees no branch1 attendance');
  assert((await call('GET', '/api/data', { cookie: HR })).json.attendance_record.length === 1);
  // purge needs secret
  assert.strictEqual((await call('GET', '/api/purge')).status, 401);
  // change pin
  assert.strictEqual((await call('POST', '/api/change-pin', { cookie: S1, body: { old_pin: '123456', new_pin: 'newpass1234' } })).status, 200);
  assert(typeof await login('0800000004', 'newpass1234') === 'string');
  assert.strictEqual((await call('POST', '/api/change-pin', { cookie: S1, body: { old_pin: 'newpass1234', new_pin: 'short' } })).status, 400, 'weak new password rejected');
  // email sign-up -> pending -> HR approval
  const su = (b, ip) => call('POST', '/api/signup', { body: b, ip: ip || '5.5.5.5' });
  assert.strictEqual((await su({ full_name: 'Nok', email: 'bad', password: 'password123' })).status, 400, 'invalid email');
  assert.strictEqual((await su({ full_name: 'Nok', email: 'nok@example.com', password: 'short' })).status, 400, 'short password');
  assert.strictEqual((await su({ full_name: 'Nok', email: 'Nok@Example.com', password: 'password123' })).status, 200, 'signup ok');
  assert.strictEqual((await su({ full_name: 'Nok2', email: 'nok@example.com', password: 'password123' })).status, 400, 'duplicate email');
  const pend = await call('POST', '/api/login', { body: { identifier: 'NOK@example.com', password: 'password123' } });
  assert.strictEqual(pend.status, 403, 'pending cannot log in'); assert(/อนุมัติ/.test(pend.json.error));
  const hrData = (await call('GET', '/api/data', { cookie: HR })).json; const nok = hrData.employee.find(e => e.email === 'nok@example.com');
  assert(nok && nok.employee_status === 'pending' && !('pin_hash' in nok), 'HR sees pending signup');
  assert(!(await call('GET', '/api/data', { cookie: S1 })).json.employee.some(e => e.email), 'staff cannot see emails or pending accounts');
  assert.strictEqual((await call('PUT', '/api/doc', { cookie: HR, body: { store: 'employee', obj: { ...nok, employee_status: 'active', role: 'staff_sales', home_branch_id: 'b1' } } })).status, 200, 'HR approves');
  const okc = await call('POST', '/api/login', { body: { identifier: 'nok@example.com', password: 'password123' } }); assert.strictEqual(okc.status, 200, 'approved user logs in with email');
  assert.strictEqual((await call('GET', '/api/data', { cookie: okc.headers['Set-Cookie'].split(';')[0] })).status, 200);
  assert.strictEqual((await su({ full_name: 'X', email: 'x1@example.com', password: 'password123' }, '6.6.6.6')).status, 200);
  for (let i = 2; i <= 5; i++) await su({ full_name: 'X', email: `x${i}@example.com`, password: 'password123' }, '6.6.6.6');
  assert.strictEqual((await su({ full_name: 'X', email: 'x9@example.com', password: 'password123' }, '6.6.6.6')).status, 429, 'signup rate limited per IP');
  console.log('all tests passed');
})().catch(e => { console.error(e); process.exit(1); });
