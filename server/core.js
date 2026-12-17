'use strict';
/* Plush Studios HR Attendance — API core (framework-agnostic).
   createApp({ query, secret }) -> handle({ method, path, query, body, headers, ip }) -> { status, headers, json | raw } */
const crypto = require('crypto');

const KEYS = { branch:'branch_id', employee:'employee_id', shift_template:'shift_id', weekly_pattern:'pattern_id', roster_entry:'roster_id', attendance_record:'attendance_id', penalty_rule:'rule_id', settings:'key' };
const STORES = Object.keys(KEYS);
const ROLES = ['staff_sales', 'staff_backoffice', 'branch_manager', 'hr', 'ceo'];
const HR_ONLY = new Set(['employee', 'branch', 'shift_template', 'weekly_pattern', 'penalty_rule', 'settings']);
const SESSION_HOURS = 12;
const LIMITS = { phone: 5, ip: 40 }; // failed logins per 15 min
const MAX_PHOTO_BYTES = 1_500_000;

const bkkDate = d => new Date(d.getTime() + 7 * 3600e3).toISOString().slice(0, 10);
const addDaysStr = (s, n) => { const d = new Date(s + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); };
const atBkk = (date, hhmm) => new Date(`${date}T${hhmm}:00+07:00`);
const isDate = s => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s) && !isNaN(new Date(s + 'T00:00:00Z'));
const isTime = s => typeof s === 'string' && /^([01]\d|2[0-3]):[0-5]\d$/.test(s);
const digits = s => String(s || '').replace(/\D/g, '');
const b64u = b => Buffer.from(b).toString('base64url');

class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const bad = m => new HttpError(400, m), forbidden = m => new HttpError(403, m || 'ไม่มีสิทธิ์ทำรายการนี้'), notFound = m => new HttpError(404, m || 'ไม่พบข้อมูล');

/* ---- PIN hashing (scrypt, per-user salt). Never leaves the server. ---- */
function hashPin(pin) { const salt = crypto.randomBytes(16); const h = crypto.scryptSync(String(pin), salt, 32); return `scrypt$${salt.toString('hex')}$${h.toString('hex')}`; }
function verifyPin(pin, stored) {
  const [alg, salt, hash] = String(stored || '').split('$'); if (alg !== 'scrypt' || !salt || !hash) return false;
  const h = crypto.scryptSync(String(pin), Buffer.from(salt, 'hex'), 32), want = Buffer.from(hash, 'hex');
  return h.length === want.length && crypto.timingSafeEqual(h, want);
}
const validSecret = p => typeof p === 'string' && p.length >= 8 && p.length <= 72;
const normEmail = e => String(e || '').trim().toLowerCase();
const validEmail = e => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e) && e.length <= 120;
const MAX_PENDING = 50, SIGNUP_LIMIT = 5;

function createApp({ query, secret, now = () => new Date() }) {
  if (!secret || secret.length < 32) throw new Error('SESSION_SECRET must be at least 32 characters');
  const sign = payload => crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  const makeToken = id => { const p = b64u(JSON.stringify({ id, exp: now().getTime() + SESSION_HOURS * 3600e3 })); return p + '.' + sign(p); };
  function readToken(tok) {
    const [p, s] = String(tok || '').split('.'); if (!p || !s) return null;
    const want = sign(p); if (s.length !== want.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(want))) return null;
    try { const o = JSON.parse(Buffer.from(p, 'base64url').toString()); return o.exp > now().getTime() ? o : null; } catch { return null; }
  }
  const cookieOf = (headers, name) => { const c = String(headers.cookie || '').split(/;\s*/).find(x => x.startsWith(name + '=')); return c ? c.slice(name.length + 1) : null; };
  const setCookie = (v, maxAge) => `hra_session=${v}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;

  /* ---- DB helpers ---- */
  const getDoc = async (store, key) => (await query('select data from docs where store=$1 and key=$2', [store, String(key)]))[0]?.data || null;
  const putDoc = (store, key, data) => query(`insert into docs(store,key,data,updated_at) values($1,$2,$3,now()) on conflict(store,key) do update set data=excluded.data, updated_at=now()`, [store, String(key), JSON.stringify(data)]);
  const allDocs = async store => (await query('select data from docs where store=$1', [store])).map(r => r.data);

  async function currentUser(req) {
    const t = readToken(cookieOf(req.headers || {}, 'hra_session')); if (!t) return null;
    const e = await getDoc('employee', t.id); return e && e.employee_status === 'active' ? e : null;
  }
  const publicEmp = (e, viewer) => { const { pin_hash, ...rest } = e; if (viewer.role !== 'hr' && viewer.employee_id !== e.employee_id) { delete rest.phone; delete rest.email; } return rest; };
  const sameGroupEmp = (viewer, e) => e && viewer.home_branch_id && e.home_branch_id === viewer.home_branch_id;

  /* ---- Login throttle ---- */
  async function blocked(keys) {
    const rows = await query(`select key,count from login_attempts where key = any($1) and window_start > now() - interval '15 minutes'`, [keys.map(k => k[0])]);
    return keys.some(([k, lim]) => (rows.find(r => r.key === k)?.count || 0) >= lim);
  }
  const fail = keys => Promise.all(keys.map(([k]) => query(`insert into login_attempts(key,count,window_start) values($1,1,now())
    on conflict(key) do update set count = case when login_attempts.window_start < now() - interval '15 minutes' then 1 else login_attempts.count + 1 end,
    window_start = case when login_attempts.window_start < now() - interval '15 minutes' then now() else login_attempts.window_start end`, [k])));

  /* ---- Handlers ---- */
  async function login(req) {
    const ident = String(req.body?.identifier ?? req.body?.phone ?? '').trim(), pin = String(req.body?.password ?? req.body?.pin ?? '');
    const isEmail = ident.includes('@'), email = normEmail(ident), phone = digits(ident), idKey = isEmail ? email : phone;
    const keys = [['p:' + idKey, LIMITS.phone], ['i:' + (req.ip || 'unknown'), LIMITS.ip]];
    if (await blocked(keys)) throw new HttpError(429, 'ลองผิดหลายครั้งเกินไป กรุณารอ 15 นาทีแล้วลองใหม่');
    const emp = idKey ? (await allDocs('employee')).find(e => (isEmail ? normEmail(e.email) === email : (e.phone && digits(e.phone) === phone))) : null;
    if (!emp || !verifyPin(pin, emp.pin_hash)) { if (!emp) crypto.scryptSync(pin, 'x'.repeat(16), 32); await fail(keys); throw new HttpError(401, 'อีเมล/เบอร์โทร หรือรหัสผ่านไม่ถูกต้อง'); }
    if (emp.employee_status === 'pending') throw new HttpError(403, 'บัญชีของคุณรอ HR อนุมัติ กรุณาติดต่อ HR');
    if (emp.employee_status !== 'active') throw new HttpError(403, 'บัญชีนี้ถูกปิดใช้งาน กรุณาติดต่อ HR');
    await query('delete from login_attempts where key=$1', ['p:' + idKey]);
    return { status: 200, headers: { 'Set-Cookie': setCookie(makeToken(emp.employee_id), SESSION_HOURS * 3600) }, json: { user: publicEmp(emp, emp), now: now().toISOString() } };
  }

  /* Self sign-up: creates an ACTIVE low-privilege account (staff_backoffice, no branch) and logs in. HR can change role/branch later. */
  async function signup(req) {
    const b = req.body || {}, email = normEmail(b.email), name = String(b.full_name || '').trim().slice(0, 100), password = String(b.password || '');
    const keys = [['s:' + (req.ip || 'unknown'), SIGNUP_LIMIT]];
    if (await blocked(keys)) throw new HttpError(429, 'สมัครบ่อยเกินไป กรุณารอ 15 นาทีแล้วลองใหม่');
    if (!name) throw bad('กรุณากรอกชื่อ-นามสกุล');
    if (!validEmail(email)) throw bad('อีเมลไม่ถูกต้อง');
    if (!validSecret(password)) throw bad('รหัสผ่านต้องมีอย่างน้อย 8 ตัวอักษร');
    const emps = await allDocs('employee');
    if (emps.some(e => normEmail(e.email) === email)) throw bad('อีเมลนี้ถูกใช้แล้ว ลองเข้าสู่ระบบ หรือติดต่อ HR');
        await fail(keys);
    const id = 'e_' + crypto.randomBytes(8).toString('hex');
    await putDoc('employee', id, { employee_id: id, full_name: name, nickname: String(b.nickname || '').trim().slice(0, 50), email, phone: null, role: 'staff_backoffice', org_type: 'internal', home_branch_id: null, start_date: null, employee_status: 'active', self_signup: true, schedule_mode: 'fixed', pin_hash: hashPin(password), signed_up_at: now().toISOString() });
    const emp = await getDoc('employee', id);
    return { status: 200, headers: { 'Set-Cookie': setCookie(makeToken(id), SESSION_HOURS * 3600) }, json: { ok: true, user: publicEmp(emp, emp), now: now().toISOString() } };
  }

  async function data(u) {
    const out = {};
    for (const s of STORES) out[s] = await allDocs(s);
    out.employee = out.employee.filter(e => u.role === 'hr' || e.employee_status === 'active' || e.employee_id === u.employee_id).map(e => publicEmp(e, u));
    out.weekly_pattern = u.role === 'hr' ? out.weekly_pattern : [];
    const canDraft = r => u.role === 'hr' || (u.role === 'branch_manager' && r.branch_id === u.home_branch_id);
    out.roster_entry = out.roster_entry.filter(r => r.roster_status === 'published' || canDraft(r));
    if (!['hr', 'ceo'].includes(u.role)) {
      const emps = new Map(out.employee.map(e => [e.employee_id, e]));
      out.attendance_record = out.attendance_record.filter(a => a.employee_id === u.employee_id || (u.role === 'branch_manager' && sameGroupEmp(u, emps.get(a.employee_id))));
    }
    return { status: 200, json: { ...out, now: now().toISOString(), user: publicEmp(u, u) } };
  }

  /* roster write rules: HR anything; manager only their branch's sales/manager staff */
  async function canWriteRoster(u, obj, existing) {
    if (u.role === 'hr') return true;
    if (u.role !== 'branch_manager' || !u.home_branch_id) return false;
    const emp = await getDoc('employee', obj.employee_id);
    const ok = o => o && o.branch_id === u.home_branch_id;
    return !!emp && emp.home_branch_id === u.home_branch_id && ['staff_sales', 'branch_manager'].includes(emp.role) && ok(obj) && (!existing || ok(existing));
  }

  async function sanitize(store, obj, u, existing) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj) || JSON.stringify(obj).length > 10_000) throw bad('ข้อมูลไม่ถูกต้อง');
    const key = obj[KEYS[store]]; if (typeof key !== 'string' || !key || key.length > 100) throw bad('ไม่มีรหัสของข้อมูล');
    const str = (v, max = 200) => (v == null ? null : String(v).slice(0, max));
    if (store === 'employee') {
      if (!ROLES.includes(obj.role)) throw bad('Role ไม่ถูกต้อง');
      if (!['internal', 'external'].includes(obj.org_type)) throw bad('สังกัดไม่ถูกต้อง');
      if (!['active', 'inactive', 'pending'].includes(obj.employee_status)) throw bad('สถานะไม่ถูกต้อง');
      if (!['fixed', 'flexible'].includes(obj.schedule_mode)) throw bad('รูปแบบกะไม่ถูกต้อง');
      if (obj.schedule_mode === 'flexible') throw bad('schedule_mode = flexible ยังไม่รองรับ');
      if (!str(obj.full_name)?.trim()) throw bad('ต้องมีชื่อ');
      const ph = digits(obj.phone), em = normEmail(obj.email);
      if (!ph && !em) throw bad('ต้องมีอีเมลหรือเบอร์โทรอย่างน้อยหนึ่งอย่าง (ใช้เป็นชื่อผู้ใช้เข้าสู่ระบบ)');
      if (ph && ph.length < 9) throw bad('เบอร์โทรไม่ถูกต้อง');
      if (em && !validEmail(em)) throw bad('อีเมลไม่ถูกต้อง');
      const others = (await allDocs('employee')).filter(e => e.employee_id !== key);
      if (ph && others.some(e => e.phone && digits(e.phone) === ph)) throw bad('เบอร์โทรนี้มีผู้ใช้แล้ว');
      if (em && others.some(e => normEmail(e.email) === em)) throw bad('อีเมลนี้มีผู้ใช้แล้ว');
      if (['branch_manager', 'staff_sales'].includes(obj.role) && !obj.home_branch_id) throw bad('พนักงานขาย/ผู้จัดการต้องเลือกสาขาหลัก');
      if (key === u.employee_id && (obj.role !== u.role || obj.employee_status !== 'active')) throw bad('ไม่สามารถเปลี่ยน Role หรือปิดใช้งานบัญชีของตัวเอง');
      let pin_hash = existing?.pin_hash;
      if (obj.pin) { if (!validSecret(obj.pin)) throw bad('รหัสผ่านต้องมีอย่างน้อย 8 ตัวอักษร'); pin_hash = hashPin(obj.pin); }
      if (!pin_hash) throw bad('ต้องตั้งรหัสผ่าน');
      return { employee_id: key, full_name: str(obj.full_name).trim(), nickname: str(obj.nickname, 50) || '', email: em || null, phone: ph || null, role: obj.role, org_type: obj.org_type, home_branch_id: obj.home_branch_id || null, start_date: isDate(obj.start_date) ? obj.start_date : null, employee_status: obj.employee_status, schedule_mode: obj.schedule_mode, pin_hash, ...(existing?.signed_up_at ? { signed_up_at: existing.signed_up_at } : {}), ...(existing?.self_signup ? { self_signup: true } : {}) };
    }
    if (store === 'roster_entry') {
      if (!isDate(obj.work_date) || !(await getDoc('employee', obj.employee_id))) throw bad('ข้อมูล roster ไม่ถูกต้อง');
      if (key !== `${obj.employee_id}_${obj.work_date}`) throw bad('รหัส roster ไม่ตรงกับพนักงาน/วันที่');
      if (!obj.is_day_off && !(await getDoc('shift_template', obj.shift_id))) throw bad('ไม่พบกะที่เลือก');
      if (!['draft', 'published'].includes(obj.roster_status) || !['regular', 'special_work'].includes(obj.entry_type || 'regular')) throw bad('สถานะ roster ไม่ถูกต้อง');
      return { roster_id: key, employee_id: obj.employee_id, branch_id: obj.branch_id || null, work_date: obj.work_date, shift_id: obj.is_day_off ? null : obj.shift_id, is_day_off: !!obj.is_day_off, entry_type: obj.entry_type || 'regular', event_name: str(obj.event_name), roster_status: obj.roster_status, published_at: obj.roster_status === 'published' ? (existing?.roster_status === 'published' && existing.published_at ? existing.published_at : now().toISOString()) : null, published_by: obj.roster_status === 'published' ? (existing?.roster_status === 'published' ? existing.published_by : u.employee_id) : null, updated_at: now().toISOString() };
    }
    if (store === 'attendance_record') {
      if (!obj.manual_leave || !isDate(obj.work_date) || !(await getDoc('employee', obj.employee_id))) throw forbidden('เพิ่มได้เฉพาะการทำเครื่องหมายลา');
      return { attendance_id: key, employee_id: obj.employee_id, roster_id: str(obj.roster_id), work_date: obj.work_date, clock_in_at: null, clock_in_photo_ref: null, clock_out_at: null, clock_out_photo_ref: null, attendance_status: 'leave', late_minutes: 0, photo_deleted_at: null, manual_leave: true, marked_by: u.employee_id };
    }
    if (store === 'branch') return { branch_id: key, name_th: str(obj.name_th, 100) || '', name_en: str(obj.name_en, 100) || '', is_active: !!obj.is_active };
    if (store === 'shift_template') { if (!isTime(obj.start_time) || !isTime(obj.end_time) || !str(obj.name)) throw bad('ข้อมูลกะไม่ถูกต้อง'); return { shift_id: key, name: str(obj.name, 50), start_time: obj.start_time, end_time: obj.end_time, crosses_midnight: !!obj.crosses_midnight }; }
    if (store === 'weekly_pattern') { const w = Number(obj.weekday); if (!(w >= 1 && w <= 7) || !(await getDoc('employee', obj.employee_id))) throw bad('ข้อมูลกะประจำไม่ถูกต้อง'); return { pattern_id: key, employee_id: obj.employee_id, weekday: w, shift_id: obj.shift_id || null, valid_from: '2000-01-01', valid_to: null }; }
    if (store === 'penalty_rule') {
      const p = obj.params || {}; const amount = Number(p.amount);
      if (!['late', 'absent', 'incomplete'].includes(obj.rule_type) || !(amount >= 0) || !isDate(obj.effective_from)) throw bad('กฎ penalty ไม่ถูกต้อง');
      return { rule_id: key, rule_type: obj.rule_type, params: { grace_minutes: Math.max(0, Number(p.grace_minutes) || 0), amount, unit: p.unit === 'per_minute' && obj.rule_type === 'late' ? 'per_minute' : 'per_incident' }, effective_from: obj.effective_from, source_memo_ref: str(obj.source_memo_ref) };
    }
    if (store === 'settings') { if (key !== 'incomplete_cutoff_minutes') throw bad('ไม่รองรับการตั้งค่านี้'); const v = Number(obj.value); if (!(v >= 0 && v <= 1440)) throw bad('ค่าไม่ถูกต้อง'); return { key, value: Math.round(v) }; }
    throw bad('ไม่รู้จักประเภทข้อมูล');
  }

  async function putDocument(req, u) {
    const { store, obj } = req.body || {}; if (!STORES.includes(store)) throw bad('ไม่รู้จักประเภทข้อมูล');
    const key = obj && obj[KEYS[store]]; const existing = key ? await getDoc(store, key) : null;
    if (HR_ONLY.has(store) || store === 'attendance_record') { if (u.role !== 'hr') throw forbidden(); }
    else if (store === 'roster_entry') { if (!(await canWriteRoster(u, obj || {}, existing))) throw forbidden('ไม่มีสิทธิ์แก้ roster ของกลุ่มนี้'); }
    const clean = await sanitize(store, obj, u, existing);
    await putDoc(store, clean[KEYS[store]], clean);
    return { status: 200, json: { ok: true, obj: store === 'employee' ? publicEmp(clean, u) : clean } };
  }

  async function deleteDocument(req, u) {
    const { store, key } = req.query || {}; if (!STORES.includes(store) || !key) throw bad('คำขอไม่ถูกต้อง');
    const existing = await getDoc(store, key); if (!existing) return { status: 200, json: { ok: true } };
    if (store === 'roster_entry') { if (!(await canWriteRoster(u, existing, existing))) throw forbidden('ไม่มีสิทธิ์แก้ roster ของกลุ่มนี้'); }
    else if (store === 'attendance_record') { if (u.role !== 'hr' || !existing.manual_leave) throw forbidden('ลบได้เฉพาะการทำเครื่องหมายลา'); }
    else if (store === 'employee') throw forbidden('ลบพนักงานไม่ได้ — ให้ตั้งสถานะเป็น "ปิดใช้งาน" แทน');
    else if (!HR_ONLY.has(store) || u.role !== 'hr') throw forbidden();
    await query('delete from docs where store=$1 and key=$2', [store, String(key)]);
    return { status: 200, json: { ok: true } };
  }

  async function clock(req, u) {
    const kind = req.body?.kind, photo = String(req.body?.photo || '');
    if (!['in', 'out'].includes(kind)) throw bad('คำขอไม่ถูกต้อง');
    const m = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(photo); if (!m) throw bad('ต้องแนบรูปถ่ายสด (JPEG)');
    const bytes = Buffer.from(m[1], 'base64'); if (bytes.length < 1000 || bytes.length > MAX_PHOTO_BYTES || bytes[0] !== 0xff || bytes[1] !== 0xd8) throw bad('รูปไม่ถูกต้อง');
    const at = now(), today = bkkDate(at), yest = addDaysStr(today, -1);
    const recs = (await allDocs('attendance_record')).filter(a => a.employee_id === u.employee_id);
    const photoId = 'ph_' + crypto.randomBytes(9).toString('hex');
    let rec;
    if (kind === 'in') {
      const ro = await getDoc('roster_entry', `${u.employee_id}_${today}`);
      if (!ro || ro.roster_status !== 'published' || ro.is_day_off || !ro.shift_id) throw bad('วันนี้ไม่มีกะที่ประกาศ — Clock in ไม่ได้');
      if (recs.some(a => a.work_date === today && a.clock_in_at)) throw bad('Clock in ของกะนี้แล้ว');
      const shift = await getDoc('shift_template', ro.shift_id); if (!shift) throw bad('ไม่พบกะ');
      const rules = (await allDocs('penalty_rule')).filter(r => r.rule_type === 'late' && r.effective_from <= today).sort((a, b) => b.effective_from.localeCompare(a.effective_from));
      const grace = Number(rules[0]?.params?.grace_minutes || 0), st = atBkk(today, shift.start_time);
      const late = at > new Date(st.getTime() + grace * 60000), lateMin = late ? Math.max(1, Math.floor((at - st) / 60000)) : 0;
      rec = { attendance_id: 'att_' + crypto.randomBytes(8).toString('hex'), employee_id: u.employee_id, roster_id: ro.roster_id, work_date: today, clock_in_at: at.toISOString(), clock_in_photo_ref: photoId, clock_out_at: null, clock_out_photo_ref: null, attendance_status: late ? 'late' : 'on_time', late_minutes: lateMin, photo_deleted_at: null };
    } else {
      rec = recs.find(a => a.clock_in_at && !a.clock_out_at && (a.work_date === today || a.work_date === yest));
      if (!rec) throw bad('ยังไม่ได้ Clock in — Clock out ไม่ได้');
      rec = { ...rec, clock_out_at: at.toISOString(), clock_out_photo_ref: photoId };
    }
    await query('insert into photos(photo_id,mime,data,created_at) values($1,$2,$3,now())', [photoId, 'image/jpeg', bytes]);
    await putDoc('attendance_record', rec.attendance_id, rec);
    return { status: 200, json: { ok: true, record: rec, now: at.toISOString() } };
  }

  async function photo(req, u) {
    const id = String(req.query?.id || ''); if (!id) throw bad('คำขอไม่ถูกต้อง');
    const rec = (await query(`select data from docs where store='attendance_record' and (data->>'clock_in_photo_ref'=$1 or data->>'clock_out_photo_ref'=$1)`, [id]))[0]?.data;
    if (!rec) throw notFound('ไม่พบรูป (อาจหมดอายุ)');
    const owner = await getDoc('employee', rec.employee_id);
    if (!(['hr', 'ceo'].includes(u.role) || u.employee_id === rec.employee_id || (u.role === 'branch_manager' && sameGroupEmp(u, owner)))) throw forbidden();
    const row = (await query('select mime,data from photos where photo_id=$1', [id]))[0]; if (!row) throw notFound('ไม่พบรูป (อาจหมดอายุ)');
    const buf = typeof row.data === 'string' ? Buffer.from(row.data.replace(/^\\x/, ''), 'hex') : Buffer.from(row.data);
    return { status: 200, headers: { 'Content-Type': row.mime, 'Cache-Control': 'private, no-store' }, raw: buf };
  }

  async function changePin(req, u) {
    const { old_pin, new_pin } = req.body || {};
    if (!verifyPin(old_pin, u.pin_hash)) throw new HttpError(401, 'รหัสผ่านเดิมไม่ถูกต้อง');
    if (!validSecret(new_pin)) throw bad('รหัสผ่านใหม่ต้องมีอย่างน้อย 8 ตัวอักษร');
    await putDoc('employee', u.employee_id, { ...u, pin_hash: hashPin(new_pin) });
    return { status: 200, json: { ok: true } };
  }

  /* BR-16: delete photos older than 3 months (called by Vercel Cron) */
  async function purge() {
    const old = await query(`select photo_id from photos where created_at < now() - interval '3 months'`);
    for (const { photo_id } of old) {
      for (const a of await query(`select data from docs where store='attendance_record' and (data->>'clock_in_photo_ref'=$1 or data->>'clock_out_photo_ref'=$1)`, [photo_id])) {
        const r = a.data; if (r.clock_in_photo_ref === photo_id) r.clock_in_photo_ref = null; if (r.clock_out_photo_ref === photo_id) r.clock_out_photo_ref = null;
        r.photo_deleted_at = now().toISOString(); await putDoc('attendance_record', r.attendance_id, r);
      }
      await query('delete from photos where photo_id=$1', [photo_id]);
    }
    return { status: 200, json: { ok: true, deleted: old.length } };
  }

  async function handle(req) {
    try {
      req.headers = Object.fromEntries(Object.entries(req.headers || {}).map(([k, v]) => [k.toLowerCase(), v]));
      const route = `${req.method} ${req.path}`;
      if (req.method !== 'GET' && req.headers['x-requested-with'] !== 'hra') throw forbidden('คำขอไม่ถูกต้อง');
      if (route === 'GET /api/purge') {
        const cs = process.env.CRON_SECRET; if (!cs || req.headers.authorization !== `Bearer ${cs}`) throw new HttpError(401, 'unauthorized');
        return await purge();
      }
      if (route === 'POST /api/login') return await login(req);
      if (route === 'POST /api/signup') return await signup(req);
      if (route === 'POST /api/logout') return { status: 200, headers: { 'Set-Cookie': setCookie('', 0) }, json: { ok: true } };
      const u = await currentUser(req); if (!u) throw new HttpError(401, 'กรุณาเข้าสู่ระบบ');
      switch (route) {
        case 'GET /api/me': return { status: 200, json: { user: publicEmp(u, u), now: now().toISOString() } };
        case 'GET /api/data': return await data(u);
        case 'PUT /api/doc': return await putDocument(req, u);
        case 'DELETE /api/doc': return await deleteDocument(req, u);
        case 'POST /api/clock': return await clock(req, u);
        case 'GET /api/photo': return await photo(req, u);
        case 'POST /api/change-pin': return await changePin(req, u);
        default: throw notFound('ไม่พบ endpoint');
      }
    } catch (e) {
      if (e instanceof HttpError) return { status: e.status, json: { error: e.message } };
      console.error(e); return { status: 500, json: { error: 'เกิดข้อผิดพลาดของระบบ' } };
    }
  }
  return { handle };
}

module.exports = { createApp, hashPin, verifyPin, KEYS };
