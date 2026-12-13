import express from 'express';
import pg from 'pg';
import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

// Neon: se quita "channel_binding" (node-postgres no lo necesita) y se fuerza SSL si la URL no lo indica.
let dbUrl = process.env.DATABASE_URL || '';
try {
  const u = new URL(dbUrl);
  u.searchParams.delete('channel_binding');
  if (u.searchParams.get('sslmode') === 'require') u.searchParams.set('sslmode', 'verify-full'); // mismo comportamiento, sin el aviso de pg
  dbUrl = u.toString();
} catch { /* se usa tal cual */ }
const local = /localhost|127\.0\.0\.1/.test(dbUrl);
const pool = new pg.Pool({
  connectionString: dbUrl,
  max: 5,
  idleTimeoutMillis: 10000,
  connectionTimeoutMillis: 20000, // Neon puede tardar unos segundos en "despertar"
  ssl: local || dbUrl.includes('sslmode=') ? undefined : { rejectUnauthorized: false },
});
pool.on('error', (e) => console.error('pool:', e.message)); // conexiones inactivas cerradas por Neon: no tumbar el servidor
const SECRET = process.env.JWT_SECRET;
if (!SECRET) throw new Error('Falta JWT_SECRET en .env');

const app = express();
app.set('trust proxy', true); // detrás de Render/otros proxies: así req.protocol es https
app.use(express.json({ limit: '2mb' }));

// ---------- utilidades ----------
const hashPin = (pin, salt = crypto.randomBytes(16).toString('hex')) =>
  `${salt}:${crypto.scryptSync(pin, salt, 32).toString('hex')}`;
const checkPin = (pin, stored) => {
  const [salt, h] = stored.split(':');
  return crypto.timingSafeEqual(Buffer.from(h, 'hex'), crypto.scryptSync(pin, salt, 32));
};
const sign = (u) => jwt.sign({ id: u.id, role: u.role }, SECRET, { expiresIn: '180d' });
const auth = (req, res, next) => {
  try {
    req.user = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Sesión inválida, vuelve a ingresar' });
  }
};
const wrap = (fn) => (req, res) =>
  fn(req, res).catch((e) => {
    console.error(e);
    res.status(500).json({ error: 'Error del servidor', detail: process.env.SHOW_ERRORS === '1' || process.env.NODE_ENV !== 'production' ? e.message : undefined });
  });

// ---------- autenticación ----------
app.post('/auth/register', wrap(async (req, res) => {
  const { name, pin, role } = req.body;
  if (!name?.trim() || !/^\d{4}$/.test(pin || '')) return res.status(400).json({ error: 'Nombre y PIN de 4 dígitos obligatorios' });
  if (role !== 'docente') return res.status(400).json({ error: 'Solo los docentes crean su propia cuenta. Los estudiantes entran con el QR de su docente.' });
  const user = { id: crypto.randomUUID(), name: name.trim(), role };
  try {
    await pool.query('insert into users(id,name,role,pin_hash) values($1,$2,$3,$4)', [user.id, user.name, role, hashPin(pin)]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Ese nombre ya está en uso, agrega tu apellido' });
    throw e;
  }
  res.json({ user, token: sign(user) });
}));

const fails = new Map(); // límite simple de intentos (PIN de solo 4 dígitos)
app.post('/auth/login', wrap(async (req, res) => {
  const { name, pin } = req.body;
  const key = (name || '').trim().toLowerCase();
  const f = fails.get(key);
  if (f && f.n >= 5 && Date.now() - f.t < 10 * 60 * 1000) return res.status(429).json({ error: 'Demasiados intentos. Espera 10 minutos.' });
  const r = await pool.query('select id,name,role,pin_hash from users where lower(name)=$1 and role<>\'estudiante\'', [key]);
  if (!r.rowCount || !checkPin(String(pin || ''), r.rows[0].pin_hash)) {
    fails.set(key, { n: (f?.n || 0) + 1, t: Date.now() });
    return res.status(401).json({ error: 'Nombre o PIN incorrecto' });
  }
  fails.delete(key);
  const { id, name: n, role } = r.rows[0];
  const user = { id, name: n, role };
  res.json({ user, token: sign(user) });
}));

// ---------- estudiantes creados por el docente + activación por QR ----------
const ALPHA = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const newCode = () => Array.from(crypto.randomBytes(10), (b) => ALPHA[b % ALPHA.length]).join('');

app.post('/courses/students', auth, wrap(async (req, res) => {
  if (req.user.role !== 'docente') return res.status(403).json({ error: 'Solo el docente puede crear estudiantes' });
  const { course_id, name } = req.body;
  if (!name?.trim()) return res.status(400).json({ error: 'Escribe el nombre del estudiante' });
  const own = await pool.query('select 1 from courses where id=$1 and teacher_id=$2 and deleted=0', [course_id, req.user.id]);
  if (!own.rowCount) return res.status(404).json({ error: 'Curso no encontrado en el servidor. Sincroniza primero.' });
  const id = crypto.randomUUID(), code = newCode();
  const cx = await pool.connect(); // todo o nada: si algo falla no quedan estudiantes sin QR
  try {
    await cx.query('begin');
    await cx.query("insert into users(id,name,role,pin_hash) values($1,$2,'estudiante','qr')", [id, name.trim()]);
    await cx.query('insert into enrollments(course_id,student_id) values($1,$2)', [course_id, id]);
    await cx.query('insert into activations(code,user_id) values($1,$2)', [code, id]);
    await cx.query('commit');
  } catch (e) {
    await cx.query('rollback');
    throw e;
  } finally {
    cx.release();
  }
  res.json({ student: { id, name: name.trim() }, code });
}));

// QR nuevo (pérdida de celular, QR extraviado): invalida los códigos sin usar
app.post('/courses/students/:id/code', auth, wrap(async (req, res) => {
  const own = await pool.query(
    'select 1 from enrollments e join courses c on c.id=e.course_id where e.student_id=$1 and c.teacher_id=$2',
    [req.params.id, req.user.id]);
  if (!own.rowCount) return res.status(404).json({ error: 'Estudiante no encontrado en tu curso' });
  const code = newCode();
  await pool.query('delete from activations where user_id=$1 and used_at is null', [req.params.id]);
  await pool.query('insert into activations(code,user_id) values($1,$2)', [code, req.params.id]);
  res.json({ code });
}));

// Eliminar un estudiante: borra su cuenta, su acceso y sus resultados (todo o nada)
app.delete('/courses/students/:id', auth, wrap(async (req, res) => {
  if (req.user.role !== 'docente') return res.status(403).json({ error: 'Solo el docente puede eliminar estudiantes' });
  const own = await pool.query(
    'select 1 from enrollments e join courses c on c.id=e.course_id where e.student_id=$1 and c.teacher_id=$2',
    [req.params.id, req.user.id]);
  if (!own.rowCount) return res.status(404).json({ error: 'Estudiante no encontrado en tu curso' });
  const cx = await pool.connect();
  try {
    await cx.query('begin');
    await cx.query('delete from practices where student_id=$1', [req.params.id]);
    await cx.query('delete from activations where user_id=$1', [req.params.id]);
    await cx.query('delete from enrollments where student_id=$1', [req.params.id]);
    await cx.query("delete from users where id=$1 and role='estudiante'", [req.params.id]);
    await cx.query('commit');
  } catch (e) {
    await cx.query('rollback');
    throw e;
  } finally {
    cx.release();
  }
  res.json({ ok: true });
}));

// El estudiante escanea su QR: el código sirve una sola vez y vence a los 30 días
app.post('/auth/activate', wrap(async (req, res) => {
  const code = String(req.body.code || '').trim().toUpperCase();
  const r = await pool.query(
    "update activations set used_at=now() where code=$1 and used_at is null and created_at > now() - interval '30 days' returning user_id",
    [code]);
  if (!r.rowCount) return res.status(404).json({ error: 'Este QR ya fue usado, venció o no es válido. Pide uno nuevo a tu docente.' });
  const user = (await pool.query('select id,name,role from users where id=$1', [r.rows[0].user_id])).rows[0];
  res.json({ user, token: sign(user) });
}));

// ---------- sincronización ----------
const COLS = {
  courses: ['id', 'teacher_id', 'name', 'grade', 'code', 'deleted'],
  quizzes: ['id', 'course_id', 'subject', 'title', 'level', 'deleted'],
  contents: ['id', 'course_id', 'subject', 'title', 'body', 'file_id', 'file_name', 'deleted'],
  exercises: ['id', 'course_id', 'quiz_id', 'subject', 'kind', 'question', 'options', 'answer', 'answer_text', 'hint', 'pos', 'deleted'],
  practices: ['id', 'course_id', 'student_id', 'quiz_id', 'subject', 'score', 'total', 'created_at'],
};
const OWNER = { courses: 'teacher_id', quizzes: 'course_id', contents: 'course_id', exercises: 'course_id', practices: 'student_id' };

async function allowed(u, table, r) {
  if (u.role === 'docente') {
    if (table === 'courses') return r.teacher_id === u.id;
    if (table === 'contents' || table === 'exercises' || table === 'quizzes')
      return (await pool.query('select 1 from courses where id=$1 and teacher_id=$2', [r.course_id, u.id])).rowCount > 0;
  }
  if (u.role === 'estudiante' && table === 'practices')
    return r.student_id === u.id &&
      (await pool.query('select 1 from enrollments where course_id=$1 and student_id=$2', [r.course_id, u.id])).rowCount > 0;
  return false;
}

async function upsert(table, r) {
  const cols = COLS[table];
  const sets = cols.filter((c) => c !== 'id').map((c) => `${c}=EXCLUDED.${c}`).join(',');
  const o = OWNER[table];
  await pool.query(
    `insert into ${table}(${cols.join(',')}) values(${cols.map((_, i) => '$' + (i + 1)).join(',')})
     on conflict(id) do update set ${sets}, srv_at=now() where ${table}.${o}=EXCLUDED.${o}`,
    cols.map((c) => r[c] ?? null));
}

app.post('/sync', auth, wrap(async (req, res) => {
  const u = req.user;
  const still = await pool.query('select 1 from users where id=$1', [u.id]);
  if (!still.rowCount) return res.status(401).json({ error: 'Tu acceso ya no está activo. Pide un QR nuevo a tu docente.' });
  const since = req.body.since || '1970-01-01T00:00:00Z';
  const now = (await pool.query('select now() as n')).rows[0].n.toISOString();

  for (const [t, rows] of Object.entries(req.body.changes || {}))
    if (COLS[t]) for (const r of rows) if (await allowed(u, t, r)) await upsert(t, r);

  const ids = u.role === 'docente'
    ? 'select id from courses where teacher_id=$1'
    : 'select course_id from enrollments where student_id=$1';
  const cols = (t) => COLS[t].join(',');
  const out = { now };
  out.courses = (await pool.query(`select ${cols('courses')} from courses where id in (${ids}) and srv_at>$2`, [u.id, since])).rows;
  for (const t of ['quizzes', 'contents', 'exercises'])
    out[t] = (await pool.query(`select ${cols(t)} from ${t} where course_id in (${ids}) and srv_at>$2`, [u.id, since])).rows;
  out.practices = (await pool.query(
    `select ${cols('practices')} from practices where course_id in (${ids}) ${u.role === 'estudiante' ? 'and student_id=$1' : ''} and srv_at>$2`,
    [u.id, since])).rows;
  out.students = u.role === 'docente'
    ? (await pool.query(`select u.id,u.name,e.course_id,
        (case when exists(select 1 from activations a where a.user_id=u.id and a.used_at is not null)
                or exists(select 1 from practices p where p.student_id=u.id) then 1 else 0 end) as active
       from enrollments e join users u on u.id=e.student_id where e.course_id in (${ids})`, [u.id])).rows
    : [];
  res.json(out);
}));

// ---------- archivos (PDF / imágenes) del docente ----------
const UP = path.resolve('uploads');
fs.mkdirSync(UP, { recursive: true });
const UUID = /^[0-9a-f-]{36}$/i;

// Dónde se guardan los archivos: Supabase Storage (producción, no se pierde al reiniciar) o disco local (desarrollo).
// Se limpia la dirección de Supabase: sin "/" al final y sin "/rest/v1" (error común al copiarla del panel).
const SB_URL = (process.env.SUPABASE_URL || '').trim().replace(/\/+$/, '').replace(/\/(rest|storage|auth)\/v1.*$/, '');
const SB_KEY = (process.env.SUPABASE_SERVICE_KEY || '').trim();
const SB_BUCKET = (process.env.SUPABASE_BUCKET || 'archivos').trim();
const useSupabase = !!(SB_URL && SB_KEY);
// Las claves nuevas (sb_secret_...) no son JWT: van solo en 'apikey'. La clave antigua (service_role, JWT) va en ambos.
const sbHeaders = (SB_KEY || '').startsWith('sb_') ? { apikey: SB_KEY } : { Authorization: `Bearer ${SB_KEY}`, apikey: SB_KEY };

async function saveFile(id, buf) {
  if (!useSupabase) return fs.promises.writeFile(path.join(UP, id), buf);
  const r = await fetch(`${SB_URL}/storage/v1/object/${SB_BUCKET}/${id}`, {
    method: 'POST',
    headers: { ...sbHeaders, 'Content-Type': 'application/octet-stream', 'x-upsert': 'true' },
    body: buf,
  });
  if (!r.ok) throw new Error(`Storage ${r.status}: ${await r.text()}`);
}

async function sendStoredFile(id, res) {
  if (!useSupabase) return res.sendFile(path.join(UP, id), { headers: { 'Content-Type': 'application/octet-stream' } });
  const r = await fetch(`${SB_URL}/storage/v1/object/${SB_BUCKET}/${id}`, { headers: sbHeaders });
  if (!r.ok) return res.status(404).json({ error: 'Archivo no encontrado' });
  res.set('Content-Type', 'application/octet-stream');
  res.send(Buffer.from(await r.arrayBuffer()));
}

app.post('/files/:id', auth, express.raw({ type: '*/*', limit: '51mb' }), wrap(async (req, res) => {
  if (req.user.role !== 'docente') return res.status(403).json({ error: 'Solo el docente puede subir archivos' });
  const { id } = req.params, { course_id, name } = req.query;
  if (!UUID.test(id) || !Buffer.isBuffer(req.body) || !req.body.length) return res.status(400).json({ error: 'Archivo inválido' });
  const own = await pool.query('select 1 from courses where id=$1 and teacher_id=$2', [course_id, req.user.id]);
  if (!own.rowCount) return res.status(403).json({ error: 'Curso no encontrado en el servidor. Sincroniza primero.' });
  const prev = await pool.query('select course_id from files where id=$1', [id]);
  if (prev.rowCount && prev.rows[0].course_id !== course_id) return res.status(403).json({ error: 'Archivo de otro curso' });
  await saveFile(id, req.body);
  await pool.query(
    'insert into files(id,course_id,name,size) values($1,$2,$3,$4) on conflict(id) do update set name=excluded.name, size=excluded.size',
    [id, course_id, String(name || 'archivo'), req.body.length]);
  res.json({ ok: true });
}));

app.get('/files/:id', auth, wrap(async (req, res) => {
  if (!UUID.test(req.params.id)) return res.status(400).json({ error: 'Archivo inválido' });
  const f = (await pool.query('select course_id from files where id=$1', [req.params.id])).rows[0];
  if (!f) return res.status(404).json({ error: 'Archivo no encontrado' });
  const ok = await pool.query(
    `select 1 from courses where id=$1 and teacher_id=$2
     union select 1 from enrollments where course_id=$1 and student_id=$2`, [f.course_id, req.user.id]);
  if (!ok.rowCount) return res.status(403).json({ error: 'Sin permiso' });
  await sendStoredFile(req.params.id, res);
}));

// ---------- página del enlace de invitación (el que se envía por WhatsApp) ----------
app.get('/health', (req, res) => res.json({ ok: true }));

// Diagnóstico: ¿conecta a la base de datos y existen las tablas? (no muestra claves ni la cadena de conexión)
app.get('/health/db', async (req, res) => {
  try {
    const t = await pool.query("select table_name from information_schema.tables where table_schema='public'");
    const have = t.rows.map((r) => r.table_name);
    const need = ['users', 'courses', 'enrollments', 'contents', 'exercises', 'practices', 'activations', 'files'];
    const missing = need.filter((n) => !have.includes(n));
    let bucket = 'no configurado';
    if (useSupabase) {
      try {
        const r = await fetch(`${SB_URL}/storage/v1/bucket/${SB_BUCKET}`, { headers: sbHeaders });
        bucket = r.ok ? 'ok' : `error ${r.status}: ${(await r.text()).slice(0, 160)}`;
      } catch (e) {
        bucket = `error: ${e.message}`;
      }
    }
    let apkStatus = process.env.APK_URL ? 'inválido: debe empezar con https://' : 'no configurado';
    if (APK_URL) {
      try {
        const r = await fetch(APK_URL, { method: 'HEAD' });
        apkStatus = r.ok ? 'ok' : `error ${r.status}`;
      } catch (e) {
        apkStatus = `error: ${e.message}`;
      }
    }
    res.json({ ok: missing.length === 0 && (!useSupabase || bucket === 'ok'), missing, storage: useSupabase ? 'supabase' : 'disco', bucket, apk: apkStatus });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Solo se acepta como enlace de descarga una dirección que empiece con http(s)://
const APK_URL = /^https?:\/\//i.test((process.env.APK_URL || '').trim()) ? process.env.APK_URL.trim() : null;

const esc = (v) => String(v).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');

// Redirige a la descarga del APK (la dirección real vive en la variable APK_URL)
app.get('/apk', (req, res) => {
  if (!APK_URL) return res.status(404).type('text').send('La descarga de la app aún no está configurada.');
  res.redirect(APK_URL);
});

app.get('/a/:code', (req, res) => {
  const code = req.params.code.replace(/[^A-Za-z0-9]/g, '').toUpperCase();
  const pkg = process.env.ANDROID_PACKAGE || 'bo.edu.refuerzo.refuerzo_escolar';
  const apk = APK_URL;
  const origin = `${req.protocol}://${req.get('host')}`;
  const srv = encodeURIComponent(origin); // la app aprende de aquí el servidor
  // Si la app no está instalada, el navegador vuelve a esta página (y NO va a Google Play, donde la app no existe).
  const back = encodeURIComponent(`${origin}/a/${code}?sin_app=1`);
  const intent = `intent://activar?code=${code}&amp;server=${srv}#Intent;scheme=refuerzo;package=${esc(pkg)};S.browser_fallback_url=${back};end`;
  const sinApp = req.query.sin_app === '1';
  const btn = 'display:block;margin:.8rem auto;padding:1rem 1.4rem;border:0;border-radius:12px;color:#fff;text-decoration:none;font-size:1.05rem;font-family:inherit';
  res.type('html').send(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<body style="font-family:sans-serif;text-align:center;padding:1.5rem;background:#f5f4f0;max-width:480px;margin:auto">
<h2>Refuerzo Escolar</h2>
${sinApp ? '<div style="background:#fff1d6;border-radius:12px;padding:.8rem;margin-bottom:1rem">Parece que aún no tienes la app instalada. Descárgala aquí abajo, instálala y luego escribe tu código.</div>' : ''}
<p>Tu código de acceso:</p>
<h1 style="letter-spacing:.12em;font-size:1.7rem;word-break:break-all">${code}</h1>
<button onclick="navigator.clipboard.writeText('${code}').then(()=>{this.textContent='¡Código copiado!'})" style="${btn};background:#6c5ce7;width:100%">Copiar código</button>
<a href="${intent}" style="${btn};background:#0b6e5b">Entrar a mi clase</a>
<p style="font-size:.9rem">Este botón abre la app si ya la tienes instalada. <a href="refuerzo://activar?code=${code}&amp;server=${srv}">Probar otra vez</a></p>
<hr style="margin:1.5rem 0">
<p><b>¿Aún no tienes la app?</b></p>
${apk
  ? `<a href="/apk" style="${btn};background:#245c52">Descargar la app (Android)</a>
<p style="font-size:.85rem">Si no empieza, mira la barra de notificaciones de tu celular o copia este enlace en tu navegador:<br><span style="word-break:break-all">${esc(apk)}</span></p>
<p style="font-size:.9rem">Al instalarla, acepta «instalar apps desconocidas». Luego ábrela, toca «Soy estudiante» → «Escribir el código a mano», pega el código y entra.</p>`
  : '<p>La descarga de la app aún no está disponible. Pídele el archivo a tu docente.</p>'}
<p style="font-size:.8rem;color:#666">La app es solo para Android.</p></body>`);
});

app.listen(process.env.PORT || 3000, () => console.log('API lista'));
