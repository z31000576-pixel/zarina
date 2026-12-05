'use strict';

const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { promisify } = require('util');

const scrypt = promisify(crypto.scrypt);

const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const DATA_DIR = path.join(__dirname, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 дней
const COOKIE_NAME = 'sid';

/* ---------- Локальное хранилище (JSON-файлы) ---------- */

fs.mkdirSync(DATA_DIR, { recursive: true });

function loadJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    return fallback;
  }
}

// Запись через временный файл + rename, чтобы не повредить данные при сбое.
// Записи одного файла выполняются строго по очереди.
const writeQueues = new Map();
function saveJson(file, data) {
  const prev = writeQueues.get(file) || Promise.resolve();
  const next = prev
    .catch(() => {})
    .then(async () => {
      const tmp = file + '.tmp';
      await fs.promises.writeFile(tmp, JSON.stringify(data, null, 2), 'utf8');
      await fs.promises.rename(tmp, file);
    });
  writeQueues.set(file, next);
  return next;
}

// email -> { id, email, passwordHash, createdAt }
const users = new Map(Object.entries(loadJson(USERS_FILE, {})));
// sha256(token) -> { userEmail, expires }
const sessions = new Map(Object.entries(loadJson(SESSIONS_FILE, {})));

const persistUsers = () => saveJson(USERS_FILE, Object.fromEntries(users));
const persistSessions = () => saveJson(SESSIONS_FILE, Object.fromEntries(sessions));

function purgeExpiredSessions() {
  const now = Date.now();
  let changed = false;
  for (const [key, s] of sessions) {
    if (s.expires <= now) {
      sessions.delete(key);
      changed = true;
    }
  }
  if (changed) persistSessions();
}
purgeExpiredSessions();
setInterval(purgeExpiredSessions, 60 * 60 * 1000).unref();

/* ---------- Пароли и сессии ---------- */

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(password, salt, 64);
  return salt.toString('hex') + ':' + hash.toString('hex');
}

async function verifyPassword(password, stored) {
  const [saltHex, hashHex] = stored.split(':');
  const expected = Buffer.from(hashHex, 'hex');
  const actual = await scrypt(password, Buffer.from(saltHex, 'hex'), expected.length);
  return crypto.timingSafeEqual(actual, expected);
}

// Фиктивный хеш: чтобы время ответа не выдавало, существует ли email
let dummyHashPromise = hashPassword('dummy-password');

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

async function createSession(res, email) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(sha256(token), { userEmail: email, expires: Date.now() + SESSION_TTL_MS });
  await persistSessions();
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: IS_PROD,
    maxAge: SESSION_TTL_MS,
    path: '/',
  });
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  header.split(';').forEach((part) => {
    const i = part.indexOf('=');
    if (i < 0) return;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}

function currentUser(req) {
  const token = parseCookies(req.headers.cookie)[COOKIE_NAME];
  if (!token) return null;
  const session = sessions.get(sha256(token));
  if (!session || session.expires <= Date.now()) return null;
  return users.get(session.userEmail) || null;
}

/* ---------- Валидация и ограничение запросов ---------- */

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

function validateCredentials(body) {
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  if (!email || email.length > 254 || !EMAIL_RE.test(email)) {
    return { error: 'Введите корректный email' };
  }
  if (password.length < 8) {
    return { error: 'Пароль должен быть не короче 8 символов' };
  }
  if (password.length > 128) {
    return { error: 'Пароль слишком длинный (максимум 128 символов)' };
  }
  return { email, password };
}

// Простой лимит: 10 попыток за 15 минут с одного IP
const attempts = new Map();
function rateLimit(req, res, next) {
  const now = Date.now();
  const key = req.ip;
  let entry = attempts.get(key);
  if (!entry || entry.reset <= now) {
    entry = { count: 0, reset: now + 15 * 60 * 1000 };
    attempts.set(key, entry);
  }
  entry.count += 1;
  if (entry.count > 10) {
    return res.status(429).json({ error: 'Слишком много попыток. Попробуйте позже' });
  }
  next();
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of attempts) if (v.reset <= now) attempts.delete(k);
}, 15 * 60 * 1000).unref();

/* ---------- Приложение ---------- */

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '10kb' }));

// Защита от CSRF: изменяющие запросы принимаем только как JSON
app.use('/api', (req, res, next) => {
  if (req.method !== 'GET' && !req.is('application/json')) {
    return res.status(415).json({ error: 'Ожидается application/json' });
  }
  next();
});

app.post('/api/register', rateLimit, async (req, res, next) => {
  try {
    const v = validateCredentials(req.body || {});
    if (v.error) return res.status(400).json({ error: v.error });

    const passwordHash = await hashPassword(v.password);

    // Проверка и вставка выполняются синхронно — гонки не будет
    if (users.has(v.email)) {
      return res.status(409).json({ error: 'Аккаунт с таким email уже существует' });
    }
    const user = {
      id: crypto.randomUUID(),
      email: v.email,
      passwordHash,
      createdAt: new Date().toISOString(),
    };
    users.set(user.email, user);
    await persistUsers();
    await createSession(res, user.email);

    res.status(201).json({ user: { id: user.id, email: user.email } });
  } catch (err) {
    next(err);
  }
});

app.post('/api/login', rateLimit, async (req, res, next) => {
  try {
    const v = validateCredentials(req.body || {});
    // Для входа не раскрываем, что именно не так с данными
    const invalid = () => res.status(401).json({ error: 'Неверный email или пароль' });
    if (v.error) return invalid();

    const user = users.get(v.email);
    const ok = user
      ? await verifyPassword(v.password, user.passwordHash)
      : (await verifyPassword(v.password, await dummyHashPromise), false);
    if (!ok) return invalid();

    await createSession(res, user.email);
    res.json({ user: { id: user.id, email: user.email } });
  } catch (err) {
    next(err);
  }
});

app.post('/api/logout', async (req, res, next) => {
  try {
    const token = parseCookies(req.headers.cookie)[COOKIE_NAME];
    if (token && sessions.delete(sha256(token))) await persistSessions();
    res.clearCookie(COOKIE_NAME, { path: '/' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.get('/api/me', (req, res) => {
  const user = currentUser(req);
  if (!user) return res.status(401).json({ error: 'Не авторизован' });
  res.json({ user: { id: user.id, email: user.email, createdAt: user.createdAt } });
});

app.use(express.static(path.join(__dirname, 'public')));

app.use('/api', (req, res) => res.status(404).json({ error: 'Не найдено' }));

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Некорректный JSON' });
  }
  console.error(err);
  res.status(500).json({ error: 'Внутренняя ошибка сервера' });
});

app.listen(PORT, () => {
  console.log('Сервер запущен: http://localhost:' + PORT);
});
