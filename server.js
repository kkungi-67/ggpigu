'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { promisify } = require('util');
const WebSocket = require('ws');

const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const rooms = new Map();
let nextId = 1;

// ---------- 계정 데이터베이스 (PostgreSQL) ----------
// Render의 환경 변수 DATABASE_URL에 PostgreSQL 연결 주소를 넣으면 켜진다.
// 비밀번호는 scrypt로 해시하여 저장하고, 로그인 쿠키는 HttpOnly로 보호한다.
const databaseConfigured = Boolean(process.env.DATABASE_URL);
let pool = null;
let dbReady = false;
let dbInitPromise = Promise.resolve(false);
const scryptAsync = promisify(crypto.scrypt);
const rateBuckets = new Map();

if (databaseConfigured) {
  const { Pool } = require('pg');
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false },
    max: 5,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000
  });

  dbInitPromise = (async () => {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS game_users (
        id BIGSERIAL PRIMARY KEY,
        username VARCHAR(16) NOT NULL UNIQUE,
        nickname VARCHAR(10) NOT NULL,
        password_salt TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS game_sessions (
        token_hash CHAR(64) PRIMARY KEY,
        user_id BIGINT NOT NULL REFERENCES game_users(id) ON DELETE CASCADE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        expires_at TIMESTAMPTZ NOT NULL
      );
      CREATE INDEX IF NOT EXISTS game_sessions_user_id_idx ON game_sessions(user_id);
      CREATE INDEX IF NOT EXISTS game_sessions_expires_at_idx ON game_sessions(expires_at);
      DELETE FROM game_sessions WHERE expires_at <= NOW();
    `);
    dbReady = true;
    console.log('Account database ready');
    return true;
  })().catch(err => {
    dbReady = false;
    console.error('Account database setup failed:', err.message);
    return false;
  });
}

function json(res, status, data, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders
  });
  res.end(JSON.stringify(data));
}

function parseCookies(req) {
  const out = {};
  for (const piece of String(req.headers.cookie || '').split(';')) {
    const at = piece.indexOf('=');
    if (at < 0) continue;
    const key = piece.slice(0, at).trim();
    const value = piece.slice(at + 1).trim();
    if (key) out[key] = value;
  }
  return out;
}

function sessionCookie(req, token) {
  const secure = req.headers['x-forwarded-proto'] === 'https' || process.env.NODE_ENV === 'production';
  return `sid=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${secure ? '; Secure' : ''}`;
}
function clearSessionCookie(req) {
  const secure = req.headers['x-forwarded-proto'] === 'https' || process.env.NODE_ENV === 'production';
  return `sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure ? '; Secure' : ''}`;
}
function sessionHash(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}
function publicUser(row) {
  return { username: row.username, nickname: row.nickname };
}

function rateAllowed(req, action, max = 12) {
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const ip = forwarded || req.socket.remoteAddress || 'unknown';
  const key = `${action}:${ip}`;
  const now = Date.now();
  let item = rateBuckets.get(key);
  if (!item || now - item.startedAt > 15 * 60 * 1000) {
    item = { startedAt: now, count: 0 };
    rateBuckets.set(key, item);
  }
  item.count++;
  if (rateBuckets.size > 2000) {
    for (const [k, v] of rateBuckets) if (now - v.startedAt > 15 * 60 * 1000) rateBuckets.delete(k);
  }
  return item.count <= max;
}

function readJson(req, maxBytes = 8192) {
  return new Promise((resolve, reject) => {
    let body = '';
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(Object.assign(new Error('요청 내용이 너무 커.'), { status: 413 }));
        req.destroy();
        return;
      }
      body += chunk.toString('utf8');
    });
    req.on('end', () => {
      try { resolve(body ? JSON.parse(body) : {}); }
      catch { reject(Object.assign(new Error('요청 형식이 올바르지 않아.'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}

async function makePasswordHash(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const key = await scryptAsync(password, salt, 64);
  return { salt, hash: Buffer.from(key).toString('hex') };
}
async function passwordMatches(password, salt, expectedHex) {
  const key = await scryptAsync(password, salt, 64);
  const actual = Buffer.from(key);
  const expected = Buffer.from(expectedHex, 'hex');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}
async function createLoginSession(req, res, userRow) {
  const token = crypto.randomBytes(32).toString('base64url');
  const tokenDigest = sessionHash(token);
  await pool.query(
    `INSERT INTO game_sessions (token_hash, user_id, expires_at)
     VALUES ($1, $2, NOW() + INTERVAL '30 days')`,
    [tokenDigest, userRow.id]
  );
  json(res, 200, { ok: true, user: publicUser(userRow) }, { 'Set-Cookie': sessionCookie(req, token) });
}

async function handleApi(req, res, pathname) {
  if (pathname === '/api/config' && req.method === 'GET') {
    if (databaseConfigured) await dbInitPromise;
    return json(res, 200, { authEnabled: databaseConfigured && dbReady, ready: databaseConfigured && dbReady });
  }
  if (!pathname.startsWith('/api/')) return false;

  if (pathname === '/api/me' && req.method === 'GET') {
    if (!databaseConfigured) return json(res, 200, { user: null });
    await dbInitPromise;
    if (!dbReady) return json(res, 503, { error: '계정 데이터베이스에 연결할 수 없어. 잠시 후 다시 시도해 줘.' });
    const token = parseCookies(req).sid;
    if (!token || !/^[A-Za-z0-9_-]{30,80}$/.test(token)) return json(res, 200, { user: null });
    const result = await pool.query(
      `SELECT u.username, u.nickname
       FROM game_sessions s JOIN game_users u ON u.id = s.user_id
       WHERE s.token_hash = $1 AND s.expires_at > NOW() LIMIT 1`,
      [sessionHash(token)]
    );
    if (!result.rowCount) return json(res, 200, { user: null }, { 'Set-Cookie': clearSessionCookie(req) });
    return json(res, 200, { user: publicUser(result.rows[0]) });
  }

  if (pathname === '/api/logout' && req.method === 'POST') {
    if (databaseConfigured && dbReady) {
      const token = parseCookies(req).sid;
      if (token && /^[A-Za-z0-9_-]{30,80}$/.test(token)) {
        await pool.query('DELETE FROM game_sessions WHERE token_hash = $1', [sessionHash(token)]);
      }
    }
    return json(res, 200, { ok: true }, { 'Set-Cookie': clearSessionCookie(req) });
  }

  if ((pathname === '/api/register' || pathname === '/api/login') && req.method === 'POST') {
    if (!databaseConfigured) return json(res, 503, { error: '계정 저장소가 아직 연결되지 않았어.' });
    await dbInitPromise;
    if (!dbReady) return json(res, 503, { error: '계정 데이터베이스에 연결할 수 없어. Render 설정을 확인해 줘.' });
    const action = pathname.endsWith('/register') ? 'register' : 'login';
    if (!rateAllowed(req, action, action === 'login' ? 12 : 6)) {
      return json(res, 429, { error: '시도 횟수가 많아. 15분 뒤에 다시 해 줘.' });
    }

    // 브라우저에서 보낸 동일 사이트 요청만 허용한다.
    const origin = req.headers.origin;
    if (origin) {
      try {
        if (new URL(origin).host !== req.headers.host) return json(res, 403, { error: '허용되지 않은 요청이야.' });
      } catch { return json(res, 403, { error: '허용되지 않은 요청이야.' }); }
    }

    const body = await readJson(req);
    const usernameRaw = typeof body.username === 'string' ? body.username.trim() : '';
    const username = usernameRaw.toLowerCase();
    const password = typeof body.password === 'string' ? body.password : '';
    if (!/^[a-zA-Z0-9_]{3,16}$/.test(usernameRaw)) {
      return json(res, 400, { error: '아이디는 영문, 숫자, 밑줄(_)로 3~16자여야 해.' });
    }
    if (password.length < 10 || password.length > 64) {
      return json(res, 400, { error: '비밀번호는 10~64자로 만들어 줘.' });
    }

    if (action === 'register') {
      const nickname = typeof body.nickname === 'string'
        ? body.nickname.replace(/[\u0000-\u001f<>]/g, '').trim()
        : '';
      if (nickname.length < 2 || nickname.length > 10) {
        return json(res, 400, { error: '게임 닉네임은 2~10자로 정해 줘.' });
      }
      const { salt, hash } = await makePasswordHash(password);
      try {
        const result = await pool.query(
          `INSERT INTO game_users (username, nickname, password_salt, password_hash)
           VALUES ($1, $2, $3, $4)
           RETURNING id, username, nickname`,
          [username, nickname, salt, hash]
        );
        return await createLoginSession(req, res, result.rows[0]);
      } catch (err) {
        if (err.code === '23505') return json(res, 409, { error: '이미 사용 중인 아이디야. 다른 아이디를 골라 줘.' });
        throw err;
      }
    }

    const result = await pool.query(
      `SELECT id, username, nickname, password_salt, password_hash
       FROM game_users WHERE username = $1 LIMIT 1`,
      [username]
    );
    if (!result.rowCount || !(await passwordMatches(password, result.rows[0].password_salt, result.rows[0].password_hash))) {
      return json(res, 401, { error: '아이디 또는 비밀번호가 맞지 않아.' });
    }
    return await createLoginSession(req, res, result.rows[0]);
  }

  return json(res, 404, { error: '요청한 주소를 찾을 수 없어.' });
}

// ---------- 기존 게임 서버 / WebSocket ----------
const server = http.createServer(async (req, res) => {
  let pathname;
  try { pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname); }
  catch { res.writeHead(400); return res.end('Bad request'); }

  if (pathname.startsWith('/api/')) {
    try { return await handleApi(req, res, pathname); }
    catch (err) {
      console.error('API error:', err.message);
      if (!res.headersSent) return json(res, err.status || 500, { error: err.status ? err.message : '서버에서 문제가 생겼어. 잠시 후 다시 시도해 줘.' });
      return res.end();
    }
  }

  if (pathname === '/') pathname = '/index.html';
  const file = path.resolve(ROOT, '.' + pathname);
  if (!file.startsWith(ROOT + path.sep) && file !== path.join(ROOT, 'index.html')) {
    res.writeHead(403); return res.end('Forbidden');
  }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end('Not found'); }
    const ext = path.extname(file).toLowerCase();
    const types = { '.html':'text/html; charset=utf-8', '.js':'text/javascript; charset=utf-8', '.css':'text/css; charset=utf-8', '.png':'image/png', '.jpg':'image/jpeg', '.mp3':'audio/mpeg', '.ogg':'audio/ogg' };
    res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream', 'X-Content-Type-Options':'nosniff' });
    res.end(data);
  });
});

const wss = new WebSocket.Server({ server });
function send(ws, message) {
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(message));
}
function getRoom(name) {
  if (!rooms.has(name)) rooms.set(name, new Map());
  return rooms.get(name);
}
function broadcast(roomName, message, except) {
  const room = rooms.get(roomName);
  if (!room) return;
  for (const [client, presence] of room) if (client !== except) send(client, message);
}
function leaveRoom(ws, roomName) {
  const room = rooms.get(roomName);
  if (!room || !room.has(ws)) return;
  room.delete(ws);
  broadcast(roomName, { t: 'left', room: roomName, peer: ws.peerId });
  if (room.size === 0) rooms.delete(roomName);
}

wss.on('connection', ws => {
  ws.peerId = 'p' + nextId++;
  ws.joined = new Set();
  send(ws, { t: 'hello', id: ws.peerId });

  ws.on('message', raw => {
    let msg;
    try { msg = JSON.parse(raw.toString()); } catch { return; }
    if (!msg || typeof msg.t !== 'string') return;
    if (msg.t === 'ping') return;

    const roomName = typeof msg.room === 'string' ? msg.room.slice(0, 80) : '';
    if (msg.t === 'join' && roomName) {
      const room = getRoom(roomName);
      if (!room.has(ws)) room.set(ws, {});
      ws.joined.add(roomName);
      const peers = {};
      for (const [client, presence] of room) peers[client.peerId] = presence;
      send(ws, { t: 'snap', room: roomName, peers });
      return;
    }
    if (msg.t === 'pres' && roomName && ws.joined.has(roomName)) {
      const room = rooms.get(roomName);
      if (!room || !room.has(ws)) return;
      const old = room.get(ws) || {};
      const patch = msg.patch && typeof msg.patch === 'object' ? msg.patch : {};
      const updated = { ...old };
      for (const [key, value] of Object.entries(patch)) {
        if (value === null) delete updated[key];
        else updated[key] = value;
      }
      room.set(ws, updated);
      broadcast(roomName, { t: 'p', room: roomName, peer: ws.peerId, patch }, ws);
      return;
    }
    if (msg.t === 'leave' && roomName) {
      leaveRoom(ws, roomName);
      ws.joined.delete(roomName);
    }
  });

  ws.on('close', () => {
    for (const roomName of ws.joined) leaveRoom(ws, roomName);
  });
});

server.listen(PORT, '0.0.0.0', () => console.log(`Game server listening on ${PORT}`));
