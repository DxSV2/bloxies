// Free task gate (NO X API). Server-side only.
//
// HONEST LIMIT: without the paid X API the server cannot prove that a user
// really followed / liked / reposted. This module only enforces, for free:
//   - X username format
//   - 1 wallet = 1 X username, and 1 X username = 1 wallet (binding)
//   - a minimum wait after the task links were opened (server-timed session)
//   - rate limits per IP / wallet / username
//   - one signed ticket flow; the contract still enforces 1 task freemint
//     per wallet and one-time nonces on-chain.
// A determined bot can still pass. The main protection is the binding above.
//
// Env vars (Vercel > Settings > Environment Variables):
//   UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN - strongly recommended:
//     makes binding, sessions and rate limits durable across serverless
//     instances. Without them everything falls back to in-memory Maps that
//     reset on cold start / redeploy and are NOT shared between instances,
//     so the 1-wallet-1-username rule can be bypassed. Launch with Redis.
//   TASK_MIN_WAIT_SECONDS - optional, default 15. Minimum seconds between
//     opening the tasks (session start) and verify / ticket issuance.
// No X_BEARER_TOKEN / X_ACCOUNT_ID / X_TASK_POST_ID needed anymore.
const crypto = require('crypto');

const OFFICIAL_HANDLE = '0riginalbloxies';
const SESSION_TTL_SECONDS = 30 * 60;

function minWaitSeconds() {
  const n = Number(process.env.TASK_MIN_WAIT_SECONDS);
  return Number.isFinite(n) && n >= 0 ? n : 15;
}

function usingRedis() {
  return Boolean((process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL) && (process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN));
}

// Returns normalized (lowercase, no @) username or null if invalid.
function normalizeUsername(username) {
  const clean = String(username || '').trim().replace(/^@+/, '').toLowerCase();
  if (!/^[a-z0-9_]{1,15}$/.test(clean)) return null;
  if (clean === OFFICIAL_HANDLE) return null; // cannot claim as the project itself
  return clean;
}

function normalizeWallet(wallet) {
  const w = String(wallet || '').trim().toLowerCase();
  return /^0x[0-9a-f]{40}$/.test(w) ? w : null;
}

function clientIp(req) {
  const fwd = req.headers && (req.headers['x-forwarded-for'] || req.headers['x-real-ip']);
  const ip = Array.isArray(fwd) ? fwd[0] : String(fwd || '').split(',')[0].trim();
  return ip || 'unknown';
}

/* ---------------- storage: Upstash Redis REST or in-memory ---------------- */
const mem = new Map(); // key -> { value, expiresAt|null }

async function redis(cmd) {
  const r = await fetch(process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(cmd),
  });
  const j = await r.json();
  if (!r.ok || j.error) throw new Error('storage error');
  return j.result;
}

async function storeGet(key) {
  if (usingRedis()) return redis(['GET', key]);
  const e = mem.get(key);
  if (!e) return null;
  if (e.expiresAt && e.expiresAt <= Date.now()) { mem.delete(key); return null; }
  return e.value;
}

// SET with optional NX / EX. Returns true if the value was set.
async function storeSet(key, value, { nx = false, exSeconds = null } = {}) {
  if (usingRedis()) {
    const cmd = ['SET', key, value];
    if (exSeconds) cmd.push('EX', String(exSeconds));
    if (nx) cmd.push('NX');
    return (await redis(cmd)) === 'OK';
  }
  if (nx && (await storeGet(key)) !== null) return false;
  mem.set(key, { value, expiresAt: exSeconds ? Date.now() + exSeconds * 1000 : null });
  return true;
}

async function storeDel(key) {
  if (usingRedis()) return redis(['DEL', key]);
  mem.delete(key);
}

// Fixed-window counter. Returns { count, limit, retryAfterSeconds }.
async function rateLimit(bucket, limit, windowSeconds, now = Date.now()) {
  const windowId = Math.floor(now / 1000 / windowSeconds);
  const key = `ob:rl:${bucket}:${windowId}`;
  let count;
  if (usingRedis()) {
    count = await redis(['INCR', key]);
    if (count === 1) await redis(['EXPIRE', key, String(windowSeconds)]);
  } else {
    count = Number((await storeGet(key)) || 0) + 1;
    await storeSet(key, String(count), { exSeconds: windowSeconds });
  }
  const retryAfterSeconds = Math.max(1, windowSeconds - Math.floor(now / 1000) % windowSeconds);
  return { count, limit, ok: count <= limit, retryAfterSeconds };
}

/* ---------------- binding: 1 wallet = 1 username ---------------- */
// Peek only (no write): true if this pair is free or already bound together.
async function bindingAvailable(wallet, username) {
  const [byUser, byWallet] = await Promise.all([
    storeGet(`ob:u:${username}`),
    storeGet(`ob:w:${wallet}`),
  ]);
  if (byUser && byUser !== wallet) return false;
  if (byWallet && byWallet !== username) return false;
  return true;
}

// Bind atomically-ish with SET NX on both directions; rolls back the first
// key if the second direction turns out to belong to someone else.
// Returns true if the pair is bound (or already was), false on conflict.
async function bindWalletUsername(wallet, username) {
  const userKey = `ob:u:${username}`;
  const walletKey = `ob:w:${wallet}`;
  const setUser = await storeSet(userKey, wallet, { nx: true });
  if (!setUser && (await storeGet(userKey)) !== wallet) return false;
  const setWallet = await storeSet(walletKey, username, { nx: true });
  if (!setWallet && (await storeGet(walletKey)) !== username) {
    if (setUser) await storeDel(userKey); // rollback: pair never completed
    return false;
  }
  return true;
}

/* ---------------- task session: server-timed minimum wait ---------------- */
async function createSession(wallet, username, now = Date.now()) {
  const token = crypto.randomBytes(32).toString('hex');
  const data = JSON.stringify({ wallet, username, startedAt: now });
  await storeSet(`ob:s:${token}`, data, { exSeconds: SESSION_TTL_SECONDS });
  return { session: token, waitSeconds: minWaitSeconds() };
}

// Returns { ok, waitRemainingSeconds, error? }
async function checkSession(token, wallet, username, now = Date.now()) {
  if (!token || !/^[0-9a-f]{64}$/.test(String(token))) {
    return { ok: false, error: 'task session missing - open the 3 tasks first' };
  }
  const raw = await storeGet(`ob:s:${token}`);
  if (!raw) return { ok: false, error: 'task session expired - open the 3 tasks again' };
  let s;
  try { s = JSON.parse(raw); } catch { return { ok: false, error: 'task session invalid' }; }
  if (s.wallet !== wallet || s.username !== username) {
    return { ok: false, error: 'task session does not match this wallet / username' };
  }
  const elapsed = Math.floor((now - s.startedAt) / 1000);
  const waitRemainingSeconds = Math.max(0, minWaitSeconds() - elapsed);
  if (waitRemainingSeconds > 0) {
    return { ok: false, waitRemainingSeconds, error: `wait ${waitRemainingSeconds}s after opening the tasks` };
  }
  return { ok: true, waitRemainingSeconds: 0 };
}

async function deleteSession(token) {
  if (token && /^[0-9a-f]{64}$/.test(String(token))) await storeDel(`ob:s:${token}`);
}

/* ---------------- ticket issuance record ---------------- */
// Same wallet+username may re-request a ticket (e.g. tx failed); a different
// wallet can never take the username because binding above blocks it, and the
// contract rejects a second task mint per wallet regardless of tickets.
async function recordTicketIssued(wallet, username, now = Date.now()) {
  await storeSet(`ob:t:${wallet}`, JSON.stringify({ username, issuedAt: now }));
}

function _resetMemoryForTests() { mem.clear(); }

module.exports = {
  OFFICIAL_HANDLE,
  minWaitSeconds,
  usingRedis,
  normalizeUsername,
  normalizeWallet,
  clientIp,
  rateLimit,
  bindingAvailable,
  bindWalletUsername,
  createSession,
  checkSession,
  deleteSession,
  recordTicketIssued,
  _resetMemoryForTests,
};
