// Shared X task verification. Server-side only.
// Env vars (Vercel > Settings > Environment Variables):
//   X_BEARER_TOKEN      - X API bearer token (never hardcode)
//   X_ACCOUNT_ID        - numeric id of @OriginalBloxies account (follow target)
//   X_TASK_POST_ID      - numeric id of the task post (like + repost target)
//   UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN - optional but strongly
//                         recommended: enforces 1 wallet = 1 X account durably.
// If X credentials are missing, verification FAILS CLOSED (no fake pass).
const X_API = 'https://api.x.com/2';

async function xGet(path) {
  const r = await fetch(X_API + path, {
    headers: { Authorization: `Bearer ${process.env.X_BEARER_TOKEN}` },
  });
  if (!r.ok) throw new Error(`X API ${r.status} on ${path}`);
  return r.json();
}

async function usernameToId(username) {
  const clean = String(username || '').replace(/^@/, '').trim();
  if (!/^[A-Za-z0-9_]{1,15}$/.test(clean)) throw new Error('invalid X username');
  const j = await xGet(`/users/by/username/${clean}`);
  if (!j.data) throw new Error('X user not found');
  return j.data.id;
}

// Returns { follow, like, share } booleans. "share" = repost of the task post.
async function verifyTasks(username) {
  if (!process.env.X_BEARER_TOKEN || !process.env.X_ACCOUNT_ID || !process.env.X_TASK_POST_ID) {
    const e = new Error('X verification not configured on server');
    e.code = 'NOT_CONFIGURED';
    throw e;
  }
  const uid = await usernameToId(username);
  const [following, liked, repostedBy] = await Promise.all([
    xGet(`/users/${uid}/following?max_results=1000`),
    xGet(`/users/${uid}/liked_tweets?max_results=100`),
    xGet(`/tweets/${process.env.X_TASK_POST_ID}/retweeted_by?max_results=100`),
  ]);
  const follow = (following.data || []).some((u) => u.id === process.env.X_ACCOUNT_ID);
  const like = (liked.data || []).some((t) => t.id === process.env.X_TASK_POST_ID);
  const share = (repostedBy.data || []).some((u) => u.id === uid);
  return { follow, like, share, xUserId: uid };
}

// 1 wallet = 1 X account binding. Uses Upstash Redis REST if configured;
// otherwise in-memory (resets on redeploy/cold start — launch with Redis).
const mem = new Map();
async function bindWalletX(wallet, xUserId) {
  const w = wallet.toLowerCase();
  const url = process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN;
  if (url && token) {
    const call = async (cmd) => {
      const r = await fetch(url, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(cmd),
      });
      return (await r.json()).result;
    };
    const existingWallet = await call(['GET', `ob:x:${xUserId}`]);
    if (existingWallet && existingWallet !== w) return false;
    const existingX = await call(['GET', `ob:wallet:${w}`]);
    if (existingX && existingX !== xUserId) return false;
    await call(['SET', `ob:x:${xUserId}`, w]);
    await call(['SET', `ob:wallet:${w}`, xUserId]);
    return true;
  }
  if ((mem.get('x:' + xUserId) && mem.get('x:' + xUserId) !== w) ||
      (mem.get('w:' + w) && mem.get('w:' + w) !== xUserId)) return false;
  mem.set('x:' + xUserId, w); mem.set('w:' + w, xUserId);
  return true;
}

module.exports = { verifyTasks, bindWalletX };
