// POST /api/verify — free task gate, NO X API.
//   { action: 'start', username, wallet }
//     -> { session, waitSeconds }   (call after opening follow/like/share;
//        the server starts its own timer, the client cannot fake the wait)
//   { action: 'check', username, wallet, session }
//     -> { allDone, follow, like, share } once the minimum wait has passed,
//        the username format is valid, and the wallet/username pair is not
//        bound to someone else. The FREEMINT button stays hidden until
//        allDone; the real gate is the signed ticket from /api/claim-ticket,
//        which re-checks everything and writes the binding.
//
// HONEST LIMIT: this does not prove the follow/like/share really happened
// (that needs the paid X API). It enforces format, 1 wallet = 1 username,
// a server-timed wait, and rate limits.
const {
  normalizeUsername, normalizeWallet, clientIp, rateLimit,
  bindingAvailable, createSession, checkSession, minWaitSeconds,
} = require('./_xverify');

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST only' });
  try {
    const { action, username, wallet, session } = req.body || {};
    const user = normalizeUsername(username);
    if (!user) return res.status(400).json({ error: 'invalid X username' });
    const w = normalizeWallet(wallet);
    if (!w) return res.status(400).json({ error: 'connect your wallet first' });

    const ipLimit = await rateLimit(`verify:ip:${clientIp(req)}`, 60, 3600);
    if (!ipLimit.ok) {
      return res.status(429).json({ error: 'too many attempts, try again later', retryAfterSeconds: ipLimit.retryAfterSeconds });
    }

    if (action === 'start') {
      const startLimit = await rateLimit(`start:wallet:${w}`, 20, 3600);
      if (!startLimit.ok) {
        return res.status(429).json({ error: 'too many attempts, try again later', retryAfterSeconds: startLimit.retryAfterSeconds });
      }
      if (!(await bindingAvailable(w, user))) {
        return res.status(403).json({ error: 'this X username or wallet is already bound to another' });
      }
      const s = await createSession(w, user);
      return res.json({ session: s.session, waitSeconds: s.waitSeconds });
    }

    // action === 'check' (default)
    const check = await checkSession(session, w, user);
    if (!check.ok) {
      return res.status(403).json({
        error: check.error, allDone: false,
        waitRemainingSeconds: check.waitRemainingSeconds || minWaitSeconds(),
      });
    }
    if (!(await bindingAvailable(w, user))) {
      return res.status(403).json({ error: 'this X username or wallet is already bound to another', allDone: false });
    }
    // follow/like/share are "opened + waited", not API-proven. Kept in the
    // response shape so the UI can mark the 3 rows.
    return res.json({ follow: true, like: true, share: true, allDone: true });
  } catch (e) {
    return res.status(500).json({ error: 'server error, try again' });
  }
};
