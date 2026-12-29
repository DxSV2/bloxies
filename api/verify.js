// POST /api/verify { username } -> { follow, like, share, allDone }
// Read-only check for the UI. The mint button stays hidden until allDone,
// and the real gate is the signed ticket from /api/claim-ticket.
const { verifyTasks } = require('./_xverify');

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST only' });
  try {
    const { username } = req.body || {};
    const r = await verifyTasks(username);
    res.json({ follow: r.follow, like: r.like, share: r.share,
               allDone: r.follow && r.like && r.share });
  } catch (e) {
    res.status(e.code === 'NOT_CONFIGURED' ? 501 : 400).json({ error: e.message });
  }
};
