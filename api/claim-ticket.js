// POST /api/claim-ticket { username, wallet }
// Re-verifies tasks server-side, enforces 1 wallet = 1 X account, then signs
// a one-time ticket the NFT contract checks in claimTaskFreemint().
// Env vars: SIGNER_PRIVATE_KEY (backend signer wallet; its address must be
// set on-chain via setTicketSigner), NFT_CONTRACT_ADDRESS, plus X_* vars.
// NEVER hardcode the signer key here or commit it to GitHub.
const { ethers } = require('ethers');
const crypto = require('crypto');
const { verifyTasks, bindWalletX } = require('./_xverify');

const CHAIN_ID = 4663; // Robinhood Chain

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST only' });
  try {
    const { username, wallet } = req.body || {};
    if (!ethers.isAddress(wallet)) return res.status(400).json({ error: 'invalid wallet' });
    if (!process.env.SIGNER_PRIVATE_KEY || !process.env.NFT_CONTRACT_ADDRESS) {
      return res.status(501).json({ error: 'ticket signer not configured on server' });
    }
    const r = await verifyTasks(username);
    if (!(r.follow && r.like && r.share)) {
      return res.status(403).json({ error: 'tasks not complete', ...r });
    }
    if (!(await bindWalletX(wallet, r.xUserId))) {
      return res.status(403).json({ error: 'this X account or wallet is already bound to another' });
    }
    const nonce = '0x' + crypto.randomBytes(32).toString('hex');
    const expiry = Math.floor(Date.now() / 1000) + 600; // 10 minutes
    const digest = ethers.solidityPackedKeccak256(
      ['address', 'uint256', 'address', 'bytes32', 'uint256', 'string'],
      [process.env.NFT_CONTRACT_ADDRESS, CHAIN_ID, wallet, nonce, expiry, 'TASK_FREEMINT']
    );
    const signer = new ethers.Wallet(process.env.SIGNER_PRIVATE_KEY);
    const signature = await signer.signMessage(ethers.getBytes(digest));
    res.json({ nonce, expiry, signature });
  } catch (e) {
    res.status(e.code === 'NOT_CONFIGURED' ? 501 : 400).json({ error: e.message });
  }
};
