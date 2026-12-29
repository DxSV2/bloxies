// POST /api/claim-ticket { username, wallet, session }
// Free task gate (NO X API): re-checks username format, the server-timed
// session wait, rate limits and the 1-wallet-1-username binding, checks the
// wallet has not already task-minted on-chain, then signs a one-time ticket
// the NFT contract verifies in claimTaskFreemint().
// Env vars: SIGNER_PRIVATE_KEY (backend signer wallet; its address must be
// set on-chain via setTicketSigner), NFT_CONTRACT_ADDRESS. Optional:
// UPSTASH_REDIS_REST_URL/TOKEN, TASK_MIN_WAIT_SECONDS, ROBINHOOD_RPC_URL.
// No X_BEARER_TOKEN / X_ACCOUNT_ID / X_TASK_POST_ID needed anymore.
// NEVER hardcode the signer key here or commit it to GitHub.
const { ethers } = require('ethers');
const crypto = require('crypto');
const {
  normalizeUsername, normalizeWallet, clientIp, rateLimit,
  bindWalletUsername, checkSession, deleteSession, recordTicketIssued,
} = require('./_xverify');

const CHAIN_ID = 4663; // Robinhood Chain
const TICKET_TTL_SECONDS = 300; // 5 minutes

// Env values pasted from a phone often carry spaces, newlines or quotes;
// ethers.Wallet() throws INVALID_ARGUMENT on any of those (and on a
// mnemonic phrase). Normalize defensively; never log the value itself.
function normalizePrivateKey(raw) {
  let k = String(raw || '').trim().replace(/^["']+|["']+$/g, '').trim();
  if (/^[0-9a-fA-F]{64}$/.test(k)) k = '0x' + k;
  if (/^0X[0-9a-fA-F]{64}$/.test(k)) k = '0x' + k.slice(2);
  return /^0x[0-9a-fA-F]{64}$/.test(k) ? k : null;
}

function normalizeAddress(raw) {
  const a = String(raw || '').trim().replace(/^["']+|["']+$/g, '').trim();
  return ethers.isAddress(a) ? a : null;
}

// Free public RPC read: has this wallet already used its task freemint?
// Returns true/false, or null if RPC is unreachable (the contract remains
// the final gate, so an RPC outage does not block legitimate claims).
async function taskAlreadyClaimed(wallet) {
  try {
    const rpc = process.env.ROBINHOOD_RPC_URL || 'https://rpc.mainnet.chain.robinhood.com';
    const data = ethers.id('taskClaimed(address)').slice(0, 10) +
      ethers.zeroPadValue(wallet, 32).slice(2);
    const r = await fetch(rpc, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 1, method: 'eth_call',
        params: [{ to: normalizeAddress(process.env.NFT_CONTRACT_ADDRESS), data }, 'latest'],
      }),
    });
    const j = await r.json();
    if (!j.result) return null;
    return BigInt(j.result) !== 0n;
  } catch {
    return null;
  }
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST only' });
  try {
    const { username, wallet, session } = req.body || {};
    const user = normalizeUsername(username);
    if (!user) return res.status(400).json({ error: 'invalid X username' });
    const w = normalizeWallet(wallet);
    if (!w || !ethers.isAddress(wallet)) return res.status(400).json({ error: 'invalid wallet' });
    const contractAddress = normalizeAddress(process.env.NFT_CONTRACT_ADDRESS);
    const signerKey = normalizePrivateKey(process.env.SIGNER_PRIVATE_KEY);
    if (!contractAddress) {
      return res.status(501).json({ error: 'NFT contract address misconfigured on server' });
    }
    if (!signerKey) {
      // Present but unusable: wrong format (e.g. mnemonic words, truncated
      // paste). Fix the SIGNER_PRIVATE_KEY env value in Vercel: it must be
      // the 64-hex private key of the signer wallet, nothing else.
      return res.status(501).json({ error: 'signer key format invalid on server - check SIGNER_PRIVATE_KEY env' });
    }
    let signer;
    try {
      signer = new ethers.Wallet(signerKey);
    } catch {
      return res.status(501).json({ error: 'signer key format invalid on server - check SIGNER_PRIVATE_KEY env' });
    }

    const [ipLimit, walletLimit, userLimit] = await Promise.all([
      rateLimit(`ticket:ip:${clientIp(req)}`, 30, 3600),
      rateLimit(`ticket:wallet:${w}`, 10, 3600),
      rateLimit(`ticket:user:${user}`, 10, 3600),
    ]);
    const limited = [ipLimit, walletLimit, userLimit].find((l) => !l.ok);
    if (limited) {
      return res.status(429).json({ error: 'too many attempts, try again later', retryAfterSeconds: limited.retryAfterSeconds });
    }

    const check = await checkSession(session, w, user);
    if (!check.ok) {
      return res.status(403).json({ error: check.error, waitRemainingSeconds: check.waitRemainingSeconds || 0 });
    }

    if (await taskAlreadyClaimed(w) === true) {
      return res.status(403).json({ error: 'this wallet already claimed its task freemint' });
    }

    // Writes the binding: from now on this username belongs to this wallet
    // and this wallet to this username. Another wallet using the same
    // username (or this wallet using another username) is rejected.
    if (!(await bindWalletUsername(w, user))) {
      return res.status(403).json({ error: 'this X username or wallet is already bound to another' });
    }

    const nonce = '0x' + crypto.randomBytes(32).toString('hex');
    const expiry = Math.floor(Date.now() / 1000) + TICKET_TTL_SECONDS;
    const digest = ethers.solidityPackedKeccak256(
      ['address', 'uint256', 'address', 'bytes32', 'uint256', 'string'],
      [contractAddress, CHAIN_ID, wallet, nonce, expiry, 'TASK_FREEMINT']
    );
    const signature = await signer.signMessage(ethers.getBytes(digest));

    // Bookkeeping must never eat a valid ticket.
    try { await recordTicketIssued(w, user); } catch (e) { console.error('recordTicketIssued', e.message); }
    try { await deleteSession(session); } catch (e) { console.error('deleteSession', e.message); }
    return res.json({ nonce, expiry, signature });
  } catch (e) {
    console.error('claim-ticket', e && e.message);
    return res.status(500).json({ error: 'server error, try again' });
  }
};
