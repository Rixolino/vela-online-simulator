const dns = require('dns').promises;
const crypto = require('crypto');

const PRIVATE = /^(0\.|10\.|127\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::|f[cd]|fe80)/i;
const hash = (s) => crypto.createHash('sha256').update(String(s)).digest();

async function check(url) {
  const u = new URL(url);
  if (!/^https?:$/.test(u.protocol)) throw Error('protocollo non ammesso');
  const ips = await dns.lookup(u.hostname.replace(/[[\]]/g, ''), { all: true });
  if (ips.some((i) => PRIVATE.test(i.address))) throw Error('indirizzo non ammesso');
  return u;
}

module.exports = async (req, res) => {
  const key = process.env.VELA_KEY;
  if (!key) return res.status(500).send('Imposta la variabile VELA_KEY su Vercel');
  if (req.method !== 'POST' || !crypto.timingSafeEqual(hash(req.headers['x-vela']), hash(key)))
    return res.status(403).send('password errata');
  try {
    const q = typeof req.body === 'string' ? JSON.parse(req.body) : req.body;
    const u = await check(q.url);
    const r = await fetch(u, {
      method: q.method, headers: q.headers, body: q.body,
      redirect: 'manual', signal: AbortSignal.timeout(9000),
    });
    res.status(200).json({
      code: r.status,
      headers: Object.fromEntries(r.headers),
      body: Buffer.from(await r.arrayBuffer()).toString('base64'),
    });
  } catch (e) {
    res.status(502).send(e.message);
  }
};
