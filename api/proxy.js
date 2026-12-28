const dns = require('dns').promises;

// Siti che il proxy può contattare. Aggiungi qui altri domini se servono.
const ALLOWED = ['betacloud-transporter.is-cool.dev'];

const PRIVATE = /^(0\.|10\.|127\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::|f[cd]|fe80)/i;

async function check(url) {
  const u = new URL(url);
  if (!/^https?:$/.test(u.protocol)) throw Error('protocollo non ammesso');
  const ips = await dns.lookup(u.hostname.replace(/[[\]]/g, ''), { all: true });
  if (ips.some((i) => PRIVATE.test(i.address))) throw Error('indirizzo non ammesso');
  return u;
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(403).send('vietato');
  try {
    const q = typeof req.body === 'string' ? JSON.parse(req.body) : req.body;
    const u = await check(q.url);
    if (!ALLOWED.includes(u.hostname)) return res.status(403).send('dominio non in elenco: ' + u.hostname);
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
