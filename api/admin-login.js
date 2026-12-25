// Acesso do dono — e-mail + senha validados no servidor.
// Configure na Vercel (Settings > Environment Variables):
//   ADMIN_EMAIL    e-mail do dono
//   ADMIN_PASSWORD senha do dono (só na Vercel, nunca no código)
//   ADMIN_SECRET   texto longo e aleatório pra assinar a sessão
// Sem as três variáveis, o admin fica trancado (fail-closed).
const crypto = require('crypto');

const COOKIE = 'pi_admin';
const MAX_AGE = 60 * 60 * 12; // 12 horas

function envs() {
  const email = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const password = process.env.ADMIN_PASSWORD || '';
  const secret = process.env.ADMIN_SECRET || '';
  if (!email || !password || secret.length < 16) return null;
  return { email, password, secret };
}

// Compara sem vazar tempo: compara os hashes SHA-256 em tempo constante.
function igualSeguro(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function assinar(secret, exp) {
  return crypto.createHmac('sha256', secret).update(String(exp)).digest('hex');
}

function sessaoValida(req, secret) {
  const bruto = (req.headers.cookie || '')
    .split(';').map(p => p.trim()).find(p => p.startsWith(COOKIE + '='));
  if (!bruto) return false;
  const valor = decodeURIComponent(bruto.slice(COOKIE.length + 1));
  const [exp, assinatura] = valor.split('.');
  if (!exp || !assinatura || Number(exp) < Date.now()) return false;
  return igualSeguro(assinatura, assinar(secret, exp));
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const cfg = envs();

  if (req.method === 'GET') {
    return res.status(200).json({ admin: !!cfg && sessaoValida(req, cfg.secret) });
  }

  if (req.method === 'DELETE') {
    res.setHeader('Set-Cookie',
      `${COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`);
    return res.status(200).json({ ok: true });
  }

  if (req.method !== 'POST') return res.status(405).json({ ok: false });
  if (!cfg) return res.status(503).json({ ok: false, erro: 'nao-configurado' });

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = {}; } }
  const email = String((body && body.email) || '').trim().toLowerCase();
  const password = String((body && body.password) || '');

  const emailOk = igualSeguro(email, cfg.email);
  const senhaOk = igualSeguro(password, cfg.password);
  if (!emailOk || !senhaOk) {
    await new Promise(r => setTimeout(r, 600)); // freia tentativa em massa
    return res.status(401).json({ ok: false });
  }

  const exp = Date.now() + MAX_AGE * 1000;
  const valor = `${exp}.${assinar(cfg.secret, exp)}`;
  res.setHeader('Set-Cookie',
    `${COOKIE}=${encodeURIComponent(valor)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${MAX_AGE}`);
  return res.status(200).json({ ok: true });
};
