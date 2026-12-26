// Helpers da autenticação de produção (webhook Cakto + login-check).
// Arquivo com "_" não vira rota na Vercel. Segredos só via env:
//   SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, CAKTO_WEBHOOK_SECRET,
//   AUTH_ENFORCED (flag: "true" liga a exigência de compra no login)

const crypto = require('crypto');

const authEnforced = () => String(process.env.AUTH_ENFORCED || '').toLowerCase() === 'true';

function json(res, status, dados) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(dados));
}

async function lerBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string' && req.body) { try { return JSON.parse(req.body); } catch { return {}; } }
  const partes = [];
  for await (const p of req) partes.push(p);
  const texto = Buffer.concat(partes).toString('utf8');
  if (!texto) return {};
  try { return JSON.parse(texto); } catch { return {}; }
}

const emailValido = e => typeof e === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 254;
const normalizarEmail = e => String(e || '').trim().toLowerCase();

/* Supabase REST com service role (ignora RLS; nunca vai pro navegador). */
async function sb(path, { method = 'GET', body, headers = {} } = {}) {
  const base = String(process.env.SUPABASE_URL || '').replace(/\/$/, '');
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY || '';
  if (!base || !key) throw new Error('Supabase não configurado (SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY)');
  const r = await fetch(base + '/rest/v1/' + path, {
    method,
    headers: {
      apikey: key,
      Authorization: 'Bearer ' + key,
      'Content-Type': 'application/json',
      ...headers,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const texto = await r.text();
  let dados = null;
  try { dados = texto ? JSON.parse(texto) : null; } catch { dados = texto; }
  if (!r.ok) throw new Error('Supabase ' + r.status + ': ' + texto.slice(0, 300));
  return dados;
}

/* Rate limit básico em memória da instância (corta adivinhação em massa). */
const janelas = new Map();
function rateLimit(chave, limite, janelaMs) {
  const agora = Date.now();
  const lista = (janelas.get(chave) || []).filter(t => agora - t < janelaMs);
  lista.push(agora);
  janelas.set(chave, lista);
  if (janelas.size > 5000) {
    for (const [k, v] of janelas) if (!v.some(t => agora - t < janelaMs)) janelas.delete(k);
  }
  return lista.length <= limite;
}
function ipDe(req) {
  const xff = req.headers && req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  return (req.socket && req.socket.remoteAddress) || 'desconhecido';
}

function segredoConfere(req, body) {
  const esperado = process.env.CAKTO_WEBHOOK_SECRET || '';
  if (!esperado) return false; // sem segredo configurado, recusa tudo
  const h = req.headers || {};
  const candidatos = [
    h['x-cakto-secret'], h['x-webhook-secret'], h['x-secret'],
    String(h.authorization || '').replace(/^Bearer\s+/i, ''),
    body && (body.secret || body.key || body.chave || body.chave_secreta),
    body && body.data && (body.data.secret || body.data.key),
  ].filter(Boolean).map(String);
  return candidatos.some(c => {
    const a = Buffer.from(c), b = Buffer.from(esperado);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  });
}

const pegar = (obj, caminhos) => {
  for (const caminho of caminhos) {
    let v = obj;
    for (const parte of caminho.split('.')) v = v && typeof v === 'object' ? v[parte] : undefined;
    if (v !== undefined && v !== null && v !== '') return v;
  }
  return undefined;
};

const semAcento = s => String(s || '').toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '');

/* Produto Cakto -> chave de acesso do app.
   Env CAKTO_PRODUCT_MAP (JSON id-ou-trecho-do-nome -> chave) tem prioridade.
   Fallback pelo nome cobre os produtos atuais; upgrade R$17 é oferta do
   Premium ("Pacote Completo") e libera Premium. */
function produtoKey(id, nome) {
  let mapa = {};
  try { mapa = JSON.parse(process.env.CAKTO_PRODUCT_MAP || '{}'); } catch { mapa = {}; }
  const nomeNorm = semAcento(nome);
  for (const [chave, valor] of Object.entries(mapa)) {
    if (String(id || '') === chave || nomeNorm.includes(semAcento(chave))) return valor;
  }
  if (nomeNorm.includes('ferias sem tela') || nomeNorm.includes('plano ferias')) return 'ferias';
  if (nomeNorm.includes('+200') || nomeNorm.includes('200 brinquedos')) return 'pacote200';
  if (nomeNorm.includes('premium') || nomeNorm.includes('pacote completo')) return 'premium';
  if (nomeNorm.includes('basico')) return 'basico';
  return null;
}

/* Todos os produtos do pedido: principal + order bumps/itens, pra compra
   Premium+bump liberar os dois de uma vez, sem e-mail separado do bump. */
function produtosDoPedido(body) {
  const achados = new Map();
  const considerar = (id, nome) => {
    const key = produtoKey(id, nome);
    if (key) achados.set(key, true);
  };
  considerar(
    pegar(body, ['data.product.id', 'product.id', 'data.product_id', 'product_id', 'data.offer.product_id']),
    pegar(body, ['data.product.name', 'product.name', 'data.product_name', 'product_name', 'data.offer.name', 'offer.name'])
  );
  const listas = [
    pegar(body, ['data.items']), pegar(body, ['items']),
    pegar(body, ['data.order_bumps']), pegar(body, ['order_bumps']),
    pegar(body, ['data.orderBumps']), pegar(body, ['data.products']), pegar(body, ['products']),
    pegar(body, ['data.checkout.items']), pegar(body, ['data.order.items']),
  ].filter(Array.isArray);
  for (const lista of listas) {
    for (const item of lista) {
      if (!item || typeof item !== 'object') continue;
      considerar(
        pegar(item, ['product.id', 'product_id', 'id', 'offer.product_id']),
        pegar(item, ['product.name', 'product_name', 'name', 'offer.name', 'title'])
      );
    }
  }
  return [...achados.keys()];
}

async function gravarAcesso(email, produto, status, fonte) {
  await sb('accesses?on_conflict=email,product_key', {
    method: 'POST',
    body: { email, product_key: produto, status, source: fonte, updated_at: new Date().toISOString() },
    headers: { Prefer: 'resolution=merge-duplicates,return=minimal' },
  });
}

async function produtosDoEmail(email) {
  const linhas = await sb(
    `accesses?select=product_key&email=eq.${encodeURIComponent(email)}&status=eq.active`
  );
  return [...new Set((linhas || []).map(l => l.product_key))];
}

module.exports = {
  authEnforced, json, lerBody, emailValido, normalizarEmail, sb,
  rateLimit, ipDe, segredoConfere, pegar, produtoKey, produtosDoPedido,
  gravarAcesso, produtosDoEmail,
};
