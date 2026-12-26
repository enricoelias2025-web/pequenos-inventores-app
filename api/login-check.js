// /api/login-check — ponte entre a tela de login e a tabela de acessos.
//   GET  -> { ok:true, enforced }  (o front descobre se a flag está ligada)
//   POST { email } -> { ok, enforced, produtos:[...] }
// Com AUTH_ENFORCED desligada (padrão), responde ok sem consultar o banco:
// o fluxo atual (link de entrega destrava) segue intacto pro lançamento.
// Com a flag ligada, só entra e-mail com compra ativa; banco fora do ar
// responde 503 motivo 'indisponivel' pro front mostrar o caminho do link
// do e-mail em vez de travar a compradora sem explicação.
const { authEnforced, json, lerBody, emailValido, normalizarEmail,
        produtosDoEmail, rateLimit, ipDe } = require('./_auth-lib');

module.exports = async (req, res) => {
  if (req.method === 'GET') return json(res, 200, { ok: true, enforced: authEnforced() });
  if (req.method !== 'POST') return json(res, 405, { ok: false });

  if (!authEnforced()) return json(res, 200, { ok: true, enforced: false, produtos: [] });

  if (!rateLimit('login-ip:' + ipDe(req), 15, 10 * 60 * 1000)) {
    return json(res, 429, { ok: false, enforced: true, motivo: 'muitas_tentativas',
      erro: 'Muitas tentativas. Espera uns minutinhos e tenta de novo.' });
  }

  try {
    const body = await lerBody(req);
    const email = normalizarEmail(body.email);
    if (!emailValido(email)) {
      return json(res, 400, { ok: false, enforced: true, motivo: 'email_invalido',
        erro: 'Digite o mesmo e-mail que você usou na compra pra entrar.' });
    }
    if (!rateLimit('login-email:' + email, 8, 10 * 60 * 1000)) {
      return json(res, 429, { ok: false, enforced: true, motivo: 'muitas_tentativas',
        erro: 'Muitas tentativas com esse e-mail. Espera uns minutinhos.' });
    }
    const produtos = await produtosDoEmail(email);
    if (!produtos.length) {
      return json(res, 200, { ok: false, enforced: true, motivo: 'sem_acesso', produtos: [],
        erro: 'Não achamos uma compra com esse e-mail. Confira se é o mesmo e-mail do pagamento (olhe também a caixa de spam) ou fale com o suporte: liviagourmet40@gmail.com' });
    }
    return json(res, 200, { ok: true, enforced: true, email, produtos });
  } catch (e) {
    console.error('login-check:', e.message);
    return json(res, 503, { ok: false, enforced: true, motivo: 'indisponivel',
      erro: 'Estamos com uma instabilidade pra confirmar seu acesso. Tente de novo em instantes — ou entre pelo link de acesso que chegou no seu e-mail de compra.' });
  }
};
