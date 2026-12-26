// POST /api/cakto-webhook — a Cakto avisa cada compra/reembolso e o app
// grava o acesso por e-mail no Supabase. É isso que faz o login aceitar só
// quem comprou e o order bump destravar sozinho, sem e-mail separado.
//
// Configurar na Cakto: Integrações -> Webhooks -> Criar
//   URL: https://pequenos-inventores-app.vercel.app/api/cakto-webhook
//   Produtos: Básico, Premium, Plano Férias, Pacote +200
//   Eventos: compra aprovada + reembolso/chargeback
//   Chave secreta: a mesma da env CAKTO_WEBHOOK_SECRET na Vercel
// Sem a env do segredo, recusa tudo (fail closed). Idempotente: o mesmo
// aviso 2x não duplica (unique email+produto, upsert).
const { json, lerBody, segredoConfere, chavesDiagnostico, pegar, coletarProdutos,
        gravarAcesso, normalizarEmail, emailValido } = require('./_auth-lib');

module.exports = async (req, res) => {
  if (req.method !== 'POST') return json(res, 405, { ok: false });

  const body = await lerBody(req);
  if (!segredoConfere(req, body)) {
    // Sem segredo válido NÃO aceita. Loga só os nomes das chaves (nunca
    // valores) pra diagnosticar onde a Cakto coloca a chave secreta.
    console.warn('cakto-webhook: chave secreta não confere', JSON.stringify(chavesDiagnostico(req, body)));
    return json(res, 401, { ok: false, erro: 'Chave secreta inválida' });
  }

  try {
    const evento = String(pegar(body, ['event', 'type', 'evento', 'data.event']) || '').toLowerCase();
    const email = normalizarEmail(pegar(body, [
      'data.customer.email', 'customer.email', 'data.buyer.email', 'buyer.email',
      'data.email', 'email', 'data.cliente.email', 'cliente.email',
    ]));
    const aprovou = ['purchase_approved', 'approved', 'paid', 'venda_aprovada', 'compra_aprovada']
      .some(e => evento.includes(e));
    const removeu = ['refund', 'chargeback', 'reembolso', 'estorno', 'purchase_canceled', 'subscription_canceled']
      .some(e => evento.includes(e));

    if (!aprovou && !removeu) {
      return json(res, 200, { ok: true, ignorado: 'evento ' + (evento || '(sem nome)') });
    }
    if (!emailValido(email)) {
      console.warn('cakto-webhook: evento sem e-mail válido', evento);
      return json(res, 200, { ok: true, ignorado: 'sem e-mail do comprador' });
    }
    const { produtos, naoMapeados } = coletarProdutos(body);
    if (naoMapeados.length) {
      // Só o nome da oferta/produto (sem e-mail/segredo): é o que falta
      // pra corrigir o mapa quando a Cakto manda nome novo de oferta.
      console.warn('cakto-webhook: produto não mapeado:', JSON.stringify(naoMapeados));
    }
    if (!produtos.length) {
      return json(res, 200, { ok: true, ignorado: 'produto não mapeado', naoMapeados });
    }

    const status = aprovou ? 'active' : 'inactive';
    for (const produto of produtos) {
      await gravarAcesso(email, produto, status, 'cakto:' + evento);
    }
    return json(res, 200, { ok: true, email, produtos, status,
      ...(naoMapeados.length ? { ignorado: 'produto não mapeado', naoMapeados } : {}) });
  } catch (e) {
    console.error('cakto-webhook:', e.message);
    // 500 faz a Cakto tentar de novo — bom se foi falha temporária.
    return json(res, 500, { ok: false, erro: 'Falha ao processar' });
  }
};
