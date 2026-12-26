# Autenticação de produção — como ligar (sem pressa, depois do lançamento)

Hoje o app está com a flag **desligada**: login aceita o e-mail digitado e o
link de entrega do e-mail destrava Premium/bump/+200. Nada muda no lançamento.

Quando ligar, passa a ser: a Cakto avisa o app a cada compra (webhook), o app
grava "esse e-mail comprou isso" numa tabelinha no Supabase, e o login só
aceita e-mail que comprou — já entrando com tudo que pagou destravado
(inclusive o order bump, sem depender de e-mail separado).

## Passo a passo (Enrico, guiado)

1. **Criar o banco (Supabase, grátis)**
   - supabase.com → New project (nome: pequenos-inventores, região São Paulo se tiver)
   - Menu **SQL Editor** → colar o conteúdo de `supabase-acessos.sql` → **Run**
   - Menu **Project Settings → API**: copiar a **Project URL** e a chave
     **service_role** (a secreta, não a anon)

2. **Colocar as chaves na Vercel** (projeto pequenos-inventores-app →
   Settings → Environment Variables). Nunca colar chave no chat nem no código:
   - `SUPABASE_URL` = Project URL
   - `SUPABASE_SERVICE_ROLE_KEY` = chave service_role
   - `CAKTO_WEBHOOK_SECRET` = uma senha longa inventada por você
     (ex.: 30+ caracteres misturados; guarde no gerenciador de senhas)
   - **NÃO** criar `AUTH_ENFORCED` ainda

3. **Cadastrar o webhook na Cakto**
   - Integrações → Webhooks → Criar Novo Webhook
   - URL: `https://pequenos-inventores-app.vercel.app/api/cakto-webhook`
   - Produtos: Kit Básico, Kit Premium, Plano Férias Sem Tela, Pacote +200
   - Eventos: compra aprovada e reembolso/chargeback
   - Chave secreta: a mesma senha do passo 2

4. **Testar antes de ligar a flag**
   - Fazer uma compra-teste (Premium + bump) e conferir no Supabase
     (Table Editor → accesses) se apareceram 2 linhas: premium + ferias,
     com o e-mail da compra e status active
   - Compradoras de antes do webhook não estão na tabela: se já tiver
     vendido, cadastrar os e-mails manualmente na tabela (email, product_key,
     status active) ou esperar — quem entra pelo link do e-mail continua
     entrando mesmo com a flag ligada se o servidor falhar, mas login digitado
     sem linha na tabela é recusado

5. **Ligar a flag**
   - Vercel → Environment Variables → `AUTH_ENFORCED` = `true` → Redeploy
   - Testar: e-mail que comprou entra com tudo destravado; e-mail qualquer
     (ex.: blabla@gmail.com) é recusado com mensagem clara
   - Pra desligar em emergência: apagar a env (ou pôr `false`) e redeploy —
     volta o comportamento atual na hora

## O que cada arquivo faz

- `api/cakto-webhook.js` — recebe compra/reembolso da Cakto, valida a chave
  secreta, grava/remove acesso (idempotente; pedido com bump grava os dois)
- `api/login-check.js` — responde se a flag está ligada e quais produtos o
  e-mail tem; rate limit contra adivinhação de e-mails
- `api/_auth-lib.js` — helpers compartilhados (Supabase, segredo, mapa de produtos)
- `supabase-acessos.sql` — cria a tabela `accesses` (RLS ligada, sem acesso público)
- `index.html` — login consulta o servidor só quando a flag está ligada;
  servidor fora do ar + link do e-mail = entra do mesmo jeito
