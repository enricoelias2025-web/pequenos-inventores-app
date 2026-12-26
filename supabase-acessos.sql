-- Tabela de acessos do app Pequenos Inventores.
-- Rodar uma vez no Supabase: projeto -> SQL Editor -> colar -> Run.
-- Quem escreve/lê é só o servidor do app (service role); o navegador
-- nunca acessa esta tabela direto, por isso RLS ligada sem políticas.

create table if not exists public.accesses (
  email       text not null,
  product_key text not null check (product_key in ('basico','premium','ferias','pacote200')),
  status      text not null default 'active' check (status in ('active','inactive')),
  source      text,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  primary key (email, product_key)
);

create index if not exists accesses_email_idx on public.accesses (email);

alter table public.accesses enable row level security;
-- Sem políticas públicas de propósito: anon/authenticated não leem nada.
-- A service role key (só nas envs da Vercel) ignora RLS e faz o trabalho.
