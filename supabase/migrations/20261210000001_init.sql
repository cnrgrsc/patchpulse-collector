-- =====================================================================
-- PatchPulse — initial schema
-- Tables, RLS policies, RPC functions and category seed data.
-- =====================================================================

-- ---------------------------------------------------------------------
-- Enums
-- ---------------------------------------------------------------------
create type public.item_type as enum ('vuln', 'patch', 'release', 'ai', 'breach', 'eol', 'news');

-- Ascending order matters: comparisons like severity >= 'high' rely on it.
create type public.severity_level as enum ('none', 'low', 'medium', 'high', 'critical');

-- ---------------------------------------------------------------------
-- Categories (hierarchical, bilingual, with matching rules for the collector)
-- ---------------------------------------------------------------------
create table public.categories (
  id          bigint generated always as identity primary key,
  slug        text not null unique check (slug ~ '^[a-z0-9-]+$'),
  parent_id   bigint references public.categories (id) on delete cascade,
  name_tr     text not null,
  name_en     text not null,
  icon        text,
  sort_order  int not null default 0,
  is_active   boolean not null default true,
  -- {"keywords": [...regex...], "ecosystems": [...], "packages": [...], "cpe": ["vendor:product"], "repos": ["owner/name"]}
  match_rules jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now()
);
create index categories_parent_idx on public.categories (parent_id);

-- ---------------------------------------------------------------------
-- Sources (collector state)
-- ---------------------------------------------------------------------
create table public.sources (
  id           text primary key,
  name         text not null,
  kind         text not null,
  is_active    boolean not null default true,
  last_cursor  text,
  last_run_at  timestamptz,
  last_status  text,
  last_error   text,
  last_count   int
);

-- ---------------------------------------------------------------------
-- Items (vulnerabilities, patches, releases, AI news, breaches, ...)
-- ---------------------------------------------------------------------
create table public.items (
  id               bigint generated always as identity primary key,
  type             public.item_type not null,
  severity         public.severity_level not null default 'none',
  cvss             numeric(3, 1),
  is_kev           boolean not null default false,

  title_en         text not null,
  title_tr         text,
  summary_en       text,
  summary_tr       text,
  detail_en        text,
  detail_tr        text,
  raw_description  text,

  url              text,
  published_at     timestamptz,
  identifiers      text[] not null default '{}',   -- CVE-..., GHSA-...
  affected         jsonb not null default '[]'::jsonb,  -- [{ecosystem, package, vulnerable, patched}]
  refs             jsonb not null default '[]'::jsonb,  -- ["https://..."]

  ai_status        text not null default 'pending' check (ai_status in ('pending', 'done', 'failed', 'skipped')),
  ai_attempts      int not null default 0,
  ai_provider      text,
  notified_at      timestamptz,

  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now(),
  sort_at          timestamptz generated always as (coalesce(published_at, created_at)) stored,
  search           tsvector generated always as (
                     to_tsvector('simple',
                       coalesce(title_en, '') || ' ' || coalesce(title_tr, '') || ' ' ||
                       coalesce(summary_en, '') || ' ' || coalesce(summary_tr, ''))
                   ) stored
);
create index items_sort_idx        on public.items (sort_at desc);
create index items_type_sort_idx   on public.items (type, sort_at desc);
create index items_identifiers_idx on public.items using gin (identifiers);
create index items_search_idx      on public.items using gin (search);
create index items_ai_pending_idx  on public.items (created_at) where ai_status = 'pending';
create index items_notify_idx      on public.items (created_at) where notified_at is null;
create index items_url_idx         on public.items (url);

-- Raw source payloads live separately so feed queries stay light; purged after 60 days.
create table public.item_raw (
  item_id    bigint not null references public.items (id) on delete cascade,
  source_id  text not null,
  raw        jsonb not null,
  created_at timestamptz not null default now(),
  primary key (item_id, source_id)
);

create table public.item_categories (
  item_id     bigint not null references public.items (id) on delete cascade,
  category_id bigint not null references public.categories (id) on delete cascade,
  primary key (item_id, category_id)
);
create index item_categories_category_idx on public.item_categories (category_id, item_id);

create table public.item_sources (
  item_id     bigint not null references public.items (id) on delete cascade,
  source_id   text not null references public.sources (id) on delete cascade,
  external_id text not null,
  url         text,
  created_at  timestamptz not null default now(),
  primary key (source_id, external_id)
);
create index item_sources_item_idx on public.item_sources (item_id);

-- ---------------------------------------------------------------------
-- AI cache
-- ---------------------------------------------------------------------
create table public.ai_cache (
  content_hash text primary key,
  provider     text,
  result       jsonb not null,
  created_at   timestamptz not null default now()
);

-- ---------------------------------------------------------------------
-- Users
-- ---------------------------------------------------------------------
create table public.profiles (
  id            uuid primary key references auth.users (id) on delete cascade,
  display_name  text,
  avatar_url    text,
  locale        text not null default 'en' check (locale in ('tr', 'en')),
  theme         text not null default 'system' check (theme in ('system', 'light', 'dark')),
  push_enabled  boolean not null default true,
  onboarded     boolean not null default false,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now()
);

create table public.subscriptions (
  user_id      uuid not null references auth.users (id) on delete cascade,
  category_id  bigint not null references public.categories (id) on delete cascade,
  types        public.item_type[] not null default array['vuln', 'patch', 'release', 'ai', 'breach', 'eol', 'news']::public.item_type[],
  min_severity public.severity_level not null default 'high',
  push_enabled boolean not null default true,
  created_at   timestamptz not null default now(),
  primary key (user_id, category_id)
);

create table public.bookmarks (
  user_id    uuid not null references auth.users (id) on delete cascade,
  item_id    bigint not null references public.items (id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (user_id, item_id)
);
create index bookmarks_item_idx on public.bookmarks (item_id);

-- ---------------------------------------------------------------------
-- Row Level Security
-- ---------------------------------------------------------------------
alter table public.categories      enable row level security;
alter table public.sources         enable row level security;
alter table public.items           enable row level security;
alter table public.item_raw        enable row level security;
alter table public.item_categories enable row level security;
alter table public.item_sources    enable row level security;
alter table public.ai_cache        enable row level security;
alter table public.profiles        enable row level security;
alter table public.subscriptions   enable row level security;
alter table public.bookmarks       enable row level security;

-- Public content: readable by everyone, written only by the collector (service role bypasses RLS).
create policy "categories are public"      on public.categories      for select to anon, authenticated using (is_active);
create policy "items are public"           on public.items           for select to anon, authenticated using (true);
create policy "item categories are public" on public.item_categories for select to anon, authenticated using (true);
create policy "item sources are public"    on public.item_sources    for select to anon, authenticated using (true);
-- sources, item_raw, ai_cache: no policies => service role only.

-- Own rows only.
create policy "own profile: select" on public.profiles for select to authenticated using ((select auth.uid()) = id);
create policy "own profile: update" on public.profiles for update to authenticated
  using ((select auth.uid()) = id) with check ((select auth.uid()) = id);

create policy "own subscriptions: all" on public.subscriptions for all to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);

create policy "own bookmarks: all" on public.bookmarks for all to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);

-- ---------------------------------------------------------------------
-- Triggers
-- ---------------------------------------------------------------------
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, display_name, avatar_url)
  values (
    new.id,
    coalesce(new.raw_user_meta_data ->> 'full_name', new.raw_user_meta_data ->> 'name'),
    new.raw_user_meta_data ->> 'avatar_url'
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

create or replace function public.touch_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

create trigger profiles_touch before update on public.profiles
  for each row execute function public.touch_updated_at();

-- ---------------------------------------------------------------------
-- App RPCs
-- ---------------------------------------------------------------------

-- Feed with optional category filter (descendants included), type, severity, search and cursor.
create or replace function public.feed(
  p_category_ids bigint[] default null,
  p_types        public.item_type[] default null,
  p_min_severity public.severity_level default null,
  p_query        text default null,
  p_before       timestamptz default null,
  p_limit        int default 30
)
returns setof public.items
language sql
stable
security invoker
set search_path = ''
as $$
  with recursive cats as (
    select c.id from public.categories c
    where p_category_ids is not null and c.id = any (p_category_ids)
    union
    select c.id from public.categories c join cats on c.parent_id = cats.id
  )
  select i.*
  from public.items i
  where (p_category_ids is null
         or exists (select 1 from public.item_categories ic
                    where ic.item_id = i.id and ic.category_id in (select id from cats)))
    and (p_types is null or i.type = any (p_types))
    and (p_min_severity is null or i.type <> 'vuln' or i.severity >= p_min_severity)
    and (p_query is null or p_query = ''
         or i.search @@ websearch_to_tsquery('simple', p_query)
         or i.identifiers @> array[upper(trim(p_query))])
    and (p_before is null or i.sort_at < p_before)
  order by i.sort_at desc, i.id desc
  limit least(greatest(p_limit, 1), 100);
$$;

-- Lets a signed-in user delete their own account (App Store requirement).
create or replace function public.delete_account()
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is null then
    raise exception 'not authenticated';
  end if;
  delete from auth.users where id = auth.uid();
end;
$$;

-- ---------------------------------------------------------------------
-- Collector RPCs (service role only)
-- ---------------------------------------------------------------------

-- Insert or merge a batch of items. Items sharing an identifier (CVE/GHSA) are merged.
create or replace function public.ingest_items(p_items jsonb)
returns table (item_id bigint, is_new boolean)
language plpgsql
security definer
set search_path = ''
as $$
declare
  r     jsonb;
  v_id  bigint;
  v_new boolean;
  v_ids text[];
begin
  for r in select * from jsonb_array_elements(p_items)
  loop
    v_ids := coalesce(array(select upper(x) from jsonb_array_elements_text(r -> 'identifiers') x), '{}');
    v_id := null;

    select s.item_id into v_id
      from public.item_sources s
     where s.source_id = r ->> 'source_id' and s.external_id = r ->> 'external_id';

    if v_id is null and cardinality(v_ids) > 0 then
      select i.id into v_id from public.items i where i.identifiers && v_ids order by i.id limit 1;
    end if;

    if v_id is null and cardinality(v_ids) = 0 and r ->> 'url' is not null then
      select i.id into v_id from public.items i where i.url = r ->> 'url' order by i.id limit 1;
    end if;

    v_new := v_id is null;

    if v_new then
      insert into public.items (type, severity, cvss, is_kev, title_en, raw_description, url,
                                published_at, identifiers, affected, refs)
      values (
        (r ->> 'type')::public.item_type,
        coalesce((r ->> 'severity')::public.severity_level, 'none'),
        (r ->> 'cvss')::numeric,
        coalesce((r ->> 'is_kev')::boolean, false),
        left(r ->> 'title', 500),
        left(r ->> 'description', 8000),
        r ->> 'url',
        (r ->> 'published_at')::timestamptz,
        v_ids,
        coalesce(r -> 'affected', '[]'::jsonb),
        coalesce(r -> 'refs', '[]'::jsonb)
      )
      returning id into v_id;
    else
      update public.items i set
        type            = case when i.type = 'news' then (r ->> 'type')::public.item_type else i.type end,
        identifiers     = array(select distinct unnest(i.identifiers || v_ids)),
        severity        = greatest(i.severity, coalesce((r ->> 'severity')::public.severity_level, 'none')),
        cvss            = greatest(i.cvss, (r ->> 'cvss')::numeric),
        is_kev          = i.is_kev or coalesce((r ->> 'is_kev')::boolean, false),
        affected        = case when jsonb_array_length(coalesce(r -> 'affected', '[]'::jsonb)) > jsonb_array_length(i.affected)
                               then r -> 'affected' else i.affected end,
        refs            = case when jsonb_array_length(coalesce(r -> 'refs', '[]'::jsonb)) > jsonb_array_length(i.refs)
                               then r -> 'refs' else i.refs end,
        raw_description = coalesce(i.raw_description, left(r ->> 'description', 8000)),
        url             = coalesce(i.url, r ->> 'url'),
        published_at    = least(i.published_at, (r ->> 'published_at')::timestamptz),
        updated_at      = now()
      where i.id = v_id;
    end if;

    insert into public.item_sources (item_id, source_id, external_id, url)
    values (v_id, r ->> 'source_id', r ->> 'external_id', r ->> 'url')
    on conflict do nothing;

    if r -> 'raw' is not null and jsonb_typeof(r -> 'raw') = 'object' then
      insert into public.item_raw (item_id, source_id, raw)
      values (v_id, r ->> 'source_id', r -> 'raw')
      on conflict (item_id, source_id) do update set raw = excluded.raw, created_at = now();
    end if;

    insert into public.item_categories (item_id, category_id)
    select v_id, c.id
      from public.categories c
     where c.slug in (select jsonb_array_elements_text(coalesce(r -> 'category_slugs', '[]'::jsonb)))
    on conflict do nothing;

    item_id := v_id;
    is_new := v_new;
    return next;
  end loop;
end;
$$;

-- Apply AI output: [{id, title_en, title_tr, summary_en, summary_tr, detail_en, detail_tr, type?, severity?, category_slugs?, provider?}]
create or replace function public.apply_enrichment(p_items jsonb)
returns int
language plpgsql
security definer
set search_path = ''
as $$
declare
  r jsonb;
  n int := 0;
begin
  for r in select * from jsonb_array_elements(p_items)
  loop
    update public.items i set
      title_en    = coalesce(nullif(r ->> 'title_en', ''), i.title_en),
      title_tr    = nullif(r ->> 'title_tr', ''),
      summary_en  = nullif(r ->> 'summary_en', ''),
      summary_tr  = nullif(r ->> 'summary_tr', ''),
      detail_en   = nullif(r ->> 'detail_en', ''),
      detail_tr   = nullif(r ->> 'detail_tr', ''),
      type        = case when i.type = 'news' and r ? 'type'
                         then coalesce((r ->> 'type')::public.item_type, i.type) else i.type end,
      severity    = case when i.severity = 'none' and r ? 'severity'
                         then coalesce((r ->> 'severity')::public.severity_level, i.severity) else i.severity end,
      ai_status   = 'done',
      ai_provider = r ->> 'provider',
      updated_at  = now()
    where i.id = (r ->> 'id')::bigint;

    insert into public.item_categories (item_id, category_id)
    select (r ->> 'id')::bigint, c.id
      from public.categories c
     where c.slug in (select jsonb_array_elements_text(coalesce(r -> 'category_slugs', '[]'::jsonb)))
    on conflict do nothing;

    n := n + 1;
  end loop;
  return n;
end;
$$;

-- Count a failed AI attempt; give up after 3.
create or replace function public.bump_ai_attempts(p_ids bigint[])
returns void
language sql
security definer
set search_path = ''
as $$
  update public.items
     set ai_attempts = ai_attempts + 1,
         ai_status   = case when ai_attempts + 1 >= 3 then 'failed' else ai_status end
   where id = any (p_ids);
$$;

-- Items waiting for a push notification, with category slugs including ancestors.
create or replace function public.items_to_notify(p_limit int default 30)
returns table (
  id bigint, type public.item_type, severity public.severity_level, is_kev boolean,
  title_en text, title_tr text, summary_en text, summary_tr text, category_slugs text[]
)
language sql
stable
security definer
set search_path = ''
as $$
  with recursive pending as (
    select i.*
      from public.items i
     where i.notified_at is null
       -- wait for AI copy, but never block notifications for more than 2 hours
       and (i.ai_status <> 'pending' or i.created_at < now() - interval '2 hours')
       and i.sort_at > now() - interval '3 days'
     order by i.created_at
     limit p_limit
  ),
  cat_tree as (
    select ic.item_id, c.id, c.slug, c.parent_id
      from public.item_categories ic
      join public.categories c on c.id = ic.category_id
     where ic.item_id in (select id from pending)
    union
    select t.item_id, p.id, p.slug, p.parent_id
      from cat_tree t
      join public.categories p on p.id = t.parent_id
  )
  select p.id, p.type, p.severity, p.is_kev, p.title_en, p.title_tr, p.summary_en, p.summary_tr,
         coalesce((select array_agg(distinct t.slug) from cat_tree t where t.item_id = p.id), '{}')
    from pending p;
$$;

create or replace function public.mark_notified(p_ids bigint[])
returns void
language sql
security definer
set search_path = ''
as $$
  update public.items set notified_at = now() where id = any (p_ids);
$$;

-- Housekeeping: drop raw payloads and AI cache older than 60 days.
create or replace function public.purge_old_data()
returns void
language sql
security definer
set search_path = ''
as $$
  delete from public.item_raw where created_at < now() - interval '60 days';
  delete from public.ai_cache where created_at < now() - interval '60 days';
$$;

-- ---------------------------------------------------------------------
-- Function privileges
-- ---------------------------------------------------------------------
revoke execute on function public.ingest_items(jsonb)        from public, anon, authenticated;
revoke execute on function public.apply_enrichment(jsonb)    from public, anon, authenticated;
revoke execute on function public.bump_ai_attempts(bigint[]) from public, anon, authenticated;
revoke execute on function public.items_to_notify(int)       from public, anon, authenticated;
revoke execute on function public.mark_notified(bigint[])    from public, anon, authenticated;
revoke execute on function public.purge_old_data()           from public, anon, authenticated;
grant  execute on function public.ingest_items(jsonb)        to service_role;
grant  execute on function public.apply_enrichment(jsonb)    to service_role;
grant  execute on function public.bump_ai_attempts(bigint[]) to service_role;
grant  execute on function public.items_to_notify(int)       to service_role;
grant  execute on function public.mark_notified(bigint[])    to service_role;
grant  execute on function public.purge_old_data()           to service_role;

revoke execute on function public.delete_account() from public, anon;
grant  execute on function public.delete_account() to authenticated;

revoke execute on function public.handle_new_user() from public, anon, authenticated;
