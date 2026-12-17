-- =====================================================================
-- 1. "Now actively exploited" alerts
--    A CVE first seen from NVD and added to CISA KEV later only had is_kev
--    flipped: it was already notified and its date was old, so the most
--    important alert never went out. items.kev_at records when an item became
--    KEV; the flip clears notified_at, and items_to_notify accepts it.
-- 2. Stable feed paging: (sort_at, id) keyset. KEV entries share a date-only
--    timestamp, so "sort_at < before" skipped items at page boundaries.
-- 3. AI queue: items_to_enrich() returns the most useful items first, and
--    items older than 14 days are no longer queued (marked 'skipped').
-- 4. Search also matches inside titles ("log4" finds Log4j).
-- 5. New "Tech News" topic.
-- 6. items.hidden: the AI marks off-topic posts (a blog's bird photos) as
--    not relevant; they stay stored but leave the feed and notifications.
-- =====================================================================

alter table public.items add column if not exists kev_at timestamptz;
update public.items set kev_at = created_at where is_kev and kev_at is null;

alter table public.items add column if not exists hidden boolean not null default false;

-- apply_enrichment: as in init, plus "relevant": false hides the item.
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
      -- KEV items are always relevant, whatever the model says.
      hidden      = coalesce((r -> 'relevant') = 'false'::jsonb, false) and not i.is_kev,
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

revoke execute on function public.apply_enrichment(jsonb) from public, anon, authenticated;
grant  execute on function public.apply_enrichment(jsonb) to service_role;

-- GitHub tag feeds let through CI tags ("PyTorch ciflow/xpu/209843"), nightly builds
-- ("llama.cpp b13403") and dated snapshots; the collector now requires a version number.
-- Hide what already came in (reversible: set hidden = false to bring them back).
update public.items i set hidden = true
 where i.type = 'release'
   and i.title_en !~ '[0-9]+\.[0-9]+'
   and exists (select 1 from public.item_sources s where s.item_id = i.id and s.source_id like 'feed:gh:%');

-- ---------------------------------------------------------------------
-- ingest_items: as in 0004, plus kev_at / re-notification on KEV flip
-- ---------------------------------------------------------------------
create or replace function public.ingest_items(p_items jsonb)
returns table (item_id bigint, is_new boolean)
language plpgsql
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare
  r     jsonb;
  v_id  bigint;
  v_new boolean;
  v_ids text[];
  v_img text;
  v_kev boolean;
begin
  for r in select * from jsonb_array_elements(p_items)
  loop
    v_ids := coalesce(array(select upper(x) from jsonb_array_elements_text(r -> 'identifiers') x), '{}');
    v_img := nullif(r ->> 'image_url', '');
    if v_img is not null and v_img !~ '^https://' then
      v_img := null;
    end if;
    v_kev := coalesce((r ->> 'is_kev')::boolean, false);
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
      insert into public.items (type, severity, cvss, is_kev, kev_at, title_en, raw_description, url,
                                published_at, identifiers, affected, refs, image_url)
      values (
        (r ->> 'type')::public.item_type,
        coalesce((r ->> 'severity')::public.severity_level, 'none'),
        (r ->> 'cvss')::numeric,
        v_kev,
        case when v_kev then now() end,
        left(r ->> 'title', 500),
        left(r ->> 'description', 8000),
        r ->> 'url',
        (r ->> 'published_at')::timestamptz,
        v_ids,
        coalesce(r -> 'affected', '[]'::jsonb),
        coalesce(r -> 'refs', '[]'::jsonb),
        v_img
      )
      returning id into v_id;
    else
      update public.items i set
        type            = case when i.type = 'news' then (r ->> 'type')::public.item_type else i.type end,
        identifiers     = array(select distinct unnest(i.identifiers || v_ids)),
        severity        = greatest(i.severity, coalesce((r ->> 'severity')::public.severity_level, 'none')),
        cvss            = greatest(i.cvss, (r ->> 'cvss')::numeric),
        is_kev          = i.is_kev or v_kev,
        kev_at          = case when v_kev and not i.is_kev then now() else i.kev_at end,
        -- Newly actively exploited: alert again, even if the CVE was announced before.
        notified_at     = case when v_kev and not i.is_kev then null else i.notified_at end,
        affected        = case when jsonb_array_length(coalesce(r -> 'affected', '[]'::jsonb)) > jsonb_array_length(i.affected)
                               then r -> 'affected' else i.affected end,
        refs            = case when jsonb_array_length(coalesce(r -> 'refs', '[]'::jsonb)) > jsonb_array_length(i.refs)
                               then r -> 'refs' else i.refs end,
        raw_description = coalesce(i.raw_description, left(r ->> 'description', 8000)),
        url             = coalesce(i.url, r ->> 'url'),
        image_url       = coalesce(i.image_url, v_img),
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

revoke execute on function public.ingest_items(jsonb) from public, anon, authenticated;
grant  execute on function public.ingest_items(jsonb) to service_role;

-- ---------------------------------------------------------------------
-- items_to_notify: recent items, or items that just became KEV
-- ---------------------------------------------------------------------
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
       and not i.hidden
       -- wait for AI copy, but never block notifications for more than 2 hours
       and (i.ai_status <> 'pending' or i.created_at < now() - interval '2 hours')
       and (i.sort_at > now() - interval '3 days' or i.kev_at > now() - interval '3 days')
     order by i.is_kev desc, i.created_at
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

revoke execute on function public.items_to_notify(int) from public, anon, authenticated;
grant  execute on function public.items_to_notify(int) to service_role;

-- ---------------------------------------------------------------------
-- AI queue, most useful first
-- ---------------------------------------------------------------------
create or replace function public.items_to_enrich(p_limit int default 100)
returns table (
  id bigint, type public.item_type, severity public.severity_level, is_kev boolean, title_en text,
  raw_description text, identifiers text[], affected jsonb, sort_at timestamptz
)
language sql
stable
security definer
set search_path = ''
as $$
  select i.id, i.type, i.severity, i.is_kev, i.title_en, i.raw_description, i.identifiers, i.affected, i.sort_at
    from public.items i
   where i.ai_status = 'pending'
     and (i.sort_at > now() - interval '14 days' or i.kev_at > now() - interval '14 days')
   order by
     i.is_kev desc,
     case
       when i.type = 'vuln' and i.severity = 'critical' then 1
       when i.type = 'vuln' and i.severity = 'high'     then 2
       when i.type <> 'vuln'                            then 3  -- news, AI, releases, patches: what most people read
       when i.severity = 'medium'                       then 4
       else 5
     end,
     i.sort_at desc,
     i.id desc
   limit least(greatest(p_limit, 1), 1000);
$$;

revoke execute on function public.items_to_enrich(int) from public, anon, authenticated;
grant  execute on function public.items_to_enrich(int) to service_role;

-- Housekeeping: as before, plus stale AI backlog is skipped instead of waiting forever.
create or replace function public.purge_old_data()
returns void
language sql
security definer
set search_path = ''
as $$
  delete from public.item_raw where created_at < now() - interval '60 days';
  delete from public.ai_cache where created_at < now() - interval '60 days';
  update public.items set ai_status = 'skipped'
   where ai_status = 'pending'
     and sort_at < now() - interval '14 days'
     and (kev_at is null or kev_at < now() - interval '14 days');
$$;

revoke execute on function public.purge_old_data() from public, anon, authenticated;
grant  execute on function public.purge_old_data() to service_role;

-- The initial backfill left thousands of old CVEs queued; they would never be reached.
select public.purge_old_data();

-- ---------------------------------------------------------------------
-- feed(): keyset paging on (sort_at, id) and substring title search.
-- Dropped first: adding a parameter would otherwise create an overload that
-- PostgREST cannot choose between.
-- ---------------------------------------------------------------------
drop function if exists public.feed(bigint[], public.item_type[], public.severity_level, text, timestamptz, int);

create function public.feed(
  p_category_ids bigint[] default null,
  p_types        public.item_type[] default null,
  p_min_severity public.severity_level default null,
  p_query        text default null,
  p_before       timestamptz default null,
  p_limit        int default 30,
  p_before_id    bigint default null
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
  ),
  q as (
    select nullif(trim(p_query), '') as text,
           '%' || replace(replace(replace(trim(coalesce(p_query, '')), '\', '\\'), '%', '\%'), '_', '\_') || '%' as pattern
  )
  select i.*
  from public.items i, q
  where not i.hidden
    and (p_category_ids is null
         or exists (select 1 from public.item_categories ic
                    where ic.item_id = i.id and ic.category_id in (select id from cats)))
    and (p_types is null or i.type = any (p_types))
    and (p_min_severity is null or i.type <> 'vuln' or i.severity >= p_min_severity)
    and (q.text is null
         or i.search @@ websearch_to_tsquery('simple', q.text)
         or i.identifiers @> array[upper(q.text)]
         or i.category_slugs @> array[lower(q.text)]
         or (length(q.text) >= 3 and (i.title_en ilike q.pattern or i.title_tr ilike q.pattern)))
    and (p_before is null
         or i.sort_at < p_before
         or (p_before_id is not null and i.sort_at = p_before and i.id < p_before_id))
  order by i.sort_at desc, i.id desc
  limit least(greatest(p_limit, 1), 100);
$$;

grant execute on function public.feed(bigint[], public.item_type[], public.severity_level, text, timestamptz, int, bigint)
  to anon, authenticated, service_role;

-- ---------------------------------------------------------------------
-- New topic: Tech News
-- ---------------------------------------------------------------------
insert into public.categories (slug, name_tr, name_en, icon, sort_order, color) values
  ('tech', 'Teknoloji Gündemi', 'Tech News', 'public', 35, '#0EA5E9')
on conflict (slug) do update set
  name_tr = excluded.name_tr, name_en = excluded.name_en, icon = excluded.icon,
  sort_order = excluded.sort_order, color = excluded.color, parent_id = null, is_active = true;

with v(slug, parent_slug, name_tr, name_en, icon, sort_order, color, match_rules) as (values
  ('tech-news',     'tech', 'Teknoloji Haberleri', 'Tech Industry',       'public',   1, '#0EA5E9', '{}'),
  ('dev-community', 'tech', 'Geliştirici Gündemi', 'Developer Community', 'terminal', 2, '#F97316', '{}'),
  ('tech-tr',       'tech', 'Türkiye Teknoloji',   'Turkish Tech News',   'flag',     3, '#E30A17', '{}')
)
insert into public.categories (slug, parent_id, name_tr, name_en, icon, sort_order, color, match_rules)
select v.slug, p.id, v.name_tr, v.name_en, v.icon, v.sort_order, v.color, v.match_rules::jsonb
  from v
  join public.categories p on p.slug = v.parent_slug
on conflict (slug) do update set
  parent_id   = excluded.parent_id,
  name_tr     = excluded.name_tr,
  name_en     = excluded.name_en,
  icon        = excluded.icon,
  sort_order  = excluded.sort_order,
  color       = excluded.color,
  match_rules = excluded.match_rules,
  is_active   = true;
