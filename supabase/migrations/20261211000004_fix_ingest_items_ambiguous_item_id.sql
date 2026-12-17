-- =====================================================================
-- Fix: ingest_items failed with 42702 "column reference item_id is ambiguous"
--
-- RETURNS TABLE (item_id, is_new) makes item_id a PL/pgSQL variable, and
-- "on conflict (item_id, source_id)" on item_raw could mean that variable or
-- the column. Only items carrying a raw payload (NVD, GHSA, CISA KEV) reach
-- that statement, which is why news feeds still ingested fine.
-- "#variable_conflict use_column" makes SQL inside the function resolve
-- names to columns; the OUT variables are only assigned with :=.
-- =====================================================================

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
begin
  for r in select * from jsonb_array_elements(p_items)
  loop
    v_ids := coalesce(array(select upper(x) from jsonb_array_elements_text(r -> 'identifiers') x), '{}');
    v_img := nullif(r ->> 'image_url', '');
    if v_img is not null and v_img !~ '^https://' then
      v_img := null;
    end if;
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
                                published_at, identifiers, affected, refs, image_url)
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
        is_kev          = i.is_kev or coalesce((r ->> 'is_kev')::boolean, false),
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

-- The failed runs never advanced these cursors, but the sources' default
-- look-back is short (NVD: 1 day). Rewind them so the next run re-fetches
-- everything that failed to ingest.
update public.sources
   set last_cursor = to_char((now() - interval '3 days') at time zone 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"+00:00"')
 where id in ('nvd', 'ghsa', 'cisa_kev')
   and (last_status = 'error' or last_cursor is null);
