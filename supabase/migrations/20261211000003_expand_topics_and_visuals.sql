-- =====================================================================
-- PatchPulse — wider topic coverage + visuals
--   * categories.logo_url / categories.color for the app's visuals
--   * items.image_url (article image or project avatar)
--   * items.category_slugs (denormalized, kept in sync by trigger) so the
--     feed can render category logos without extra queries
--   * many new categories (package ecosystems, dev tools, more languages,
--     frameworks, AI vendors and infrastructure areas)
-- Safe to re-run: everything is "if not exists" / upsert.
-- =====================================================================

-- ---------------------------------------------------------------------
-- Columns
-- ---------------------------------------------------------------------
alter table public.categories add column if not exists logo_url text;
alter table public.categories add column if not exists color    text check (color ~ '^#[0-9A-Fa-f]{6}$');

alter table public.items add column if not exists image_url      text;
alter table public.items add column if not exists category_slugs text[] not null default '{}';

-- The redesigned app is dark-first. No real users exist yet, so existing "system" profiles move too.
alter table public.profiles alter column theme set default 'dark';
update public.profiles set theme = 'dark' where theme = 'system';

-- ---------------------------------------------------------------------
-- items.category_slugs: most specific first (non-"general" topics first)
-- ---------------------------------------------------------------------
create or replace function public.item_category_slugs(p_item_id bigint)
returns text[]
language sql
stable
set search_path = ''
as $$
  select coalesce(array_agg(c.slug order by (p.slug = 'general'), p.sort_order, c.sort_order), '{}')
    from public.item_categories ic
    join public.categories c on c.id = ic.category_id
    left join public.categories p on p.id = c.parent_id
   where ic.item_id = p_item_id;
$$;

create or replace function public.sync_item_category_slugs()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_item bigint := case when tg_op = 'DELETE' then old.item_id else new.item_id end;
begin
  update public.items i
     set category_slugs = public.item_category_slugs(v_item)
   where i.id = v_item;
  return null;
end;
$$;

drop trigger if exists item_categories_sync on public.item_categories;
create trigger item_categories_sync
  after insert or delete on public.item_categories
  for each row execute function public.sync_item_category_slugs();

revoke execute on function public.sync_item_category_slugs() from public, anon, authenticated;

-- ---------------------------------------------------------------------
-- ingest_items: same as before, plus image_url
-- ---------------------------------------------------------------------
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

-- Re-create feed() so its row type picks up the new columns.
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
         or i.identifiers @> array[upper(trim(p_query))]
         or i.category_slugs @> array[lower(trim(p_query))])
    and (p_before is null or i.sort_at < p_before)
  order by i.sort_at desc, i.id desc
  limit least(greatest(p_limit, 1), 100);
$$;

-- ---------------------------------------------------------------------
-- Categories: top level (upsert)
-- ---------------------------------------------------------------------
insert into public.categories (slug, name_tr, name_en, icon, sort_order, color) values
  ('general',    'Genel Güvenlik',         'Security News',          'shield',       10, '#E53935'),
  ('packages',   'Paket Ekosistemleri',    'Package Ecosystems',     'inventory',    15, '#8E24AA'),
  ('languages',  'Programlama Dilleri',    'Languages',              'code',         20, '#1E88E5'),
  ('frameworks', 'Framework & Kütüphane',  'Frameworks & Libraries', 'widgets',      30, '#00ACC1'),
  ('ai',         'Yapay Zeka',             'AI',                     'auto_awesome', 40, '#7C4DFF'),
  ('os',         'İşletim Sistemleri',     'Operating Systems',      'computer',     50, '#43A047'),
  ('infra',      'Altyapı & Kurumsal',     'Infrastructure & Enterprise', 'dns',     60, '#FB8C00'),
  ('devtools',   'Geliştirici Araçları',   'Developer Tools',        'terminal',     70, '#546E7A')
on conflict (slug) do update set
  name_tr = excluded.name_tr, name_en = excluded.name_en, icon = excluded.icon,
  sort_order = excluded.sort_order, color = excluded.color, parent_id = null;

-- ---------------------------------------------------------------------
-- Categories: children (upsert). Columns:
--   slug, parent, name_tr, name_en, icon, sort, color, logo (GitHub org, '' = none), match_rules
-- Logos are GitHub organisation avatars: https://github.com/<org>.png
-- ---------------------------------------------------------------------
with v(slug, parent_slug, name_tr, name_en, icon, sort_order, color, logo, match_rules) as (values
  -- General security --------------------------------------------------
  ('kev', 'general', 'Aktif Sömürülen Açıklar', 'Actively Exploited', 'warning', 1, '#D32F2F', 'cisagov',
   '{}'),
  ('zero-day', 'general', 'Zero-Day Açıklar', 'Zero-Days', 'bolt', 2, '#C62828', '',
   '{"keywords":["zero-day","zero day","0-day","0day","sıfırıncı gün"]}'),
  ('breaches', 'general', 'Hack & Veri Sızıntıları', 'Hacks & Breaches', 'report', 3, '#AD1457', '',
   '{"keywords":["data breach","breached","leaked data","data leak","hacked","hackers stole","veri sızıntısı","sızdırıldı"]}'),
  ('ransomware', 'general', 'Fidye Yazılımı', 'Ransomware', 'lock', 4, '#B71C1C', '',
   '{"keywords":["ransomware","lockbit","blackcat","alphv","akira","clop","cl0p","black basta","play ransomware","qilin","fidye yazılımı"]}'),
  ('malware', 'general', 'Zararlı Yazılım & APT', 'Malware & APTs', 'pest_control', 5, '#6A1B9A', '',
   '{"keywords":["malware","trojan","botnet","infostealer","info-stealer","stealer","backdoor","spyware","rootkit","wiper","apt\\d+","lazarus","state-sponsored","nation-state","zararlı yazılım"]}'),
  ('supply-chain', 'general', 'Tedarik Zinciri & Zararlı Paketler', 'Supply Chain & Malicious Packages', 'link', 6, '#4527A0', '',
   '{"keywords":["supply chain attack","supply-chain attack","malicious package","malicious packages","malicious npm","malicious pypi","malicious nuget","typosquat\\w*","dependency confusion","compromised package","tedarik zinciri"]}'),
  ('phishing', 'general', 'Oltalama & Dolandırıcılık', 'Phishing & Scams', 'phishing', 7, '#EF6C00', '',
   '{"keywords":["phishing","smishing","vishing","scam","scammers","business email compromise","oltalama","dolandırıcılık"]}'),
  ('eol', 'general', 'Destek Sonu (EOL)', 'End of Life', 'hourglass', 8, '#F9A825', '',
   '{"keywords":["end of life","end-of-life","end of support","end-of-support","eol","reaches eol","destek sonu"]}'),
  ('turkey', 'general', 'Türkiye', 'Türkiye', 'flag', 9, '#E30A17', '',
   '{"keywords":["türkiye","turkey","turkish","türk","usom","btk","kvkk","turkcell","türk telekom","istanbul","ankara"]}'),

  -- Package ecosystems (library vulnerabilities) -------------------------
  ('nuget', 'packages', 'NuGet (.NET)', 'NuGet (.NET)', 'inventory', 1, '#004880', 'NuGet',
   '{"ecosystems":["nuget"],"keywords":["nuget"]}'),
  ('npm', 'packages', 'npm (JavaScript)', 'npm (JavaScript)', 'inventory', 2, '#CB3837', 'npm',
   '{"ecosystems":["npm"],"keywords":["npm package","npm packages","npm registry"]}'),
  ('pypi', 'packages', 'PyPI (Python)', 'PyPI (Python)', 'inventory', 3, '#3775A9', 'pypi',
   '{"ecosystems":["pip","pypi"],"keywords":["pypi"]}'),
  ('maven', 'packages', 'Maven (Java / Kotlin)', 'Maven (Java / Kotlin)', 'inventory', 4, '#C71A36', 'apache',
   '{"ecosystems":["maven"],"keywords":["maven central"]}'),
  ('go-modules', 'packages', 'Go Modülleri', 'Go Modules', 'inventory', 5, '#00ADD8', 'golang',
   '{"ecosystems":["go"]}'),
  ('crates', 'packages', 'crates.io (Rust)', 'crates.io (Rust)', 'inventory', 6, '#CE422B', 'rust-lang',
   '{"ecosystems":["rust","crates.io"],"keywords":["crates\\.io"]}'),
  ('packagist', 'packages', 'Composer (PHP)', 'Composer (PHP)', 'inventory', 7, '#885630', 'composer',
   '{"ecosystems":["composer","packagist"],"keywords":["packagist"]}'),
  ('rubygems', 'packages', 'RubyGems', 'RubyGems', 'inventory', 8, '#E9573F', 'rubygems',
   '{"ecosystems":["rubygems"],"keywords":["rubygems"]}'),
  ('pub', 'packages', 'pub.dev (Dart / Flutter)', 'pub.dev (Dart / Flutter)', 'inventory', 9, '#0175C2', 'dart-lang',
   '{"ecosystems":["pub"],"keywords":["pub\\.dev"]}'),
  ('swiftpm', 'packages', 'Swift Paketleri', 'Swift Packages', 'inventory', 10, '#F05138', 'swiftlang',
   '{"ecosystems":["swift","swifturl"]}'),
  ('hex', 'packages', 'Hex (Erlang / Elixir)', 'Hex (Erlang / Elixir)', 'inventory', 11, '#6E4A7E', 'hexpm',
   '{"ecosystems":["erlang","hex"]}'),
  ('gh-actions', 'packages', 'GitHub Actions', 'GitHub Actions', 'bolt', 12, '#2088FF', 'actions',
   '{"ecosystems":["actions","github actions"],"keywords":["github actions"]}'),

  -- Languages -------------------------------------------------------------
  ('dotnet', 'languages', '.NET / C# / F#', '.NET / C# / F#', 'code', 1, '#512BD4', 'dotnet',
   '{"ecosystems":["nuget"],"keywords":["\\.net","\\.net core","asp\\.net","c#","f#","nuget","blazor","entity framework","\\.net maui"],"cpe":["microsoft:.net","microsoft:asp.net","microsoft:.net_core","microsoft:.net_framework"],"repos":["dotnet/runtime","dotnet/aspnetcore","dotnet/sdk","dotnet/maui","dotnet/efcore"]}'),
  ('javascript', 'languages', 'JavaScript / TypeScript', 'JavaScript / TypeScript', 'javascript', 2, '#C9A800', 'tc39',
   '{"ecosystems":["npm"],"keywords":["javascript","typescript","ecmascript","deno","bun runtime"],"repos":["microsoft/typescript","denoland/deno","oven-sh/bun"]}'),
  ('nodejs', 'languages', 'Node.js', 'Node.js', 'javascript', 3, '#339933', 'nodejs',
   '{"keywords":["node\\.js","nodejs"],"cpe":["nodejs:node.js"],"repos":["nodejs/node"]}'),
  ('python', 'languages', 'Python', 'Python', 'code', 4, '#3776AB', 'python',
   '{"ecosystems":["pip","pypi"],"keywords":["python","pypi","cpython"],"cpe":["python:python"],"repos":["python/cpython"]}'),
  ('java', 'languages', 'Java', 'Java', 'coffee', 5, '#E76F00', 'openjdk',
   '{"ecosystems":["maven"],"keywords":["java","jdk","openjdk","jvm","gradle","apache maven"],"cpe":["oracle:jdk","oracle:jre","oracle:openjdk"]}'),
  ('kotlin', 'languages', 'Kotlin', 'Kotlin', 'code', 6, '#7F52FF', 'JetBrains',
   '{"keywords":["kotlin","ktor","kotlin multiplatform"],"repos":["jetbrains/kotlin"]}'),
  ('go', 'languages', 'Go', 'Go', 'code', 7, '#00ADD8', 'golang',
   '{"ecosystems":["go"],"keywords":["golang","go \\d\\.\\d+"],"cpe":["golang:go"],"repos":["golang/go"]}'),
  ('rust', 'languages', 'Rust', 'Rust', 'code', 8, '#CE422B', 'rust-lang',
   '{"ecosystems":["rust","crates.io"],"keywords":["rust","rustlang","crates\\.io"],"repos":["rust-lang/rust"]}'),
  ('php', 'languages', 'PHP', 'PHP', 'code', 9, '#777BB4', 'php',
   '{"ecosystems":["composer","packagist"],"keywords":["php"],"cpe":["php:php"]}'),
  ('ruby', 'languages', 'Ruby', 'Ruby', 'diamond', 10, '#CC342D', 'ruby',
   '{"ecosystems":["rubygems"],"keywords":["ruby","rubygems"],"cpe":["ruby-lang:ruby"]}'),
  ('swift', 'languages', 'Swift', 'Swift', 'code', 11, '#F05138', 'swiftlang',
   '{"ecosystems":["swift","swifturl"],"keywords":["swift \\d","swiftui","swift language"],"repos":["swiftlang/swift"]}'),
  ('dart', 'languages', 'Dart', 'Dart', 'code', 12, '#0175C2', 'dart-lang',
   '{"ecosystems":["pub"],"keywords":["dart"]}'),
  ('cpp', 'languages', 'C / C++', 'C / C++', 'code', 13, '#00599C', 'isocpp',
   '{"keywords":["c\\+\\+","glibc","gcc","llvm","clang","msvc"],"cpe":["gnu:glibc","gnu:gcc","llvm:"]}'),
  ('scala', 'languages', 'Scala', 'Scala', 'code', 14, '#DC322F', 'scala',
   '{"keywords":["scala"],"repos":["scala/scala"]}'),
  ('elixir', 'languages', 'Elixir / Erlang', 'Elixir / Erlang', 'code', 15, '#6E4A7E', 'elixir-lang',
   '{"ecosystems":["erlang","hex"],"keywords":["elixir","erlang","erlang/otp","phoenix framework"],"cpe":["erlang:"],"repos":["elixir-lang/elixir","erlang/otp"]}'),
  ('powershell', 'languages', 'PowerShell', 'PowerShell', 'terminal', 16, '#5391FE', 'PowerShell',
   '{"keywords":["powershell"],"cpe":["microsoft:powershell"],"repos":["powershell/powershell"]}'),

  -- Frameworks & libraries -----------------------------------------------
  ('aspnet', 'frameworks', 'ASP.NET Core / Blazor', 'ASP.NET Core / Blazor', 'web', 1, '#512BD4', 'dotnet',
   '{"packages":["microsoft.aspnetcore*","microsoft.identitymodel*","system.identitymodel*"],"keywords":["asp\\.net core","asp\\.net","blazor","signalr","kestrel"],"cpe":["microsoft:asp.net_core"],"repos":["dotnet/aspnetcore"]}'),
  ('efcore', 'frameworks', 'Entity Framework', 'Entity Framework', 'storage', 2, '#512BD4', 'dotnet',
   '{"packages":["microsoft.entityframeworkcore*","entityframework"],"keywords":["entity framework","ef core"],"repos":["dotnet/efcore"]}'),
  ('maui', 'frameworks', '.NET MAUI / Xamarin', '.NET MAUI / Xamarin', 'phone_iphone', 3, '#512BD4', 'dotnet',
   '{"packages":["microsoft.maui*","xamarin*"],"keywords":["\\.net maui","maui","xamarin"],"repos":["dotnet/maui"]}'),
  ('react', 'frameworks', 'React / React Native', 'React / React Native', 'widgets', 4, '#149ECA', 'reactjs',
   '{"packages":["react","react-dom","react-native","react-server-dom-*","@react-native/*"],"keywords":["react\\.js","reactjs","react native","react server components","react 19","react 20"],"repos":["facebook/react","facebook/react-native"]}'),
  ('nextjs', 'frameworks', 'Next.js', 'Next.js', 'widgets', 5, '#000000', 'vercel',
   '{"packages":["next"],"keywords":["next\\.js","nextjs"],"repos":["vercel/next.js"]}'),
  ('angular', 'frameworks', 'Angular', 'Angular', 'widgets', 6, '#DD0031', 'angular',
   '{"packages":["@angular/*"],"keywords":["angular"],"repos":["angular/angular"]}'),
  ('vue', 'frameworks', 'Vue / Nuxt', 'Vue / Nuxt', 'widgets', 7, '#42B883', 'vuejs',
   '{"packages":["vue","nuxt","@vue/*","@nuxt/*"],"keywords":["vue\\.js","vuejs","nuxt"],"repos":["vuejs/core","nuxt/nuxt"]}'),
  ('svelte', 'frameworks', 'Svelte / SvelteKit', 'Svelte / SvelteKit', 'widgets', 8, '#FF3E00', 'sveltejs',
   '{"packages":["svelte","@sveltejs/*"],"keywords":["svelte","sveltekit"],"repos":["sveltejs/svelte","sveltejs/kit"]}'),
  ('node-backend', 'frameworks', 'Express / NestJS / Fastify', 'Express / NestJS / Fastify', 'dns', 9, '#E0234E', 'nestjs',
   '{"packages":["express","@nestjs/*","fastify","koa","hono"],"keywords":["express\\.js","expressjs","nestjs","fastify"],"repos":["expressjs/express","nestjs/nest","fastify/fastify"]}'),
  ('electron', 'frameworks', 'Electron', 'Electron', 'desktop', 10, '#47848F', 'electron',
   '{"packages":["electron"],"keywords":["electron"],"repos":["electron/electron"]}'),
  ('build-tools', 'frameworks', 'Vite / Webpack / Build', 'Vite / Webpack / Build Tools', 'build', 11, '#646CFF', 'vitejs',
   '{"packages":["vite","webpack","esbuild","rollup","@babel/*","turbo","parcel"],"keywords":["vite","webpack","esbuild","turbopack"],"repos":["vitejs/vite","webpack/webpack","evanw/esbuild"]}'),
  ('spring', 'frameworks', 'Spring', 'Spring', 'widgets', 12, '#6DB33F', 'spring-projects',
   '{"packages":["org.springframework*"],"keywords":["spring framework","spring boot","spring security","spring cloud"],"cpe":["vmware:spring","pivotal_software:spring"],"repos":["spring-projects/spring-boot","spring-projects/spring-framework"]}'),
  ('django', 'frameworks', 'Django', 'Django', 'widgets', 13, '#0C4B33', 'django',
   '{"packages":["django"],"keywords":["django"],"cpe":["djangoproject:django"]}'),
  ('flask-fastapi', 'frameworks', 'Flask / FastAPI', 'Flask / FastAPI', 'widgets', 14, '#009688', 'fastapi',
   '{"packages":["flask","fastapi","starlette","werkzeug","jinja2","uvicorn","pydantic"],"keywords":["flask","fastapi","werkzeug","jinja2"],"cpe":["palletsprojects:"],"repos":["pallets/flask","fastapi/fastapi"]}'),
  ('rails', 'frameworks', 'Ruby on Rails', 'Ruby on Rails', 'train', 15, '#CC0000', 'rails',
   '{"packages":["rails","actionpack","activerecord","activesupport","actionview","rack"],"keywords":["ruby on rails","rails \\d"],"cpe":["rubyonrails:"],"repos":["rails/rails"]}'),
  ('laravel', 'frameworks', 'Laravel', 'Laravel', 'widgets', 16, '#FF2D20', 'laravel',
   '{"packages":["laravel/*","livewire/*"],"keywords":["laravel","livewire"],"repos":["laravel/framework"]}'),
  ('symfony', 'frameworks', 'Symfony', 'Symfony', 'widgets', 17, '#1A171B', 'symfony',
   '{"packages":["symfony/*"],"keywords":["symfony"],"cpe":["sensiolabs:symfony"],"repos":["symfony/symfony"]}'),
  ('flutter', 'frameworks', 'Flutter', 'Flutter', 'flutter_dash', 18, '#02569B', 'flutter',
   '{"keywords":["flutter"],"repos":["flutter/flutter"]}'),
  ('wordpress', 'frameworks', 'WordPress', 'WordPress', 'web', 19, '#21759B', 'WordPress',
   '{"packages":["wordpress/*","wpackagist-plugin/*","wpackagist-theme/*"],"keywords":["wordpress","wp plugin","wordpress plugin"],"cpe":["wordpress:"]}'),
  ('cms', 'frameworks', 'Drupal / Joomla / Magento', 'Drupal / Joomla / Magento', 'web', 20, '#0678BE', 'drupal',
   '{"packages":["drupal/*","joomla/*","magento/*"],"keywords":["drupal","joomla","magento","adobe commerce","prestashop","opencart"],"cpe":["drupal:","joomla:","magento:","adobe:commerce","prestashop:"]}'),

  -- AI ----------------------------------------------------------------
  ('openai', 'ai', 'OpenAI', 'OpenAI', 'auto_awesome', 1, '#10A37F', 'openai',
   '{"keywords":["openai","chatgpt","gpt-\\d[\\w.-]*","sora","codex","o\\d-mini","dall-e"],"repos":["openai/openai-python","openai/openai-node","openai/codex"]}'),
  ('anthropic', 'ai', 'Anthropic / Claude', 'Anthropic / Claude', 'auto_awesome', 2, '#D97757', 'anthropics',
   '{"keywords":["anthropic","claude","claude code"],"repos":["anthropics/anthropic-sdk-python","anthropics/claude-code"]}'),
  ('google-ai', 'ai', 'Google Gemini', 'Google Gemini', 'auto_awesome', 3, '#4285F4', 'google-gemini',
   '{"keywords":["gemini","gemma","deepmind","google ai studio","vertex ai","notebooklm","veo"],"repos":["google-gemini/gemini-cli"]}'),
  ('meta-ai', 'ai', 'Meta AI / Llama', 'Meta AI / Llama', 'auto_awesome', 4, '#0866FF', 'meta-llama',
   '{"keywords":["llama \\d","llama\\d","meta ai"]}'),
  ('microsoft-ai', 'ai', 'Microsoft Copilot / Phi', 'Microsoft Copilot / Phi', 'auto_awesome', 5, '#0078D4', 'microsoft',
   '{"keywords":["microsoft copilot","copilot\\+? pc","azure openai","azure ai foundry","phi-\\d","semantic kernel","autogen"],"repos":["microsoft/semantic-kernel","microsoft/autogen"]}'),
  ('xai', 'ai', 'xAI / Grok', 'xAI / Grok', 'auto_awesome', 6, '#000000', 'xai-org',
   '{"keywords":["xai","grok"]}'),
  ('mistral', 'ai', 'Mistral', 'Mistral', 'auto_awesome', 7, '#FA520F', 'mistralai',
   '{"keywords":["mistral ai","mistral","mixtral","codestral"]}'),
  ('deepseek', 'ai', 'DeepSeek', 'DeepSeek', 'auto_awesome', 8, '#4D6BFE', 'deepseek-ai',
   '{"keywords":["deepseek"]}'),
  ('qwen', 'ai', 'Qwen / Çin Modelleri', 'Qwen / Chinese Models', 'auto_awesome', 9, '#615CED', 'QwenLM',
   '{"keywords":["qwen","kimi","moonshot ai","zhipu","glm-\\d","minimax","baidu ernie"]}'),
  ('nvidia-ai', 'ai', 'NVIDIA', 'NVIDIA', 'memory', 10, '#76B900', 'NVIDIA',
   '{"keywords":["nvidia","cuda","nemotron","blackwell"],"cpe":["nvidia:"]}'),
  ('open-models', 'ai', 'Açık Kaynak Modeller', 'Open Models', 'hub', 11, '#FFB000', 'huggingface',
   '{"keywords":["hugging face","huggingface","ollama","open-weight","open weights","open-source model","llama\\.cpp","vllm"],"repos":["ollama/ollama","huggingface/transformers","ggml-org/llama.cpp","vllm-project/vllm"]}'),
  ('ai-coding', 'ai', 'AI Kod Asistanları', 'AI Coding Assistants', 'code', 12, '#24292F', 'github',
   '{"keywords":["github copilot","claude code","codex cli","gemini cli","cursor ai","cursor editor","windsurf","ai coding","vibe coding"],"repos":["anthropics/claude-code","openai/codex","google-gemini/gemini-cli"]}'),
  ('ai-tools', 'ai', 'AI Araçları & Ajanlar', 'AI Tools & Agents', 'build', 13, '#1C3C3C', 'langchain-ai',
   '{"packages":["langchain*","llama-index*","llama_index*","@langchain/*","openai","anthropic","transformers","torch"],"keywords":["langchain","llamaindex","model context protocol","mcp server","ai agent","ai agents","agentic","pytorch","tensorflow"],"repos":["langchain-ai/langchain","run-llama/llama_index","pytorch/pytorch"]}'),
  ('ai-security', 'ai', 'AI Güvenliği', 'AI Security', 'security', 14, '#B71C1C', '',
   '{"keywords":["prompt injection","jailbreak","jailbreaking","llm vulnerability","llm security","model poisoning","data poisoning","ai security","ai red team\\w*","deepfake\\w*"]}'),
  ('gen-media', 'ai', 'Görsel & Video AI', 'Image & Video AI', 'image', 15, '#E91E63', '',
   '{"keywords":["midjourney","stable diffusion","stability ai","sora","veo \\d","runway ml","flux\\.1","image generation","video generation","text-to-image","text-to-video"]}'),

  -- Operating systems -------------------------------------------------
  ('windows', 'os', 'Windows', 'Windows', 'window', 1, '#0078D4', 'microsoft',
   '{"keywords":["windows","patch tuesday","windows server","hyper-v","ntlm","kerberos"],"cpe":["microsoft:windows"]}'),
  ('linux', 'os', 'Linux', 'Linux', 'terminal', 2, '#E0A800', '',
   '{"keywords":["linux","ubuntu","debian","red hat","rhel","fedora","suse","alpine linux","arch linux","openssh","sudo","systemd","linux kernel"],"cpe":["linux:linux_kernel","canonical:","debian:","redhat:","openbsd:openssh","suse:","fedoraproject:"]}'),
  ('apple', 'os', 'macOS / iOS', 'macOS / iOS', 'phone_iphone', 3, '#555555', 'apple',
   '{"keywords":["macos","ios","ipados","iphone","ipad","safari","webkit","xcode","watchos","visionos","apple"],"cpe":["apple:"]}'),
  ('android', 'os', 'Android', 'Android', 'android', 4, '#3DDC84', 'android',
   '{"keywords":["android","pixel","samsung galaxy","qualcomm","mediatek"],"cpe":["google:android","qualcomm:","mediatek:"]}'),
  ('bsd', 'os', 'BSD & Unix', 'BSD & Unix', 'terminal', 5, '#AB2B28', 'freebsd',
   '{"keywords":["freebsd","openbsd","netbsd","solaris","aix"],"cpe":["freebsd:","openbsd:","netbsd:","oracle:solaris","ibm:aix"]}'),

  -- Infrastructure & enterprise -------------------------------------
  ('containers', 'infra', 'Docker / Kubernetes', 'Docker / Kubernetes', 'view_in_ar', 1, '#2496ED', 'kubernetes',
   '{"keywords":["docker","kubernetes","k8s","containerd","helm","runc","podman","openshift"],"cpe":["docker:","kubernetes:","linuxfoundation:runc","redhat:openshift"],"repos":["kubernetes/kubernetes","moby/moby","docker/compose","helm/helm","containerd/containerd"]}'),
  ('cloud', 'infra', 'Bulut (AWS / Azure / GCP)', 'Cloud (AWS / Azure / GCP)', 'cloud', 2, '#FF9900', '',
   '{"keywords":["aws","amazon web services","azure","google cloud","gcp","cloudflare","oracle cloud","digitalocean","s3 bucket"],"cpe":["amazon:","microsoft:azure","cloudflare:"]}'),
  ('databases', 'infra', 'Veritabanları', 'Databases', 'storage', 3, '#336791', 'postgres',
   '{"packages":["pg","mysql2","mongodb","redis","npgsql","microsoft.data.sqlclient","system.data.sqlclient","psycopg*"],"keywords":["postgresql","postgres","mysql","mariadb","sql server","mongodb","redis","valkey","elasticsearch","opensearch","sqlite","oracle database","cassandra","clickhouse"],"cpe":["postgresql:","oracle:mysql","mariadb:","mongodb:","redis:","elastic:elasticsearch","microsoft:sql_server","sqlite:"]}'),
  ('web-servers', 'infra', 'Web Sunucuları & TLS', 'Web Servers & TLS', 'language', 4, '#009639', 'nginx',
   '{"keywords":["nginx","apache http server","httpd","tomcat","\\biis\\b","caddy","openssl","haproxy","envoy","traefik","curl","libcurl"],"cpe":["f5:nginx","nginx:","apache:http_server","apache:tomcat","openssl:openssl","haxx:curl","haproxy:"],"repos":["nginx/nginx","openssl/openssl","curl/curl"]}'),
  ('network', 'infra', 'Ağ Cihazları & VPN', 'Network & VPN', 'router', 5, '#1BA0D7', '',
   '{"keywords":["cisco","fortinet","fortigate","fortios","fortiweb","palo alto","pan-os","globalprotect","juniper","sonicwall","ivanti","citrix","netscaler","mikrotik","zyxel","f5 big-ip","tp-link","d-link","netgear","ubiquiti","check point","vpn"],"cpe":["cisco:","fortinet:","paloaltonetworks:","juniper:","sonicwall:","ivanti:","citrix:","mikrotik:","zyxel:","f5:big-ip","tp-link:","dlink:","netgear:","checkpoint:"]}'),
  ('browsers', 'infra', 'Tarayıcılar', 'Browsers', 'public', 6, '#4285F4', '',
   '{"keywords":["chrome","chromium","firefox","microsoft edge","brave browser","opera browser","v8 engine"],"cpe":["google:chrome","mozilla:firefox","microsoft:edge","mozilla:thunderbird"]}'),
  ('virtualization', 'infra', 'Sanallaştırma', 'Virtualization', 'layers', 7, '#607078', '',
   '{"keywords":["vmware","esxi","vcenter","vsphere","hyper-v","proxmox","virtualbox","citrix hypervisor","xen","qemu","kvm"],"cpe":["vmware:","broadcom:vmware","proxmox:","oracle:vm_virtualbox","qemu:","xen:"]}'),
  ('identity', 'infra', 'Kimlik & Erişim (IAM)', 'Identity & Access', 'key', 8, '#007DC1', 'keycloak',
   '{"keywords":["okta","entra id","azure ad","azure active directory","active directory","keycloak","auth0","ldap","single sign-on","saml","oauth","mfa bypass","2fa bypass"],"cpe":["okta:","keycloak:","redhat:keycloak"],"repos":["keycloak/keycloak"]}'),
  ('enterprise-apps', 'infra', 'Kurumsal Uygulamalar', 'Enterprise Apps', 'business', 9, '#0FAAFF', '',
   '{"keywords":["sap","sap netweaver","oracle e-business","oracle ebs","peoplesoft","atlassian","confluence","jira","bitbucket server","servicenow","salesforce","sharepoint","dynamics 365"],"cpe":["sap:","atlassian:","servicenow:","microsoft:sharepoint","oracle:e-business_suite","oracle:peoplesoft"]}'),
  ('file-transfer', 'infra', 'Dosya Transferi & Yedekleme', 'File Transfer & Backup', 'cloud_upload', 10, '#00B336', '',
   '{"keywords":["moveit","goanywhere","cleo","crushftp","wing ftp","filezilla","veeam","backup exec","commvault","rubrik","nas backup"],"cpe":["progress:moveit","fortra:goanywhere","cleo:","crushftp:","veeam:","commvault:"]}'),
  ('mail-collab', 'infra', 'E-posta & İş Birliği', 'Email & Collaboration', 'mail', 11, '#0072C6', '',
   '{"keywords":["exchange server","microsoft exchange","outlook","zimbra","roundcube","exim","postfix","zoom","microsoft teams","slack","webex"],"cpe":["microsoft:exchange_server","microsoft:outlook","zimbra:","roundcube:","exim:","zoom:","cisco:webex"]}'),
  ('security-products', 'infra', 'Güvenlik Ürünleri', 'Security Products', 'shield', 12, '#EC1C24', '',
   '{"keywords":["crowdstrike","sentinelone","sophos","trend micro","kaspersky","eset","bitdefender","microsoft defender","symantec","mcafee","trellix","edr","antivirus","siem","splunk"],"cpe":["trendmicro:","sophos:","kaspersky:","eset:","bitdefender:","crowdstrike:","splunk:","broadcom:symantec"]}'),
  ('iot-ot', 'infra', 'IoT & Endüstriyel (ICS/OT)', 'IoT & Industrial (ICS/OT)', 'precision_manufacturing', 13, '#795548', '',
   '{"keywords":["scada","ics","ot security","plc","iot","smart home","ip camera","siemens","schneider electric","rockwell","hikvision","dahua","firmware"],"cpe":["siemens:","schneider-electric:","rockwellautomation:","hikvision:","dahua:","moxa:"]}'),
  ('storage', 'infra', 'NAS & Depolama', 'NAS & Storage', 'storage', 14, '#2A6EBB', '',
   '{"keywords":["qnap","synology","nas device","netapp","dell emc","western digital my cloud"],"cpe":["qnap:","synology:","netapp:","dell:emc","westerndigital:"]}'),
  ('monitoring', 'infra', 'İzleme & Gözlemlenebilirlik', 'Monitoring & Observability', 'monitoring', 15, '#F46800', 'grafana',
   '{"keywords":["grafana","prometheus","zabbix","nagios","datadog","new relic","kibana","logstash","solarwinds"],"cpe":["grafana:","zabbix:","nagios:","solarwinds:","elastic:kibana"],"repos":["grafana/grafana","prometheus/prometheus"]}'),
  ('messaging', 'infra', 'Mesaj Kuyrukları', 'Message Queues', 'sync_alt', 16, '#231F20', 'apache',
   '{"keywords":["kafka","rabbitmq","activemq","nats","pulsar","zeromq","mqtt"],"cpe":["apache:kafka","apache:activemq","vmware:rabbitmq","pivotal_software:rabbitmq"]}'),

  -- Developer tools -------------------------------------------------
  ('ide', 'devtools', 'IDE & Editörler', 'IDEs & Editors', 'edit', 1, '#007ACC', 'microsoft',
   '{"keywords":["visual studio","vs code","vscode","visual studio code","jetbrains","intellij","rider","pycharm","webstorm","android studio","xcode","neovim","vim","zed editor"],"cpe":["microsoft:visual_studio","microsoft:visual_studio_code","jetbrains:"],"repos":["microsoft/vscode"]}'),
  ('git-platforms', 'devtools', 'Git / GitHub / GitLab', 'Git / GitHub / GitLab', 'merge', 2, '#F05032', 'git',
   '{"keywords":["github","gitlab","bitbucket","gitea","git for windows","git \\d\\.\\d+"],"cpe":["git-scm:git","gitlab:","github:enterprise_server","gitea:"],"repos":["git-for-windows/git"]}'),
  ('ci-cd', 'devtools', 'CI/CD & DevOps', 'CI/CD & DevOps', 'sync', 3, '#D24939', 'jenkinsci',
   '{"keywords":["jenkins","teamcity","circleci","travis ci","azure devops","argo cd","argocd","github actions","gitlab ci","bamboo"],"cpe":["jenkins:","jetbrains:teamcity","argoproj:"],"repos":["argoproj/argo-cd"]}'),
  ('iac', 'devtools', 'Altyapı Kodu (IaC)', 'Infrastructure as Code', 'account_tree', 4, '#7B42BC', 'hashicorp',
   '{"keywords":["terraform","opentofu","ansible","pulumi","hashicorp","vault","consul","nomad"],"cpe":["hashicorp:","redhat:ansible","puppet:"],"repos":["hashicorp/terraform","ansible/ansible","opentofu/opentofu"]}'),
  ('api-tools', 'devtools', 'API & Test Araçları', 'API & Testing Tools', 'api', 5, '#FF6C37', '',
   '{"keywords":["postman","swagger","openapi","graphql","grpc","selenium","playwright","cypress","jest","vitest"],"packages":["swagger-ui*","graphql","@grpc/*","playwright","cypress","jest","vitest"],"repos":["microsoft/playwright"]}')
)
insert into public.categories (slug, parent_id, name_tr, name_en, icon, sort_order, color, logo_url, match_rules)
select v.slug, p.id, v.name_tr, v.name_en, v.icon, v.sort_order, v.color,
       case when v.logo = '' then null else 'https://github.com/' || v.logo || '.png?size=160' end,
       v.match_rules::jsonb
  from v
  join public.categories p on p.slug = v.parent_slug
on conflict (slug) do update set
  parent_id   = excluded.parent_id,
  name_tr     = excluded.name_tr,
  name_en     = excluded.name_en,
  icon        = excluded.icon,
  sort_order  = excluded.sort_order,
  color       = excluded.color,
  logo_url    = excluded.logo_url,
  match_rules = excluded.match_rules,
  is_active   = true;

-- Backfill category_slugs for anything ingested before this migration.
update public.items i set category_slugs = public.item_category_slugs(i.id)
 where exists (select 1 from public.item_categories ic where ic.item_id = i.id);
