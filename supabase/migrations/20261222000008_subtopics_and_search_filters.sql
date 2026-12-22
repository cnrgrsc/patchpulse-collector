-- =====================================================================
-- 1. Sub-topics: a third level under the existing topics (Databases >
--    PostgreSQL, Python > NumPy / Pandas), so people can follow only the
--    part they use.
-- 2. categories.also_under: a topic can be reached from another topic too
--    (Django lives in Frameworks but is also part of Python). Following
--    "Python" therefore includes Django, in the feed and in notifications.
-- 3. categories.strict: product topics the AI may only add when the product
--    is really named in the item. It used to file unrelated PHP apps under
--    "Drupal / Joomla / Magento", which sent people alerts they never asked for.
-- 4. search_facets(): how many results a search has per type and per topic.
-- Safe to re-run.
-- =====================================================================

alter table public.categories add column if not exists also_under text[] not null default '{}';
alter table public.categories add column if not exists strict boolean not null default false;

-- ---------------------------------------------------------------------
-- Rule helpers (same semantics as collector/patchpulse/classify.py)
-- ---------------------------------------------------------------------
create or replace function public.rule_names(p_rules jsonb, p_text text)
returns boolean
language sql
immutable
set search_path = ''
as $$
  select coalesce(
    p_text ~* ('(?<!\w)(?:' || (select string_agg(k, '|') from jsonb_array_elements_text(p_rules -> 'keywords') k) || ')(?!\w)'),
    false);
$$;

create or replace function public.rule_has_package(p_rules jsonb, p_affected jsonb)
returns boolean
language sql
immutable
set search_path = ''
as $$
  select exists (
    select 1
      from jsonb_array_elements(coalesce(p_affected, '[]'::jsonb)) a
     where lower(a ->> 'ecosystem') in (select jsonb_array_elements_text(coalesce(p_rules -> 'ecosystems', '[]'::jsonb)))
        or exists (
             select 1 from jsonb_array_elements_text(coalesce(p_rules -> 'packages', '[]'::jsonb)) p
              where lower(a ->> 'package') = p
                 or (right(p, 1) = '*' and starts_with(lower(a ->> 'package'), left(p, -1)))));
$$;

revoke execute on function public.rule_names(jsonb, text)        from public, anon, authenticated;
revoke execute on function public.rule_has_package(jsonb, jsonb) from public, anon, authenticated;
grant  execute on function public.rule_names(jsonb, text)        to service_role;
grant  execute on function public.rule_has_package(jsonb, jsonb) to service_role;

-- ---------------------------------------------------------------------
-- Better rules for existing topics
-- ---------------------------------------------------------------------
update public.categories set match_rules =
  '{"packages":["django","django-*","djangorestframework*","wagtail*"],"keywords":["django[\\w-]*","wagtail"],"cpe":["djangoproject:"],"repos":["django/django"]}'
 where slug = 'django';

-- Names these rules missed ("Starlette", "Spring Data", "react-carplay").
update public.categories c
   set match_rules = jsonb_set(c.match_rules, '{keywords}', v.keywords::jsonb)
  from (values
    ('flask-fastapi', '["flask[\\w-]*","fastapi[\\w-]*","starlette[\\w-]*","pydantic[\\w-]*","uvicorn","werkzeug","jinja2"]'),
    ('spring',        '["spring (?:framework|boot|security|cloud|data|ai|batch|mvc|webflux)","spring-?boot[\\w-]*"]'),
    ('react',         '["react\\.js","reactjs","react native","react server components","react \\d+","[\\w-]+-react","react-[\\w-]+"]'),
    ('vue',           '["vue\\.js","vuejs","vue ?\\d[\\w-]*","vue-[\\w-]+","nuxt[\\w-]*"]'),
    ('laravel',       '["laravel[\\w-]*","livewire","laraadmin"]')
  ) as v(slug, keywords)
 where c.slug = v.slug;

-- ---------------------------------------------------------------------
-- Sub-topics (upsert). parent = an existing topic; under = other topics that include it.
-- Keywords are regular expressions shared by Python and Postgres: no \b.
-- ---------------------------------------------------------------------
with v(slug, parent_slug, under, name_tr, name_en, icon, sort_order, color, logo, match_rules) as (values
  -- Python
  ('data-science', 'python', '{}'::text[], 'NumPy / Pandas / Jupyter', 'NumPy / Pandas / Jupyter', 'code', 1, '#4DABCF', 'numpy',
   '{"packages":["numpy","pandas","scipy","polars","matplotlib","jupyter*","notebook","ipython","scikit-learn"],"keywords":["numpy","pandas","scipy","jupyter\\w*","scikit-learn","matplotlib"],"cpe":["numpy:","jupyter:"],"repos":["numpy/numpy","pandas-dev/pandas"]}'),
  ('ml-frameworks', 'python', '{ai-tools}', 'PyTorch / TensorFlow', 'PyTorch / TensorFlow', 'memory', 2, '#EE4C2C', 'pytorch',
   '{"packages":["torch","torchvision","tensorflow*","keras","jax","transformers","onnx*"],"keywords":["pytorch","tensorflow","keras"],"cpe":["pytorch:","linuxfoundation:pytorch","google:tensorflow","keras:"],"repos":["pytorch/pytorch","tensorflow/tensorflow"]}'),
  ('airflow', 'python', '{}', 'Airflow / Celery', 'Airflow / Celery', 'sync', 3, '#017CEE', 'apache',
   '{"packages":["apache-airflow*","celery","dagster*","prefect"],"keywords":["airflow","celery","dagster"],"cpe":["apache:airflow"],"repos":["apache/airflow","celery/celery"]}'),
  -- JavaScript
  ('js-libs', 'javascript', '{nodejs}', 'Axios / jQuery / Lodash', 'Axios / jQuery / Lodash', 'javascript', 1, '#5A29E4', 'axios',
   '{"packages":["axios","jquery*","lodash*","moment","dompurify","semver"],"keywords":["axios","jquery","lodash","dompurify"],"cpe":["axios:","jquery:","lodash:"],"repos":["axios/axios","jquery/jquery"]}'),
  ('bun-deno', 'javascript', '{}', 'Bun / Deno', 'Bun / Deno', 'javascript', 2, '#70FFAF', 'denoland',
   '{"packages":["bun","deno"],"keywords":["bun \\d[\\d.]*","bun runtime","bun v\\d[\\d.]*","deno"],"cpe":["deno:"],"repos":["denoland/deno","oven-sh/bun"]}'),
  -- Java
  ('java-libs', 'java', '{}', 'Log4j / Jackson / Netty', 'Log4j / Jackson / Netty', 'coffee', 1, '#D22128', 'netty',
   '{"packages":["org.apache.logging.log4j*","com.fasterxml.jackson*","io.netty*","org.apache.struts*","org.hibernate*","ch.qos.logback*"],"keywords":["log4j","log4shell","jackson-\\w+","netty","apache struts","hibernate","logback"],"cpe":["apache:log4j","fasterxml:","netty:","apache:struts","hibernate:"],"repos":["netty/netty"]}'),
  ('vaadin', 'java', '{}', 'Vaadin', 'Vaadin', 'web', 2, '#00B4F0', 'vaadin',
   '{"packages":["com.vaadin*","@vaadin/*"],"keywords":["vaadin"],"cpe":["vaadin:"]}'),
  -- WordPress
  ('woocommerce', 'wordpress', '{}', 'WooCommerce', 'WooCommerce', 'web', 1, '#7F54B3', 'woocommerce',
   '{"packages":["woocommerce/*"],"keywords":["woocommerce"],"cpe":["woocommerce:","automattic:woocommerce"]}'),
  ('elementor', 'wordpress', '{}', 'Elementor', 'Elementor', 'web', 2, '#92003B', 'elementor',
   '{"keywords":["elementor"],"cpe":["elementor:"]}'),
  -- CMS / e-commerce
  ('drupal', 'cms', '{}', 'Drupal', 'Drupal', 'web', 1, '#0678BE', 'drupal',
   '{"packages":["drupal/*"],"keywords":["drupal"],"cpe":["drupal:"]}'),
  ('joomla', 'cms', '{}', 'Joomla', 'Joomla', 'web', 2, '#5091CD', 'joomla',
   '{"packages":["joomla/*"],"keywords":["joomla!?"],"cpe":["joomla:"]}'),
  ('magento', 'cms', '{}', 'Magento / PrestaShop', 'Magento / PrestaShop', 'web', 3, '#EE672F', 'magento',
   '{"packages":["magento/*","prestashop/*","opencart/*"],"keywords":["magento","adobe commerce","prestashop","opencart"],"cpe":["magento:","adobe:commerce","prestashop:","opencart:"]}'),
  -- Databases
  ('postgresql', 'databases', '{}', 'PostgreSQL', 'PostgreSQL', 'storage', 1, '#336791', 'postgres',
   '{"packages":["pg","npgsql","psycopg*","org.postgresql*"],"keywords":["postgresql","postgres","pgadmin"],"cpe":["postgresql:","pgadmin:"]}'),
  ('mysql', 'databases', '{}', 'MySQL / MariaDB', 'MySQL / MariaDB', 'storage', 2, '#00758F', 'mysql',
   '{"packages":["mysql","mysql2","mysql-connector*","com.mysql*","org.mariadb*"],"keywords":["mysql","mariadb"],"cpe":["oracle:mysql","mariadb:"]}'),
  ('sql-server', 'databases', '{}', 'SQL Server', 'SQL Server', 'storage', 3, '#CC2927', 'microsoft',
   '{"packages":["microsoft.data.sqlclient","system.data.sqlclient"],"keywords":["sql server","mssql"],"cpe":["microsoft:sql_server"]}'),
  ('mongodb', 'databases', '{}', 'MongoDB', 'MongoDB', 'storage', 4, '#00684A', 'mongodb',
   '{"packages":["mongodb","mongoose","pymongo","mongodb.driver*","org.mongodb*"],"keywords":["mongodb","mongoose"],"cpe":["mongodb:"]}'),
  ('redis', 'databases', '{}', 'Redis / Valkey', 'Redis / Valkey', 'storage', 5, '#DC382D', 'redis',
   '{"packages":["redis","ioredis","stackexchange.redis"],"keywords":["redis","valkey"],"cpe":["redis:","lfprojects:valkey"]}'),
  ('elasticsearch', 'databases', '{}', 'Elasticsearch / OpenSearch', 'Elasticsearch / OpenSearch', 'storage', 6, '#005571', 'elastic',
   '{"packages":["org.elasticsearch*","org.opensearch*"],"keywords":["elasticsearch","opensearch"],"cpe":["elastic:elasticsearch","amazon:opensearch"]}'),
  ('oracle-db', 'databases', '{}', 'Oracle Database', 'Oracle Database', 'storage', 7, '#C74634', 'oracle',
   '{"packages":["com.oracle.database*"],"keywords":["oracle database"],"cpe":["oracle:database"]}'),
  ('sqlite', 'databases', '{}', 'SQLite', 'SQLite', 'storage', 8, '#0F80CC', 'sqlite',
   '{"keywords":["sqlite\\d?"],"cpe":["sqlite:"]}'),
  -- Containers
  ('docker', 'containers', '{}', 'Docker', 'Docker', 'view_in_ar', 1, '#2496ED', 'docker',
   '{"packages":["github.com/docker/*","github.com/moby/*"],"keywords":["docker","moby","runc","containerd"],"cpe":["docker:","mobyproject:","linuxfoundation:runc","linuxfoundation:containerd"],"repos":["moby/moby","docker/compose","containerd/containerd"]}'),
  ('kubernetes', 'containers', '{}', 'Kubernetes / Helm', 'Kubernetes / Helm', 'view_in_ar', 2, '#326CE5', 'kubernetes',
   '{"packages":["k8s.io/*","helm.sh/*"],"keywords":["kubernetes","k8s","helm","openshift"],"cpe":["kubernetes:","helm:","redhat:openshift"],"repos":["kubernetes/kubernetes","helm/helm"]}'),
  -- Cloud
  ('aws', 'cloud', '{}', 'AWS', 'AWS', 'cloud', 1, '#FF9900', 'aws',
   '{"packages":["aws-*","@aws-sdk/*","@aws-cdk/*","software.amazon.awssdk*","awssdk.*","boto3","botocore"],"keywords":["aws","amazon web services","amazon s3","s3 bucket","amazon ec2","amazon bedrock"],"cpe":["amazon:"]}'),
  ('azure', 'cloud', '{}', 'Azure', 'Azure', 'cloud', 2, '#0078D4', 'azure',
   '{"packages":["azure-*","@azure/*","azure.*"],"keywords":["azure"],"cpe":["microsoft:azure"]}'),
  ('gcp', 'cloud', '{}', 'Google Cloud', 'Google Cloud', 'cloud', 3, '#4285F4', 'googleapis',
   '{"packages":["google-cloud-*","@google-cloud/*","com.google.cloud*","cloud.google.com/*"],"keywords":["google cloud","gcp","bigquery"],"cpe":["google:cloud"]}'),
  ('cloudflare', 'cloud', '{}', 'Cloudflare', 'Cloudflare', 'cloud', 4, '#F38020', 'cloudflare',
   '{"packages":["wrangler","@cloudflare/*"],"keywords":["cloudflare"],"cpe":["cloudflare:"]}'),
  -- Network
  ('cisco', 'network', '{}', 'Cisco', 'Cisco', 'router', 1, '#1BA0D7', 'cisco',
   '{"keywords":["cisco"],"cpe":["cisco:"]}'),
  ('fortinet', 'network', '{}', 'Fortinet', 'Fortinet', 'router', 2, '#EE3124', 'fortinet',
   '{"keywords":["fortinet","forti(?:gate|os|web|manager|analyzer|client|proxy|mail|siem|sandbox|voice|adc)\\w*"],"cpe":["fortinet:"]}'),
  ('palo-alto', 'network', '{}', 'Palo Alto', 'Palo Alto', 'router', 3, '#FA582D', 'PaloAltoNetworks',
   '{"keywords":["palo alto","pan-os","globalprotect"],"cpe":["paloaltonetworks:"]}'),
  ('ivanti', 'network', '{}', 'Ivanti', 'Ivanti', 'router', 4, '#E4002B', '',
   '{"keywords":["ivanti"],"cpe":["ivanti:"]}'),
  ('citrix', 'network', '{}', 'Citrix / NetScaler / F5', 'Citrix / NetScaler / F5', 'router', 5, '#452170', 'citrix',
   '{"keywords":["citrix","netscaler","big-ip"],"cpe":["citrix:","netscaler:","f5:big-ip"]}'),
  ('sonicwall', 'network', '{}', 'SonicWall / Juniper / MikroTik', 'SonicWall / Juniper / MikroTik', 'router', 6, '#FF791A', '',
   '{"keywords":["sonicwall","sonicos","juniper","junos","mikrotik","routeros"],"cpe":["sonicwall:","juniper:","mikrotik:"]}'),
  ('home-routers', 'network', '{}', 'Ev Modemleri (TP-Link, D-Link…)', 'Home Routers (TP-Link, D-Link…)', 'router', 7, '#4ACBD6', '',
   '{"keywords":["tp-link","d-link","netgear","zyxel","tenda","totolink","linksys","asus router"],"cpe":["tp-link:","dlink:","netgear:","zyxel:","tenda:","totolink:","linksys:"]}'),
  -- Browsers
  ('chrome', 'browsers', '{}', 'Chrome / Edge', 'Chrome / Edge', 'public', 1, '#4285F4', 'chromium',
   '{"keywords":["chrome","chromium","microsoft edge"],"cpe":["google:chrome","microsoft:edge"]}'),
  ('firefox', 'browsers', '{}', 'Firefox / Thunderbird', 'Firefox / Thunderbird', 'public', 2, '#FF7139', 'mozilla',
   '{"keywords":["firefox","thunderbird"],"cpe":["mozilla:"]}'),
  ('safari', 'browsers', '{apple}', 'Safari / WebKit', 'Safari / WebKit', 'public', 3, '#1E9BF0', 'WebKit',
   '{"keywords":["safari","webkit\\w*"],"cpe":["apple:safari","webkitgtk:"]}'),
  -- Operating systems
  ('linux-kernel', 'linux', '{}', 'Linux Kernel', 'Linux Kernel', 'terminal', 1, '#E0A800', 'torvalds',
   '{"keywords":["linux kernel","linux çekirdeği\\w*"],"cpe":["linux:linux_kernel"]}'),
  ('ubuntu-debian', 'linux', '{}', 'Ubuntu / Debian', 'Ubuntu / Debian', 'terminal', 2, '#E95420', 'ubuntu',
   '{"keywords":["ubuntu","debian"],"cpe":["canonical:","debian:"]}'),
  ('redhat', 'linux', '{}', 'Red Hat / Fedora', 'Red Hat / Fedora', 'terminal', 3, '#EE0000', 'RedHatOfficial',
   '{"keywords":["red hat","rhel","fedora","centos","rocky linux","almalinux"],"cpe":["redhat:enterprise_linux","fedoraproject:"]}'),
  ('active-directory', 'windows', '{identity}', 'Active Directory / Entra ID', 'Active Directory / Entra ID', 'key', 1, '#0078D4', 'microsoft',
   '{"keywords":["active directory","entra id","azure ad","kerberos","ntlm","domain controller"]}'),
  ('windows-server', 'windows', '{}', 'Windows Server', 'Windows Server', 'window', 2, '#0067B8', 'microsoft',
   '{"keywords":["windows server"],"cpe":["microsoft:windows_server"]}'),
  ('ios', 'apple', '{}', 'iPhone / iPad (iOS)', 'iPhone / iPad (iOS)', 'phone_iphone', 1, '#555555', 'apple',
   '{"keywords":["(?<!cisco )ios (?:app|\\d)[\\d.]*","ipados","iphone","ipad"],"cpe":["apple:iphone_os","apple:ipados"]}'),
  ('macos', 'apple', '{}', 'macOS', 'macOS', 'desktop', 2, '#888888', 'apple',
   '{"keywords":["macos"],"cpe":["apple:macos","apple:mac_os_x"]}'),
  ('samsung', 'android', '{}', 'Samsung', 'Samsung', 'phone_iphone', 1, '#1428A0', 'samsung',
   '{"keywords":["samsung"],"cpe":["samsung:"]}'),
  -- Web servers & TLS
  ('nginx', 'web-servers', '{}', 'nginx', 'nginx', 'language', 1, '#009639', 'nginx',
   '{"keywords":["nginx"],"cpe":["f5:nginx","nginx:"],"repos":["nginx/nginx"]}'),
  ('apache-httpd', 'web-servers', '{}', 'Apache HTTP Server', 'Apache HTTP Server', 'language', 2, '#D22128', 'apache',
   '{"keywords":["apache http server","httpd"],"cpe":["apache:http_server"]}'),
  ('tomcat', 'web-servers', '{java}', 'Apache Tomcat', 'Apache Tomcat', 'language', 3, '#D1A41A', 'apache',
   '{"packages":["org.apache.tomcat*"],"keywords":["tomcat"],"cpe":["apache:tomcat"]}'),
  ('openssl', 'web-servers', '{}', 'OpenSSL / curl', 'OpenSSL / curl', 'lock', 4, '#721412', 'openssl',
   '{"packages":["openssl","openssl-src"],"keywords":["openssl","curl","libcurl"],"cpe":["openssl:","haxx:curl","haxx:libcurl"],"repos":["openssl/openssl","curl/curl"]}'),
  -- Git platforms, IDEs, DevOps
  ('github', 'git-platforms', '{}', 'GitHub', 'GitHub', 'merge', 1, '#24292F', 'github',
   '{"keywords":["github(?!\\.(?:com|io)|\\w)"],"cpe":["github:"]}'),
  ('gitlab', 'git-platforms', '{}', 'GitLab', 'GitLab', 'merge', 2, '#FC6D26', 'gitlabhq',
   '{"keywords":["gitlab(?!\\.com|\\w)"],"cpe":["gitlab:"]}'),
  ('vscode', 'ide', '{}', 'VS Code / Visual Studio', 'VS Code / Visual Studio', 'edit', 1, '#007ACC', 'microsoft',
   '{"keywords":["vs code","vscode","visual studio code","visual studio"],"cpe":["microsoft:visual_studio"],"repos":["microsoft/vscode"]}'),
  ('jetbrains', 'ide', '{}', 'JetBrains', 'JetBrains', 'edit', 2, '#FE315D', 'JetBrains',
   '{"keywords":["jetbrains","intellij","pycharm","webstorm","phpstorm"],"cpe":["jetbrains:"]}'),
  ('jenkins', 'ci-cd', '{}', 'Jenkins', 'Jenkins', 'sync', 1, '#D24939', 'jenkinsci',
   '{"packages":["org.jenkins-ci*","io.jenkins*"],"keywords":["jenkins"],"cpe":["jenkins:"]}'),
  ('terraform', 'iac', '{}', 'Terraform / OpenTofu', 'Terraform / OpenTofu', 'account_tree', 1, '#7B42BC', 'opentofu',
   '{"packages":["github.com/hashicorp/terraform*","github.com/opentofu/*","github.com/gruntwork-io/terragrunt"],"keywords":["terraform","opentofu","terragrunt"],"cpe":["hashicorp:terraform"],"repos":["hashicorp/terraform","opentofu/opentofu"]}'),
  ('ansible', 'iac', '{}', 'Ansible', 'Ansible', 'account_tree', 2, '#EE0000', 'ansible',
   '{"packages":["ansible*"],"keywords":["ansible"],"cpe":["redhat:ansible"],"repos":["ansible/ansible"]}'),
  -- Enterprise
  ('sap', 'enterprise-apps', '{}', 'SAP', 'SAP', 'business', 1, '#0FAAFF', 'SAP',
   '{"keywords":["sap"],"cpe":["sap:"]}'),
  ('sharepoint', 'enterprise-apps', '{}', 'SharePoint / Office', 'SharePoint / Office', 'business', 2, '#038387', 'microsoft',
   '{"keywords":["sharepoint","microsoft office","microsoft 365","microsoft excel","microsoft word"],"cpe":["microsoft:sharepoint","microsoft:office","microsoft:365_apps"]}'),
  ('atlassian', 'enterprise-apps', '{}', 'Jira / Confluence', 'Jira / Confluence', 'business', 3, '#0052CC', 'atlassian',
   '{"keywords":["atlassian","jira","confluence","bitbucket"],"cpe":["atlassian:"]}'),
  ('adobe', 'enterprise-apps', '{}', 'Adobe', 'Adobe', 'business', 4, '#FA0F00', 'adobe',
   '{"keywords":["adobe"],"cpe":["adobe:"]}'),
  ('exchange', 'mail-collab', '{}', 'Exchange / Outlook', 'Exchange / Outlook', 'mail', 1, '#0072C6', 'microsoft',
   '{"keywords":["exchange server","microsoft exchange","outlook"],"cpe":["microsoft:exchange_server","microsoft:outlook"]}'),
  ('vmware', 'virtualization', '{}', 'VMware', 'VMware', 'layers', 1, '#607078', 'vmware',
   '{"keywords":["vmware","esxi","vcenter","vsphere"],"cpe":["vmware:esxi","vmware:vcenter","vmware:workstation","vmware:fusion","broadcom:vmware"]}'),
  ('proxmox', 'virtualization', '{}', 'Proxmox / KVM', 'Proxmox / KVM', 'layers', 2, '#E57000', 'proxmox',
   '{"keywords":["proxmox","qemu","kvm"],"cpe":["proxmox:","qemu:"]}'),
  ('grafana', 'monitoring', '{}', 'Grafana / Prometheus', 'Grafana / Prometheus', 'monitoring', 1, '#F46800', 'grafana',
   '{"packages":["github.com/grafana/*","github.com/prometheus/*"],"keywords":["grafana","prometheus"],"cpe":["grafana:","prometheus:"],"repos":["grafana/grafana","prometheus/prometheus"]}'),
  -- AI
  ('langchain', 'ai-tools', '{python}', 'LangChain / LlamaIndex', 'LangChain / LlamaIndex', 'build', 1, '#1C3C3C', 'langchain-ai',
   '{"packages":["langchain*","langgraph*","langflow*","llama-index*","llama_index*","@langchain/*"],"keywords":["langchain","langgraph","langflow","llamaindex"],"cpe":["langchain:","langflow:"],"repos":["langchain-ai/langchain","run-llama/llama_index"]}'),
  ('mcp', 'ai-tools', '{}', 'MCP', 'MCP', 'hub', 2, '#6E56CF', 'modelcontextprotocol',
   '{"packages":["mcp","fastmcp","@modelcontextprotocol/*"],"keywords":["model context protocol","mcp servers?","mcp sunucu\\w*","mcp"]}'),
  ('ai-automation', 'ai-tools', '{}', 'n8n / Dify / LiteLLM', 'n8n / Dify / LiteLLM', 'build', 3, '#EA4B71', 'n8n-io',
   '{"packages":["n8n*","litellm","open-webui"],"keywords":["n8n","dify","litellm","open webui"],"cpe":["n8n:","langgenius:dify","litellm:","openwebui:"]}'),
  ('local-llm', 'open-models', '{}', 'Ollama / vLLM / llama.cpp', 'Ollama / vLLM / llama.cpp', 'memory', 1, '#FFB000', 'ollama',
   '{"packages":["ollama","vllm","llama-cpp-python"],"keywords":["ollama","vllm","llama\\.cpp","lm studio"],"cpe":["ollama:","vllm:","ggml:"],"repos":["ollama/ollama","vllm-project/vllm","ggml-org/llama.cpp"]}')
)
insert into public.categories (slug, parent_id, also_under, name_tr, name_en, icon, sort_order, color, logo_url, match_rules, strict)
select v.slug, p.id, v.under::text[], v.name_tr, v.name_en, v.icon, v.sort_order, v.color,
       case when v.logo = '' then null else 'https://github.com/' || v.logo || '.png?size=160' end,
       v.match_rules::jsonb, true
  from v
  join public.categories p on p.slug = v.parent_slug
on conflict (slug) do update set
  parent_id   = excluded.parent_id,
  also_under  = excluded.also_under,
  name_tr     = excluded.name_tr,
  name_en     = excluded.name_en,
  icon        = excluded.icon,
  sort_order  = excluded.sort_order,
  color       = excluded.color,
  logo_url    = excluded.logo_url,
  match_rules = excluded.match_rules,
  strict      = true,
  is_active   = true;

-- Existing topics that are part of a language. WordPress and the CMS group are left out of
-- PHP on purpose: they publish more advisories than everything else in PHP together.
update public.categories c set also_under = v.under
  from (values
    ('django',        '{python}'::text[]),
    ('flask-fastapi', '{python}'),
    ('pypi',          '{python}'),
    ('aspnet',        '{dotnet}'),
    ('efcore',        '{dotnet}'),
    ('maui',          '{dotnet}'),
    ('nuget',         '{dotnet}'),
    ('react',         '{javascript}'),
    ('nextjs',        '{javascript}'),
    ('angular',       '{javascript}'),
    ('vue',           '{javascript}'),
    ('svelte',        '{javascript}'),
    ('node-backend',  '{javascript,nodejs}'),
    ('electron',      '{javascript}'),
    ('build-tools',   '{javascript}'),
    ('npm',           '{javascript,nodejs}'),
    ('spring',        '{java}'),
    ('maven',         '{java}'),
    ('laravel',       '{php}'),
    ('symfony',       '{php}'),
    ('packagist',     '{php}'),
    ('go-modules',    '{go}'),
    ('crates',        '{rust}'),
    ('rails',         '{ruby}'),
    ('rubygems',      '{ruby}'),
    ('flutter',       '{dart}'),
    ('pub',           '{dart}'),
    ('swiftpm',       '{swift}'),
    ('hex',           '{elixir}')
  ) as v(slug, under)
 where c.slug = v.slug;

update public.categories set strict = true
 where slug in ('kev', 'cms', 'react', 'nextjs', 'angular', 'vue', 'svelte', 'node-backend', 'electron',
                'spring', 'django', 'flask-fastapi', 'rails', 'laravel', 'symfony', 'flutter', 'efcore', 'maui',
                'openai', 'anthropic', 'google-ai', 'meta-ai', 'microsoft-ai', 'xai', 'mistral', 'deepseek',
                'qwen', 'nvidia-ai');

-- ---------------------------------------------------------------------
-- category_slugs order: the narrowest topic first, it names and illustrates the card
-- ---------------------------------------------------------------------
create or replace function public.item_category_slugs(p_item_id bigint)
returns text[]
language sql
stable
set search_path = ''
as $$
  select coalesce(array_agg(c.slug order by (p.slug is not distinct from 'general'), (p.parent_id is null),
                                            p.sort_order, c.sort_order, c.slug), '{}')
    from public.item_categories ic
    join public.categories c on c.id = ic.category_id
    left join public.categories p on p.id = c.parent_id
   where ic.item_id = p_item_id;
$$;

-- ---------------------------------------------------------------------
-- category_tree: a topic with everything below it
-- ---------------------------------------------------------------------
create or replace function public.category_tree(p_ids bigint[])
returns setof bigint
language sql
stable
set search_path = ''
as $$
  with recursive cats as (
    select c.id, c.slug from public.categories c where c.id = any (p_ids)
    union
    select c.id, c.slug
      from public.categories c
      join cats on c.parent_id = cats.id or cats.slug = any (c.also_under)
  )
  select id from cats;
$$;

grant execute on function public.category_tree(bigint[]) to anon, authenticated, service_role;

-- ---------------------------------------------------------------------
-- feed: as in 0005, on category_tree
-- ---------------------------------------------------------------------
create or replace function public.feed(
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
  with cats as materialized (
    select t.id from public.category_tree(p_category_ids) as t(id)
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

-- ---------------------------------------------------------------------
-- search_facets: result counts for the search filters.
--   kind 'type': per item type, within the chosen topics
--   kind 'category': per topic slug, within the chosen types
-- The text condition must match feed().
-- ---------------------------------------------------------------------
create or replace function public.search_facets(
  p_query        text,
  p_category_ids bigint[] default null,
  p_types        public.item_type[] default null
)
returns table (kind text, key text, n bigint)
language sql
stable
security invoker
set search_path = ''
as $$
  with cats as materialized (
    select t.id from public.category_tree(p_category_ids) as t(id)
  ),
  q as (
    select nullif(trim(p_query), '') as text,
           '%' || replace(replace(replace(trim(coalesce(p_query, '')), '\', '\\'), '%', '\%'), '_', '\_') || '%' as pattern
  ),
  hits as materialized (
    select i.id, i.type, i.category_slugs,
           (p_category_ids is null
            or exists (select 1 from public.item_categories ic
                       where ic.item_id = i.id and ic.category_id in (select id from cats))) as in_topic
      from public.items i, q
     where not i.hidden
       and q.text is not null
       and (i.search @@ websearch_to_tsquery('simple', q.text)
            or i.identifiers @> array[upper(q.text)]
            or i.category_slugs @> array[lower(q.text)]
            or (length(q.text) >= 3 and (i.title_en ilike q.pattern or i.title_tr ilike q.pattern)))
  )
  select 'type', h.type::text, count(*) from hits h where h.in_topic group by h.type
  union all
  (select 'category', s.slug, count(*)
     from hits h, unnest(h.category_slugs) as s(slug)
    where p_types is null or h.type = any (p_types)
    group by s.slug
    order by count(*) desc, s.slug
    limit 40);
$$;

revoke execute on function public.search_facets(text, bigint[], public.item_type[]) from public;
grant  execute on function public.search_facets(text, bigint[], public.item_type[]) to anon, authenticated, service_role;

-- ---------------------------------------------------------------------
-- items_to_notify: as in 0005, also_under topics count as parents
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
    select ic.item_id, c.id, c.slug, c.parent_id, c.also_under
      from public.item_categories ic
      join public.categories c on c.id = ic.category_id
     where ic.item_id in (select id from pending)
    union
    select t.item_id, p.id, p.slug, p.parent_id, p.also_under
      from cat_tree t
      join public.categories p on p.id = t.parent_id or p.slug = any (t.also_under)
  )
  select p.id, p.type, p.severity, p.is_kev, p.title_en, p.title_tr, p.summary_en, p.summary_tr,
         coalesce((select array_agg(distinct t.slug) from cat_tree t where t.item_id = p.id), '{}')
    from pending p;
$$;

revoke execute on function public.items_to_notify(int) from public, anon, authenticated;
grant  execute on function public.items_to_notify(int) to service_role;

-- ---------------------------------------------------------------------
-- apply_enrichment: as in 0005, but strict topics need evidence in the source text
-- ---------------------------------------------------------------------
create or replace function public.apply_enrichment(p_items jsonb)
returns int
language plpgsql
security definer
set search_path = ''
as $$
declare
  r jsonb;
  n int := 0;
  v_source text;
begin
  for r in select * from jsonb_array_elements(p_items)
  loop
    -- The original wording, read before the AI title replaces it.
    select i.title_en || E'\n' || coalesce(i.raw_description, '') into v_source
      from public.items i where i.id = (r ->> 'id')::bigint;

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
    select i.id, c.id
      from public.categories c
      join public.items i on i.id = (r ->> 'id')::bigint
     where c.slug in (select jsonb_array_elements_text(coalesce(r -> 'category_slugs', '[]'::jsonb)))
       and case when c.slug = 'kev' then i.is_kev
                when c.strict       then public.rule_names(c.match_rules, v_source)
                                         or public.rule_has_package(c.match_rules, i.affected)
                else true end
    on conflict do nothing;

    n := n + 1;
  end loop;
  return n;
end;
$$;

revoke execute on function public.apply_enrichment(jsonb) from public, anon, authenticated;
grant  execute on function public.apply_enrichment(jsonb) to service_role;

-- ---------------------------------------------------------------------
-- Backfill
-- ---------------------------------------------------------------------
-- 1. Wrong product tags on vulnerabilities. The removed pairs are kept so this can be undone:
--      insert into public.item_categories select item_id, category_id from public.removed_item_categories on conflict do nothing;
create table if not exists public.removed_item_categories (
  item_id     bigint not null references public.items (id) on delete cascade,
  category_id bigint not null references public.categories (id) on delete cascade,
  removed_at  timestamptz not null default now(),
  primary key (item_id, category_id)
);
alter table public.removed_item_categories enable row level security;  -- no policies: service role only

with wrong as (
  select ic.item_id, ic.category_id
    from public.item_categories ic
    join public.categories c on c.id = ic.category_id and c.strict
    join public.items i on i.id = ic.item_id and i.type = 'vuln'
   where case when c.slug = 'kev' then not i.is_kev
              else not public.rule_names(c.match_rules, i.title_en || E'\n' || coalesce(i.raw_description, ''))
                   and not public.rule_has_package(c.match_rules, i.affected) end
), kept as (
  insert into public.removed_item_categories (item_id, category_id)
  select item_id, category_id from wrong
  on conflict do nothing
)
delete from public.item_categories ic
 using wrong w
 where ic.item_id = w.item_id and ic.category_id = w.category_id;

-- 2. Tag what is already stored with the new sub-topics. Like the collector: known packages decide
--    on their own; without them the text does.
-- One topic at a time, so each regular expression is compiled once.
do $$
declare
  c record;
begin
  for c in
    select x.id, x.match_rules,
           '(?<!\w)(?:' || (select string_agg(k, '|') from jsonb_array_elements_text(x.match_rules -> 'keywords') k) || ')(?!\w)' as re
      from public.categories x
      join public.categories p on p.id = x.parent_id
     where p.parent_id is not null or x.slug = 'django'
  loop
    insert into public.item_categories (item_id, category_id)
    select i.id, c.id
      from public.items i
     where i.title_en ~* c.re
        or ((i.type <> 'vuln' or i.affected = '[]'::jsonb) and left(i.raw_description, 2500) ~* c.re)
        or (i.affected <> '[]'::jsonb and public.rule_has_package(c.match_rules, i.affected))
    on conflict do nothing;
  end loop;
end;
$$;

-- 3. New order of category_slugs for items the triggers above did not touch.
update public.items i set category_slugs = public.item_category_slugs(i.id)
 where i.category_slugs is distinct from public.item_category_slugs(i.id);
