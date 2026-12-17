-- =====================================================================
-- PatchPulse — category seed
-- match_rules keys (used by the collector's rule-based classifier):
--   keywords   : case-insensitive regex fragments, matched on word boundaries
--   ecosystems : GitHub Advisory / OSV ecosystem names (npm, pip, nuget, ...)
--   packages   : package names; a trailing * means prefix match
--   cpe        : "vendor:product" or "vendor:" prefixes from NVD CPE data
--   repos      : GitHub "owner/name" of release feeds
-- =====================================================================

-- Top level -----------------------------------------------------------
insert into public.categories (slug, name_tr, name_en, icon, sort_order) values
  ('general',    'Genel',                'General',          'public',        10),
  ('languages',  'Programlama Dilleri',  'Languages',        'code',          20),
  ('frameworks', 'Framework & Kütüphane','Frameworks & Libraries', 'widgets', 30),
  ('ai',         'Yapay Zeka',           'AI',               'auto_awesome',  40),
  ('os',         'İşletim Sistemleri',   'Operating Systems','computer',      50),
  ('infra',      'Altyapı',              'Infrastructure',   'dns',           60);

-- Children ------------------------------------------------------------
insert into public.categories (slug, parent_id, name_tr, name_en, icon, sort_order, match_rules)
select v.slug, p.id, v.name_tr, v.name_en, v.icon, v.sort_order, v.match_rules::jsonb
from (values
  -- General
  ('kev',       'general', 'Aktif Sömürülen Açıklar', 'Actively Exploited', 'warning', 1,
   '{}'),
  ('breaches',  'general', 'Hack & Veri Sızıntıları', 'Hacks & Breaches', 'report', 2,
   '{"keywords":["data breach","breached","ransomware","leaked data","hacked","veri sızıntısı","fidye yazılımı"]}'),

  -- Languages
  ('dotnet',     'languages', '.NET / C#', '.NET / C#', 'code', 1,
   '{"ecosystems":["nuget"],"keywords":["\\.net","asp\\.net","c#","nuget","blazor","entity framework"],"cpe":["microsoft:.net","microsoft:asp.net"],"repos":["dotnet/runtime","dotnet/aspnetcore","dotnet/sdk"]}'),
  ('javascript', 'languages', 'JavaScript / TypeScript', 'JavaScript / TypeScript', 'javascript', 2,
   '{"ecosystems":["npm"],"keywords":["javascript","typescript","npm","deno","bun runtime"],"repos":["microsoft/typescript","denoland/deno","oven-sh/bun"]}'),
  ('nodejs',     'languages', 'Node.js', 'Node.js', 'javascript', 3,
   '{"keywords":["node\\.js","nodejs"],"cpe":["nodejs:node.js"],"repos":["nodejs/node"]}'),
  ('python',     'languages', 'Python', 'Python', 'code', 4,
   '{"ecosystems":["pip","pypi"],"keywords":["python","pypi","cpython"],"cpe":["python:python"],"repos":["python/cpython"]}'),
  ('java',       'languages', 'Java / Kotlin', 'Java / Kotlin', 'coffee', 5,
   '{"ecosystems":["maven"],"keywords":["java","jdk","openjdk","kotlin","gradle","apache maven"],"cpe":["oracle:jdk","oracle:jre","oracle:openjdk"],"repos":["jetbrains/kotlin"]}'),
  ('go',         'languages', 'Go', 'Go', 'code', 6,
   '{"ecosystems":["go"],"keywords":["golang"],"cpe":["golang:go"],"repos":["golang/go"]}'),
  ('rust',       'languages', 'Rust', 'Rust', 'code', 7,
   '{"ecosystems":["rust","crates.io"],"keywords":["rust","crates\\.io"],"repos":["rust-lang/rust"]}'),
  ('php',        'languages', 'PHP', 'PHP', 'code', 8,
   '{"ecosystems":["composer","packagist"],"keywords":["php"],"cpe":["php:php"]}'),
  ('ruby',       'languages', 'Ruby', 'Ruby', 'diamond', 9,
   '{"ecosystems":["rubygems"],"keywords":["ruby","rubygems","ruby on rails"],"cpe":["ruby-lang:ruby","rubyonrails:"]}'),
  ('swift',      'languages', 'Swift', 'Swift', 'code', 10,
   '{"ecosystems":["swift","swifturl"],"keywords":["swift"]}'),
  ('dart',       'languages', 'Dart', 'Dart', 'code', 11,
   '{"ecosystems":["pub"],"keywords":["dart"]}'),
  ('cpp',        'languages', 'C / C++', 'C / C++', 'code', 12,
   '{"keywords":["c\\+\\+","glibc","gcc","llvm","clang"]}'),

  -- Frameworks
  ('react',      'frameworks', 'React / React Native', 'React / React Native', 'widgets', 1,
   '{"packages":["react","react-dom","react-native","react-server-dom-*"],"keywords":["react\\.js","reactjs","react native","react server components"],"repos":["facebook/react"]}'),
  ('nextjs',     'frameworks', 'Next.js', 'Next.js', 'widgets', 2,
   '{"packages":["next"],"keywords":["next\\.js","nextjs"],"repos":["vercel/next.js"]}'),
  ('angular',    'frameworks', 'Angular', 'Angular', 'widgets', 3,
   '{"packages":["@angular/*"],"keywords":["angular"],"repos":["angular/angular"]}'),
  ('vue',        'frameworks', 'Vue', 'Vue', 'widgets', 4,
   '{"packages":["vue","nuxt"],"keywords":["vue\\.js","vuejs","nuxt"],"repos":["vuejs/core"]}'),
  ('spring',     'frameworks', 'Spring', 'Spring', 'widgets', 5,
   '{"packages":["org.springframework*"],"keywords":["spring framework","spring boot","spring security","spring cloud"],"cpe":["vmware:spring","pivotal_software:spring"],"repos":["spring-projects/spring-boot","spring-projects/spring-framework"]}'),
  ('django',     'frameworks', 'Django', 'Django', 'widgets', 6,
   '{"packages":["django"],"keywords":["django"],"cpe":["djangoproject:django"]}'),
  ('laravel',    'frameworks', 'Laravel', 'Laravel', 'widgets', 7,
   '{"packages":["laravel/*"],"keywords":["laravel"],"repos":["laravel/framework"]}'),
  ('flutter',    'frameworks', 'Flutter', 'Flutter', 'flutter_dash', 8,
   '{"keywords":["flutter"],"repos":["flutter/flutter"]}'),
  ('wordpress',  'frameworks', 'WordPress', 'WordPress', 'web', 9,
   '{"ecosystems":[],"packages":["wordpress/*","wpackagist-plugin/*"],"keywords":["wordpress","wp plugin"],"cpe":["wordpress:"]}'),

  -- AI
  ('openai',      'ai', 'OpenAI', 'OpenAI', 'auto_awesome', 1,
   '{"keywords":["openai","chatgpt","gpt-\\d[\\w.-]*","sora","codex"],"repos":["openai/openai-python","openai/openai-node"]}'),
  ('anthropic',   'ai', 'Anthropic', 'Anthropic', 'auto_awesome', 2,
   '{"keywords":["anthropic","claude"],"repos":["anthropics/anthropic-sdk-python"]}'),
  ('google-ai',   'ai', 'Google AI', 'Google AI', 'auto_awesome', 3,
   '{"keywords":["gemini","gemma","deepmind","google ai studio","vertex ai"]}'),
  ('meta-ai',     'ai', 'Meta AI', 'Meta AI', 'auto_awesome', 4,
   '{"keywords":["llama \\d","llama\\d","meta ai"]}'),
  ('mistral',     'ai', 'Mistral', 'Mistral', 'auto_awesome', 5,
   '{"keywords":["mistral ai","mistral","mixtral"]}'),
  ('open-models', 'ai', 'Açık Kaynak Modeller', 'Open Models', 'hub', 6,
   '{"keywords":["hugging face","huggingface","ollama","deepseek","qwen","open-weight","open weights"],"repos":["ollama/ollama","huggingface/transformers","ggml-org/llama.cpp"]}'),
  ('ai-tools',    'ai', 'AI Araçları', 'AI Tools', 'build', 7,
   '{"packages":["langchain*","llama-index*"],"keywords":["github copilot","langchain","llamaindex","model context protocol","mcp server","ai agent"],"repos":["langchain-ai/langchain"]}'),

  -- Operating systems
  ('windows',    'os', 'Windows', 'Windows', 'window', 1,
   '{"keywords":["windows","patch tuesday","microsoft exchange","sharepoint","active directory"],"cpe":["microsoft:windows","microsoft:exchange_server","microsoft:sharepoint"]}'),
  ('linux',      'os', 'Linux', 'Linux', 'terminal', 2,
   '{"keywords":["linux","ubuntu","debian","red hat","rhel","fedora","suse","openssh","sudo"],"cpe":["linux:linux_kernel","canonical:","debian:","redhat:","openbsd:openssh"]}'),
  ('apple',      'os', 'macOS / iOS', 'macOS / iOS', 'phone_iphone', 3,
   '{"keywords":["macos","ios","ipados","iphone","safari","webkit","xcode"],"cpe":["apple:"]}'),
  ('android',    'os', 'Android', 'Android', 'android', 4,
   '{"keywords":["android"],"cpe":["google:android"]}'),

  -- Infrastructure
  ('containers', 'infra', 'Docker / Kubernetes', 'Docker / Kubernetes', 'view_in_ar', 1,
   '{"keywords":["docker","kubernetes","k8s","containerd","helm","runc"],"cpe":["docker:","kubernetes:","linuxfoundation:runc"],"repos":["kubernetes/kubernetes","moby/moby"]}'),
  ('cloud',      'infra', 'Bulut', 'Cloud', 'cloud', 2,
   '{"keywords":["aws","amazon web services","azure","google cloud","gcp","cloudflare","oracle cloud"]}'),
  ('databases',  'infra', 'Veritabanları', 'Databases', 'storage', 3,
   '{"packages":["pg","mysql2","mongodb","redis"],"keywords":["postgresql","postgres","mysql","mariadb","sql server","mongodb","redis","elasticsearch","sqlite","oracle database"],"cpe":["postgresql:","oracle:mysql","mariadb:","mongodb:","redis:","elastic:elasticsearch","microsoft:sql_server"]}'),
  ('web-servers','infra', 'Web Sunucuları', 'Web Servers', 'language', 4,
   '{"keywords":["nginx","apache http server","httpd","tomcat","\\biis\\b","caddy","openssl"],"cpe":["f5:nginx","nginx:","apache:http_server","apache:tomcat","openssl:openssl"]}'),
  ('network',    'infra', 'Ağ Cihazları & VPN', 'Network & VPN', 'router', 5,
   '{"keywords":["cisco","fortinet","fortigate","fortios","palo alto","pan-os","juniper","sonicwall","ivanti","citrix","netscaler","mikrotik","zyxel","f5 big-ip","vpn"],"cpe":["cisco:","fortinet:","paloaltonetworks:","juniper:","sonicwall:","ivanti:","citrix:","mikrotik:","zyxel:","f5:big-ip"]}'),
  ('browsers',   'infra', 'Tarayıcılar', 'Browsers', 'public', 6,
   '{"keywords":["chrome","chromium","firefox","microsoft edge","brave browser"],"cpe":["google:chrome","mozilla:firefox","microsoft:edge"]}')
) as v(slug, parent_slug, name_tr, name_en, icon, sort_order, match_rules)
join public.categories p on p.slug = v.parent_slug;
