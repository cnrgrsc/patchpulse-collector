"""RSS / Atom feeds: security news, AI announcements, vendor patches and GitHub releases."""
from __future__ import annotations

import calendar
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import feedparser
import httpx

from ..models import RawItem, strip_html, utcnow
from .base import parse_dt

log = logging.getLogger(__name__)

# Pre-release tags come in many shapes: "v1.0.0-beta.2", "3.16.0a3" (CPython), "php-8.6.1RC1",
# "4.1.0-preview2" (Ruby), "3.15.0-269.0.dev" (Dart), "Insiders", "rc1".
PRERELEASE_RE = re.compile(
    r"(?i)\b(alpha|beta|rc\d*|preview|canary|nightly|dev\d*|insiders|experimental)\b"
    r"|[-.](rc|alpha|beta|canary|next|nightly|preview|dev|pre)[.\d]*"
    r"|\d(a|b|rc)\d+\b"
)
BRANCH_PREFIX_RE = re.compile(r"^\[[^\]]*\]\s*")
# A GitHub release must carry a real version ("1.2", "go1.27.5"). Tag feeds otherwise flood the
# feed with CI tags ("ciflow/xpu/209843"), nightly builds ("b13403") and dated snapshots.
VERSION_RE = re.compile(r"\d+\.\d+")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
IMG_TAG_RE = re.compile(r"""<img[^>]+src=["']([^"']+)["']""", re.IGNORECASE)
IMG_EXT_RE = re.compile(r"\.(jpe?g|png|webp|gif)(\?|$)", re.IGNORECASE)
# Tracking pixels, emoji and avatars inside article bodies are not useful cover images.
IMG_SKIP_RE = re.compile(r"(?i)(feedburner|pixel|tracking|emoji|gravatar|1x1|spacer|badge|shields\.io|/avatars?/)")

# General tech sites also run film / TV / game-review pieces. Those are dropped before they
# reach the feed (and the AI queue). Only applied to `general` feeds: on a security site
# "film school hacked" is a real breach story.
ENTERTAINMENT_URL_RE = re.compile(r"(?i)/(entertainment|culture|tv|television|film|films|movies?|streaming)/")
ENTERTAINMENT_TITLE_RE = re.compile(
    r"(?i)\b("
    r"film(i|ler|leri|lerin|in)?|dizi(si|ler|leri|lerin)|sezon(u|un)?|fragman(ı|i)?|vizyon\w*|"
    r"izleme sırası|oyuncu kadrosu|belgesel\w*|gişe\w*|"
    r"movies?|films?|tv (show|series)|season \d+|episodes?|trailer|box office|showrunner|sitcom|"
    r"documentary|anime|netflix|disney\+?|hbo( max)?|prime video|apple tv\+|marvel|avengers|"
    r"star wars|rotten tomatoes|oscars?|emmys?"
    r")\b"
)


def is_entertainment(title: str, url: str | None) -> bool:
    return bool(ENTERTAINMENT_URL_RE.search(url or "") or ENTERTAINMENT_TITLE_RE.search(title))


@dataclass(frozen=True)
class FeedConfig:
    key: str
    name: str
    url: str
    kind: str  # item type: news | ai | release | patch | vuln
    categories: tuple[str, ...] = ()
    repo: str | None = None
    skip_prereleases: bool = True
    max_items: int = 30
    # Vendor advisory feeds with exactly one CVE per entry: use it as the identifier so the
    # entry merges with the same CVE from NVD instead of appearing twice.
    cve_from_title: bool = False
    # General tech news site that mixes in entertainment: see is_entertainment.
    general: bool = False


def gh(repo: str, name: str, *categories: str) -> FeedConfig:
    return FeedConfig(
        key=f"gh:{repo.lower()}",
        name=name,
        url=f"https://github.com/{repo}/releases.atom",
        kind="release",
        categories=categories,
        repo=repo.lower(),
        max_items=15,
    )


def news(key: str, name: str, url: str, *categories: str, max_items: int = 30, general: bool = False) -> FeedConfig:
    return FeedConfig(key, name, url, "news", categories, max_items=max_items, general=general)


def ai(key: str, name: str, url: str, *categories: str) -> FeedConfig:
    return FeedConfig(key, name, url, "ai", categories)


def patch(key: str, name: str, url: str, *categories: str, max_items: int = 30) -> FeedConfig:
    return FeedConfig(key, name, url, "patch", categories, max_items=max_items)


def blog(key: str, name: str, url: str, *categories: str) -> FeedConfig:
    """Official language / framework blogs: mostly release announcements."""
    return FeedConfig(key, name, url, "release", categories, skip_prereleases=False, max_items=20)


FEEDS: list[FeedConfig] = [
    # --- Security news (type may be refined to breach/vuln/patch by AI) -------
    news("bleepingcomputer", "BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    news("thehackernews", "The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    news("securityweek", "SecurityWeek", "https://www.securityweek.com/feed/"),
    news("krebs", "Krebs on Security", "https://krebsonsecurity.com/feed/"),
    news("darkreading", "Dark Reading", "https://www.darkreading.com/rss.xml"),
    news("therecord", "The Record", "https://therecord.media/feed"),
    news("securityaffairs", "Security Affairs", "https://securityaffairs.com/feed"),
    news("helpnetsecurity", "Help Net Security", "https://www.helpnetsecurity.com/feed/"),
    news("welivesecurity", "ESET WeLiveSecurity", "https://www.welivesecurity.com/en/rss/feed/"),
    news("sans-isc", "SANS Internet Storm Center", "https://isc.sans.edu/rssfeed_full.xml"),
    news("project-zero", "Google Project Zero", "https://googleprojectzero.blogspot.com/feeds/posts/default", "zero-day"),
    news("databreaches", "DataBreaches.net", "https://databreaches.net/feed/", "breaches"),
    news("socket-blog", "Socket (supply chain)", "https://socket.dev/api/blog/feed.atom", "supply-chain"),
    news("siberbulten", "Siber Bülten", "https://siberbulten.com/feed/", "turkey"),

    # --- Tech & developer news (the "Tech News" topic) ------------------------------
    # High-volume sites are capped so they don't crowd out security items in the AI queue.
    news("arstechnica", "Ars Technica", "https://feeds.arstechnica.com/arstechnica/index", "tech-news", max_items=15, general=True),
    news("theverge", "The Verge", "https://www.theverge.com/rss/index.xml", "tech-news", max_items=10, general=True),
    news("techcrunch", "TechCrunch", "https://techcrunch.com/feed/", "tech-news", max_items=15, general=True),
    news("hn-frontpage", "Hacker News (250+ points)", "https://hnrss.org/frontpage?points=250", "dev-community", max_items=15),
    news("infoq", "InfoQ", "https://feed.infoq.com/", "dev-community", max_items=15),
    news("github-blog", "The GitHub Blog", "https://github.blog/feed/", "dev-community", "git-platforms", max_items=10),
    news("stackoverflow-blog", "Stack Overflow Blog", "https://stackoverflow.blog/feed/", "dev-community", max_items=10),
    news("pragmatic-engineer", "The Pragmatic Engineer", "https://newsletter.pragmaticengineer.com/feed", "dev-community", max_items=10),
    news("webtekno", "Webtekno", "https://www.webtekno.com/rss.xml", "tech-tr", max_items=12, general=True),
    news("shiftdelete", "ShiftDelete.Net", "https://shiftdelete.net/feed", "tech-tr", max_items=12, general=True),
    news("donanimhaber", "DonanımHaber", "https://www.donanimhaber.com/rss/tum/", "tech-tr", max_items=12, general=True),
    news("bthaber", "BThaber", "https://www.bthaber.com/feed/", "tech-tr", max_items=10, general=True),

    # --- Government / CERT advisories -------------------------------------------
    patch("cisa-advisories", "CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml", max_items=40),
    patch("certcc", "CERT/CC Vulnerability Notes", "https://kb.cert.org/vuls/atomfeed"),

    # --- Vendor patches / advisories --------------------------------------------
    FeedConfig("msrc-update-guide", "Microsoft Security Update Guide", "https://api.msrc.microsoft.com/update-guide/rss",
               "vuln", max_items=80, cve_from_title=True),
    patch("chrome-releases", "Chrome Releases", "https://chromereleases.googleblog.com/feeds/posts/default", "browsers"),
    patch("ubuntu-usn", "Ubuntu Security Notices", "https://ubuntu.com/security/notices/rss.xml", "linux", max_items=40),
    patch("debian-dsa", "Debian Security Advisories", "https://www.debian.org/security/dsa", "linux", max_items=40),
    patch("cisco-psirt", "Cisco Security Advisories", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", "network"),
    patch("fortinet-psirt", "Fortinet PSIRT", "https://filestore.fortinet.com/fortiguard/rss/ir.xml", "network"),
    patch("paloalto-psirt", "Palo Alto Networks Security Advisories", "https://security.paloaltonetworks.com/rss.xml", "network"),
    patch("aws-bulletins", "AWS Security Bulletins", "https://aws.amazon.com/security/security-bulletins/rss/feed/", "cloud"),
    patch("gitlab-security", "GitLab Security Releases", "https://about.gitlab.com/security-releases.xml", "git-platforms"),
    patch("jenkins-security", "Jenkins Security Advisories", "https://www.jenkins.io/security/advisories/rss.xml", "ci-cd"),
    patch("drupal-security", "Drupal Security Advisories", "https://www.drupal.org/security/rss.xml", "cms"),
    patch("nodejs-security", "Node.js Security Releases", "https://nodejs.org/en/feed/vulnerability.xml", "nodejs"),

    # --- Language & platform blogs (release announcements) ------------------------
    blog("dotnet-blog", ".NET Blog", "https://devblogs.microsoft.com/dotnet/feed/", "dotnet"),
    blog("nuget-blog", "NuGet Blog", "https://devblogs.microsoft.com/nuget/feed/", "nuget", "dotnet"),
    blog("visualstudio-blog", "Visual Studio Blog", "https://devblogs.microsoft.com/visualstudio/feed/", "ide"),
    blog("typescript-blog", "TypeScript Blog", "https://devblogs.microsoft.com/typescript/feed/", "javascript"),
    blog("nodejs-blog", "Node.js Blog", "https://nodejs.org/en/feed/blog.xml", "nodejs"),
    blog("python-blog", "Python Insider", "https://blog.python.org/rss.xml", "python"),
    blog("go-blog", "The Go Blog", "https://go.dev/blog/feed.atom", "go"),
    blog("rust-blog", "Rust Blog", "https://blog.rust-lang.org/feed.xml", "rust"),
    blog("inside-java", "Inside Java", "https://inside.java/feed.xml", "java"),
    blog("kotlin-blog", "Kotlin Blog", "https://blog.jetbrains.com/kotlin/feed/", "kotlin"),
    blog("swift-blog", "Swift.org", "https://www.swift.org/atom.xml", "swift"),
    blog("php-releases", "PHP Releases", "https://www.php.net/releases/feed.php", "php"),
    blog("ruby-news", "Ruby News", "https://www.ruby-lang.org/en/feeds/news.rss", "ruby"),
    blog("django-blog", "Django Weblog", "https://www.djangoproject.com/rss/weblog/", "django"),
    blog("postgresql-news", "PostgreSQL News", "https://www.postgresql.org/news.rss", "databases"),
    blog("wordpress-news", "WordPress News", "https://wordpress.org/news/feed/", "wordpress"),
    blog("github-changelog", "GitHub Changelog", "https://github.blog/changelog/feed/", "git-platforms"),
    blog("android-dev", "Android Developers Blog", "https://android-developers.googleblog.com/feeds/posts/default", "android"),
    blog("apple-dev", "Apple Developer News", "https://developer.apple.com/news/rss/news.rss", "apple"),
    blog("kubernetes-blog", "Kubernetes Blog", "https://kubernetes.io/feed.xml", "containers"),
    blog("docker-blog", "Docker Blog", "https://www.docker.com/blog/feed/", "containers"),
    blog("cloudflare-blog", "Cloudflare Blog", "https://blog.cloudflare.com/rss/", "cloud"),
    blog("dart-blog", "Dart Blog", "https://medium.com/feed/dartlang", "dart"),
    blog("flutter-blog", "Flutter Blog", "https://medium.com/feed/flutter", "flutter"),
    blog("java-devblog", "Microsoft for Java Developers", "https://devblogs.microsoft.com/java/feed/", "java"),
    blog("react-blog", "React Blog", "https://react.dev/rss.xml", "react"),
    blog("angular-blog", "Angular Blog", "https://blog.angular.dev/feed", "angular"),
    blog("vue-blog", "Vue.js Blog", "https://blog.vuejs.org/feed.rss", "vue"),
    blog("nextjs-blog", "Next.js Blog", "https://nextjs.org/feed.xml", "nextjs"),

    # --- AI ---------------------------------------------------------------------------
    ai("openai-news", "OpenAI News", "https://openai.com/news/rss.xml", "openai"),
    ai("google-ai-blog", "Google AI Blog", "https://blog.google/technology/ai/rss/", "google-ai"),
    ai("deepmind-blog", "Google DeepMind", "https://deepmind.google/blog/rss.xml", "google-ai"),
    ai("huggingface-blog", "Hugging Face Blog", "https://huggingface.co/blog/feed.xml", "open-models"),
    ai("nvidia-blog", "NVIDIA Blog", "https://blogs.nvidia.com/feed/", "nvidia-ai"),
    ai("aws-ml-blog", "AWS Machine Learning Blog", "https://aws.amazon.com/blogs/machine-learning/feed/"),
    ai("techcrunch-ai", "TechCrunch AI", "https://techcrunch.com/category/artificial-intelligence/feed/"),
    ai("verge-ai", "The Verge AI", "https://www.theverge.com/rss/ai-artificial-intelligence/index.xml"),
    ai("simonwillison", "Simon Willison", "https://simonwillison.net/atom/everything/"),
    ai("mistral-news", "Mistral AI News", "https://mistral.ai/rss.xml", "mistral"),
    ai("google-developers", "Google Developers Blog", "https://developers.googleblog.com/feeds/posts/default", "google-ai"),
    ai("the-decoder", "The Decoder", "https://the-decoder.com/feed/"),
    ai("mit-tr-ai", "MIT Technology Review AI", "https://www.technologyreview.com/topic/artificial-intelligence/feed"),

    # --- GitHub releases: languages & runtimes ---------------------------------------
    gh("nodejs/node", "Node.js", "nodejs"),
    gh("microsoft/TypeScript", "TypeScript", "javascript"),
    gh("denoland/deno", "Deno", "javascript"),
    gh("oven-sh/bun", "Bun", "javascript"),
    gh("dotnet/runtime", ".NET Runtime", "dotnet"),
    gh("dotnet/sdk", ".NET SDK", "dotnet"),
    gh("dotnet/aspnetcore", "ASP.NET Core", "dotnet", "aspnet"),
    gh("dotnet/efcore", "Entity Framework Core", "dotnet", "efcore"),
    gh("dotnet/maui", ".NET MAUI", "dotnet", "maui"),
    gh("PowerShell/PowerShell", "PowerShell", "powershell"),
    gh("rust-lang/rust", "Rust", "rust"),
    gh("JetBrains/kotlin", "Kotlin", "kotlin"),
    gh("swiftlang/swift", "Swift", "swift"),
    gh("scala/scala", "Scala", "scala"),
    gh("elixir-lang/elixir", "Elixir", "elixir"),
    # Tag-only repos: the Atom feed lists tags, so PRERELEASE_RE must catch "a3" / "RC1" / "-preview2".
    gh("python/cpython", "Python", "python"),
    gh("golang/go", "Go", "go"),
    gh("php/php-src", "PHP", "php"),
    gh("ruby/ruby", "Ruby", "ruby"),
    gh("erlang/otp", "Erlang/OTP", "elixir"),

    # --- GitHub releases: frameworks ----------------------------------------------------
    gh("facebook/react", "React", "react"),
    gh("facebook/react-native", "React Native", "react"),
    gh("vercel/next.js", "Next.js", "nextjs"),
    gh("angular/angular", "Angular", "angular"),
    gh("vuejs/core", "Vue", "vue"),
    gh("nuxt/nuxt", "Nuxt", "vue"),
    gh("sveltejs/svelte", "Svelte", "svelte"),
    gh("sveltejs/kit", "SvelteKit", "svelte"),
    gh("expressjs/express", "Express", "node-backend"),
    gh("nestjs/nest", "NestJS", "node-backend"),
    gh("fastify/fastify", "Fastify", "node-backend"),
    gh("electron/electron", "Electron", "electron"),
    gh("vitejs/vite", "Vite", "build-tools"),
    gh("webpack/webpack", "webpack", "build-tools"),
    gh("spring-projects/spring-boot", "Spring Boot", "spring"),
    gh("spring-projects/spring-framework", "Spring Framework", "spring"),
    gh("fastapi/fastapi", "FastAPI", "flask-fastapi"),
    gh("pallets/flask", "Flask", "flask-fastapi"),
    gh("rails/rails", "Ruby on Rails", "rails"),
    gh("laravel/framework", "Laravel", "laravel"),
    gh("symfony/symfony", "Symfony", "symfony"),
    gh("flutter/flutter", "Flutter", "flutter"),

    # --- GitHub releases: infrastructure & dev tools ---------------------------------
    gh("kubernetes/kubernetes", "Kubernetes", "containers"),
    gh("moby/moby", "Docker Engine (Moby)", "containers"),
    gh("docker/compose", "Docker Compose", "containers"),
    gh("helm/helm", "Helm", "containers"),
    gh("containerd/containerd", "containerd", "containers"),
    gh("nginx/nginx", "nginx", "web-servers"),
    gh("openssl/openssl", "OpenSSL", "web-servers"),
    gh("curl/curl", "curl", "web-servers"),
    gh("redis/redis", "Redis", "databases"),
    gh("grafana/grafana", "Grafana", "monitoring"),
    gh("prometheus/prometheus", "Prometheus", "monitoring"),
    gh("keycloak/keycloak", "Keycloak", "identity"),
    gh("hashicorp/terraform", "Terraform", "iac"),
    gh("opentofu/opentofu", "OpenTofu", "iac"),
    gh("ansible/ansible", "Ansible", "iac"),
    gh("argoproj/argo-cd", "Argo CD", "ci-cd"),
    gh("microsoft/vscode", "VS Code", "ide"),
    gh("git-for-windows/git", "Git for Windows", "git-platforms"),
    gh("microsoft/playwright", "Playwright", "api-tools"),

    # --- GitHub releases: AI -------------------------------------------------------------
    gh("ollama/ollama", "Ollama", "open-models"),
    gh("huggingface/transformers", "Transformers", "open-models"),
    # llama.cpp is left out: it only publishes numbered builds (b13403, ...), dozens a day.
    gh("vllm-project/vllm", "vLLM", "open-models"),
    gh("langchain-ai/langchain", "LangChain", "ai-tools"),
    gh("run-llama/llama_index", "LlamaIndex", "ai-tools"),
    gh("pytorch/pytorch", "PyTorch", "ai-tools"),
    gh("microsoft/semantic-kernel", "Semantic Kernel", "microsoft-ai", "dotnet"),
    gh("openai/openai-python", "OpenAI Python SDK", "openai"),
    gh("openai/openai-node", "OpenAI Node SDK", "openai"),
    gh("anthropics/anthropic-sdk-typescript", "Anthropic TypeScript SDK", "anthropic"),
    gh("googleapis/python-genai", "Google Gen AI Python SDK", "google-ai"),
    gh("modelcontextprotocol/python-sdk", "MCP Python SDK", "ai-tools"),
    gh("openai/codex", "OpenAI Codex CLI", "openai", "ai-coding"),
    gh("anthropics/anthropic-sdk-python", "Anthropic Python SDK", "anthropic"),
    gh("anthropics/claude-code", "Claude Code", "anthropic", "ai-coding"),
    gh("google-gemini/gemini-cli", "Gemini CLI", "google-ai", "ai-coding"),
]


def _entry_time(entry) -> datetime | None:
    for key in ("published_parsed", "updated_parsed"):
        st = entry.get(key)
        if st:
            return datetime.fromtimestamp(calendar.timegm(st), tz=timezone.utc)
    return parse_dt(entry.get("published") or entry.get("updated"))


def _usable(url: str | None) -> str | None:
    if not url:
        return None
    url = url.strip()
    if url.startswith("//"):
        url = "https:" + url
    if not url.startswith("https://") or IMG_SKIP_RE.search(url):
        return None
    return url


def entry_image(entry, html: str = "") -> str | None:
    """Best cover image for a feed entry: media tags, image enclosures, then the first <img>."""
    for m in entry.get("media_thumbnail") or []:
        if url := _usable(m.get("url")):
            return url
    for m in entry.get("media_content") or []:
        kind = (m.get("medium") or m.get("type") or "").lower()
        url = m.get("url") or ""
        if kind.startswith("image") or IMG_EXT_RE.search(url):
            if url := _usable(url):
                return url
    for link in list(entry.get("enclosures") or []) + list(entry.get("links") or []):
        if (link.get("type") or "").startswith("image/") and (url := _usable(link.get("href"))):
            return url
    for m in IMG_TAG_RE.finditer(html or ""):
        if url := _usable(m.group(1)):
            return url
    return None


def repo_avatar(repo: str) -> str:
    owner = repo.split("/", 1)[0]
    return f"https://github.com/{owner}.png?size=256"


class FeedSource:
    group = "feeds"

    def __init__(self, cfg: FeedConfig):
        self.cfg = cfg
        self.id = f"feed:{cfg.key}"
        self.name = cfg.name
        self.kind = cfg.kind

    def fetch(self, http: httpx.Client, cursor: str | None) -> tuple[list[RawItem], str | None]:
        since = parse_dt(cursor) or utcnow() - timedelta(days=2)
        resp = http.get(self.cfg.url)
        resp.raise_for_status()
        parsed = feedparser.parse(resp.content)

        items: list[RawItem] = []
        newest = since
        for entry in parsed.entries[: self.cfg.max_items]:
            published = _entry_time(entry)
            if published and published <= since:
                continue
            title = strip_html(entry.get("title"), 300)
            if self.cfg.repo:
                title = BRANCH_PREFIX_RE.sub("", title)  # Go: "[release-branch.go1.27] go1.27.5"
            if not title:
                continue
            if self.cfg.repo and not VERSION_RE.search(title):
                continue
            if self.cfg.repo and self.cfg.skip_prereleases and PRERELEASE_RE.search(title):
                continue
            link = entry.get("link")
            if self.cfg.general and is_entertainment(title, link):
                continue
            if self.cfg.repo and not title.lower().startswith(self.cfg.name.lower()):
                title = f"{self.cfg.name} {title}"
            content = ""
            if entry.get("content"):
                content = entry["content"][0].get("value", "")
            html = content or entry.get("summary") or ""
            body = strip_html(html, 4000)
            identifiers = []
            if self.cfg.cve_from_title:
                cves = {c.upper() for c in CVE_RE.findall(title)}
                identifiers = sorted(cves) if len(cves) == 1 else []
                # Vendors re-publish revisions of years-old CVEs; those are not news.
                if identifiers and int(identifiers[0][4:8]) < utcnow().year - 1:
                    continue
            image = repo_avatar(self.cfg.repo) if self.cfg.repo else entry_image(entry, html)
            items.append(RawItem(
                source_id=self.id,
                external_id=entry.get("id") or link or title,
                type=self.cfg.kind,
                title=title,
                description=body,
                url=link,
                published_at=published,
                # News articles get no identifiers on purpose: an article mentioning a CVE must not
                # be merged into that CVE. Only single-CVE vendor advisories (cve_from_title) do.
                identifiers=identifiers,
                repo=self.cfg.repo,
                default_categories=list(self.cfg.categories),
                image_url=image,
            ))
            if published and published > newest:
                newest = published

        log.info("%s: %d new entries", self.id, len(items))
        return items, newest.isoformat()
