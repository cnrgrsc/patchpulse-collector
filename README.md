# PatchPulse collector

The data pipeline behind the PatchPulse mobile app. It runs on GitHub Actions every 15 minutes:

```
NVD · GitHub Advisory · CISA KEV · endoflife.date · RSS/Atom (security news, vendor patches,
language & framework releases, AI announcements, tech news)
        │  python -m patchpulse run
        ▼
  classify (rules) → Supabase (merged by CVE / GHSA)
        ▼
  AI summaries in Turkish + English (Gemini → Groq → GitHub Models → OpenRouter → Mistral → Cloudflare)
        ▼
  Firebase Cloud Messaging topic push:  {lang}__{topic}__{type}[__{severity}]
```

| Folder | Contents |
|---|---|
| [`collector/`](collector/) | Python collector, sources, AI provider pool, notifications, tests |
| [`supabase/migrations/`](supabase/migrations/) | Database schema, RLS policies, RPC functions, topic seed data |

## Run locally

```bash
cd collector
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                 # fill in; .env is never committed
python -m unittest discover -s tests
python -m patchpulse collect --source cisa_kev       # one source
python -m patchpulse run                             # everything
```

## Secrets (Settings → Secrets and variables → Actions)

`SUPABASE_URL`, `SUPABASE_SECRET_KEY` (required) · `NVD_API_KEY` · at least one of `GEMINI_API_KEYS`,
`GROQ_API_KEYS`, `OPENROUTER_API_KEYS`, `MISTRAL_API_KEYS`, `CLOUDFLARE_ACCOUNT_ID` + `CLOUDFLARE_API_TOKENS`
(GitHub Models comes with the built-in token) · `FIREBASE_SERVICE_ACCOUNT_JSON` for push.
Several keys per provider: comma-separated. Each run's summary shows which secrets are set, never their values.
