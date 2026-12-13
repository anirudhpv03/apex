# APEX

Standalone Linux CLI reconnaissance pipeline combining **subfinder**, **waymore**, **httpx**, **gowitness**, **katana**, and **jsluice**, with parallel stages, scope exclusions, optional BYOK AI triage (NVIDIA NIM / OpenAI / Ollama), and an interactive offline `report.html`.

## Pipeline Flow

1. **subfinder + waymore (parallel)** — Passive subdomain enumeration (`01_subdomains.txt`) and historical URL collection (`02_waymore_urls.txt`)
2. **httpx** — Live HTTP probing, status codes, titles, tech detection (`03_httpx_live.jsonl`, `03_live_urls.txt`)
3. **gowitness + katana (parallel)** — Headless Chrome screenshots (`04_gowitness/screenshots/`) and in-domain active crawling (`05_katana_urls.txt`)
4. **jsluice** — Rate-limited `.js` fetching with manifest mapping (`06_js_manifest.json`) and AST-based extraction of endpoints (`06_jsluice_urls.jsonl`) and secrets (`06_jsluice_secrets.jsonl`)
5. **AI Triage (optional, `--ai`)** — Prioritizes live hosts, triages `jsluice` secrets, and highlights high-risk endpoints (`07_ai_triage.json`)
6. **report.html** — Interactive offline HTML report with host/URL filtering and screenshot lightbox

## Linux Setup

```bash
cd Recon
chmod +x install.sh
./install.sh
apex check
```

## Usage

Scan a single target or a list of targets:

```bash
apex scan -t example.com -o ./recon_results
apex scan -l targets.txt -o ./recon_results
```

Bug bounty options (rate limiting, custom headers, out-of-scope exclusions):

```bash
apex scan -t example.com -o ./recon_results \
  --threads 15 --rate-limit 15 \
  -H "X-Bug-Bounty: your-handle" \
  --exclude "*.dev.example.com" --exclude-file out_of_scope.txt \
  --probe-waymore --check-sourcemaps --diff \
  --webhook "https://discord.com/api/webhooks/..." \
  --max-js 1000
```

## Optional AI Triage (Environment Variables, No Config File)

Built-in presets: `nvidia`, `openrouter`, `venice`, `groq`, `deepseek`, `together`, `openai`, `ollama`, and `custom`.
Set your provider and API key via environment variables (nothing is written to disk):

```bash
# NVIDIA NIM
export APEX_AI_PROVIDER=nvidia
export NVIDIA_API_KEY="nvapi-your-key-here"

# Or OpenRouter (DeepSeek, Claude, Qwen, uncensored open-weight models)
export APEX_AI_PROVIDER=openrouter
export OPENROUTER_API_KEY="sk-or-your-key-here"
export APEX_AI_MODEL="deepseek/deepseek-chat"

# Or Venice.ai / Groq / DeepSeek / Together
export APEX_AI_PROVIDER=venice
export VENICE_API_KEY="your-venice-key"
```

*(You can also use `APEX_AI_KEY` and `APEX_AI_URL` for any custom OpenAI-compatible endpoint.)*

Run a scan with AI triage, or run AI triage on an existing scan folder:

```bash
apex scan -t example.com --ai
apex scan -t example.com --ai --provider openrouter --model deepseek/deepseek-r1
apex triage ./recon_results/example.com
apex ask ./recon_results/example.com "Which live hosts run Nginx or expose admin panels?"
```
