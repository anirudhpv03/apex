"""Optional BYOK AI triage for APEX (NVIDIA NIM, OpenAI-compatible, and Ollama)."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import ssl
from typing import Dict, List, Optional
import urllib.error
import urllib.request

from .config import PipelineConfig
from .utils import parse_httpx_jsonl, parse_jsonl, read_unique_lines, write_lines


PROVIDER_DEFAULTS: Dict[str, Dict[str, str]] = {
    "nvidia": {
        "base_url": "https://integrate.api.nvidia.com/v1/chat/completions",
        "model": "meta/llama-3.3-70b-instruct",
    },
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1/chat/completions",
        "model": "deepseek/deepseek-chat",
    },
    "venice": {
        "base_url": "https://api.venice.ai/api/v1/chat/completions",
        "model": "llama-3.3-70b",
    },
    "groq": {
        "base_url": "https://api.groq.com/openai/v1/chat/completions",
        "model": "llama-3.3-70b-versatile",
    },
    "deepseek": {
        "base_url": "https://api.deepseek.com/v1/chat/completions",
        "model": "deepseek-chat",
    },
    "together": {
        "base_url": "https://api.together.xyz/v1/chat/completions",
        "model": "meta-llama/Llama-3.3-70B-Instruct-Turbo",
    },
    "openai": {
        "base_url": "https://api.openai.com/v1/chat/completions",
        "model": "gpt-4o-mini",
    },
    "ollama": {
        "base_url": "http://localhost:11434/v1/chat/completions",
        "model": "llama3.1",
    },
}

PROVIDER_ENV_VARS: Dict[str, str] = {
    "nvidia": "NVIDIA_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "venice": "VENICE_API_KEY",
    "groq": "GROQ_API_KEY",
    "deepseek": "DEEPSEEK_API_KEY",
    "together": "TOGETHER_API_KEY",
    "openai": "OPENAI_API_KEY",
}


def default_config_path() -> Path:
    """Return the user config file path (~/.config/apex/config.json)."""
    return Path.home() / ".config" / "apex" / "config.json"


@dataclass
class AIConfig:
    """AI provider settings loaded from config file and environment variables."""

    provider: str = "nvidia"
    api_key: str = ""
    model: str = "meta/llama-3.3-70b-instruct"
    base_url: str = "https://integrate.api.nvidia.com/v1/chat/completions"
    timeout: int = 60

    @classmethod
    def load(
        cls,
        config_path: Optional[Path] = None,
        provider_override: Optional[str] = None,
        model_override: Optional[str] = None,
    ) -> "AIConfig":
        path = config_path or default_config_path()
        data: Dict = {}
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                data = {}

        provider = (
            provider_override
            or os.environ.get("APEX_AI_PROVIDER")
            or data.get("provider")
            or "nvidia"
        ).lower().strip()
        defaults = PROVIDER_DEFAULTS.get(provider, PROVIDER_DEFAULTS["nvidia"])

        profiles = data.get("profiles") if isinstance(data.get("profiles"), dict) else {}
        profile = profiles.get(provider) if isinstance(profiles.get(provider), dict) else {}
        fallback_data = data if data.get("provider") == provider else {}

        env_key_var = PROVIDER_ENV_VARS.get(provider, "")
        api_key = (
            os.environ.get("APEX_AI_KEY")
            or (os.environ.get(env_key_var) if env_key_var else None)
            or profile.get("api_key")
            or fallback_data.get("api_key", "")
        )
        model = (
            model_override
            or os.environ.get("APEX_AI_MODEL")
            or profile.get("model")
            or fallback_data.get("model")
            or defaults["model"]
        )
        base_url = (
            os.environ.get("APEX_AI_URL")
            or profile.get("base_url")
            or fallback_data.get("base_url")
            or defaults["base_url"]
        )
        return cls(
            provider=provider,
            api_key=api_key.strip(),
            model=model.strip(),
            base_url=base_url.strip(),
        )

    def save(self, config_path: Optional[Path] = None) -> Path:
        path = config_path or default_config_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        existing: Dict = {}
        if path.is_file():
            try:
                existing = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                existing = {}
        profiles = existing.get("profiles") if isinstance(existing.get("profiles"), dict) else {}
        profiles[self.provider] = {
            "api_key": self.api_key,
            "model": self.model,
            "base_url": self.base_url,
        }
        payload = {
            "provider": self.provider,
            "api_key": self.api_key,
            "model": self.model,
            "base_url": self.base_url,
            "profiles": profiles,
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return path


def _load_manifest(path: Path) -> Dict[str, str]:
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _extract_js_context(js_dir: Path, filename: str, item: Dict, radius: int = 8) -> Optional[str]:
    """Read a compact code snippet around a jsluice secret finding."""
    candidate = js_dir / Path(filename).name
    if not candidate.is_file():
        return None
    try:
        text = candidate.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    lines = text.splitlines()
    line_no = item.get("line")
    if isinstance(line_no, int) and 1 <= line_no <= len(lines):
        start = max(0, line_no - 1 - radius)
        end = min(len(lines), line_no + radius)
        return "\n".join(lines[start:end])[:600]
    needle = str(item.get("data") or item.get("match") or "")
    if needle:
        idx = text.find(needle)
        if idx != -1:
            start = max(0, idx - 250)
            end = min(len(text), idx + len(needle) + 250)
            return text[start:end]
    return None


def _map_filename(item: Dict, manifest: Dict[str, str], js_dir: Optional[Path] = None) -> Dict:
    out = dict(item)
    fname = out.get("filename")
    if isinstance(fname, str):
        base = Path(fname).name
        if base in manifest:
            out["source_url"] = manifest[base]
        if js_dir is not None:
            ctx = _extract_js_context(js_dir, fname, item)
            if ctx:
                out["code_context"] = ctx
    return out


def build_triage_payload(config: PipelineConfig, summary: Dict) -> Dict:
    """Build a compact JSON summary of scan findings for LLM triage."""
    hosts = [
        {
            "url": h.get("url"),
            "status_code": h.get("status_code"),
            "title": h.get("title"),
            "tech": h.get("tech", []),
            "content_length": h.get("content_length"),
        }
        for h in parse_httpx_jsonl(config.httpx_jsonl_file)[:60]
    ]
    manifest = _load_manifest(config.js_manifest_file)
    js_dir = config.run_dir / "06_js_files"
    secrets = [_map_filename(s, manifest, js_dir=js_dir) for s in parse_jsonl(config.jsluice_secrets_file)[:40]]
    js_urls = [_map_filename(u, manifest) for u in parse_jsonl(config.jsluice_urls_file)[:80]]
    param_urls = [u for u in read_unique_lines([config.all_urls_file]) if "?" in u][:60]

    return {
        "target": config.target,
        "counts": summary.get("counts", {}),
        "live_hosts_sample": hosts,
        "jsluice_secrets_sample": secrets,
        "jsluice_urls_sample": js_urls,
        "parameterized_urls_sample": param_urls,
    }


def call_chat_completion(ai_cfg: AIConfig, system_prompt: str, user_content: str) -> str:
    """Call an OpenAI-compatible chat completions endpoint (NVIDIA NIM, OpenAI, Ollama)."""
    if ai_cfg.provider != "ollama" and not ai_cfg.api_key:
        raise ValueError(
            f"No API key configured for provider '{ai_cfg.provider}'. "
            "Run 'apex config' or set APEX_AI_KEY."
        )

    headers = {"Content-Type": "application/json"}
    if ai_cfg.api_key:
        headers["Authorization"] = f"Bearer {ai_cfg.api_key}"

    body = json.dumps(
        {
            "model": ai_cfg.model,
            "temperature": 0.2,
            "max_tokens": 1200,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ],
        }
    ).encode("utf-8")

    req = urllib.request.Request(ai_cfg.base_url, data=body, headers=headers, method="POST")
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=ai_cfg.timeout, context=ctx) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore")[:300]
        raise RuntimeError(f"AI API error {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"AI request failed: {exc}") from exc

    choices = raw.get("choices") or []
    if not choices:
        raise RuntimeError("AI response contained no choices")
    return choices[0].get("message", {}).get("content", "")


def _parse_json_response(text: str) -> Dict:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if len(lines) >= 3:
            cleaned = "\n".join(lines[1:-1]).strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    return {"raw_analysis": text}


def run_ai_triage(
    config: PipelineConfig,
    summary: Dict,
    ai_cfg: Optional[AIConfig] = None,
) -> Dict:
    """Run AI triage on scan results and save 07_ai_triage.json."""
    cfg = ai_cfg or AIConfig.load()
    payload = build_triage_payload(config, summary)

    system_prompt = (
        "You are a senior bug bounty security analyst. Analyze the provided recon summary "
        "and return ONLY valid JSON with keys: "
        "'priority_targets' (list of {url, reason}), "
        "'secret_triage' (list of {finding, likelihood, reason}), "
        "'high_risk_endpoints' (list of {endpoint, test_idea}), "
        "'parameter_candidates' (list of {url, bug_class, reason}), "
        "'suggested_paths' (list of likely hidden API paths to fuzz, e.g. '/api/v2/admin'), and "
        "'next_steps' (list of short strings)."
    )
    reply = call_chat_completion(cfg, system_prompt, json.dumps(payload))
    result = _parse_json_response(reply)
    result["provider"] = cfg.provider
    result["model"] = cfg.model

    suggested = result.get("suggested_paths")
    if isinstance(suggested, list) and suggested:
        clean_paths = [str(p).strip() for p in suggested if str(p).strip()]
        if clean_paths:
            write_lines(config.ai_wordlist_file, clean_paths)

    config.ai_triage_file.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def ask_scan(
    config: PipelineConfig,
    question: str,
    summary: Dict,
    ai_cfg: Optional[AIConfig] = None,
) -> str:
    """Answer a natural-language question about a saved scan folder."""
    cfg = ai_cfg or AIConfig.load()
    keywords = [w.lower() for w in question.split() if len(w) > 2]

    def _match(text: str) -> bool:
        if not keywords:
            return True
        low = text.lower()
        return any(k in low for k in keywords)

    hosts = [h for h in parse_httpx_jsonl(config.httpx_jsonl_file) if _match(json.dumps(h))][:40]
    urls = [u for u in read_unique_lines([config.all_urls_file]) if _match(u)][:80]
    js_urls = [u for u in parse_jsonl(config.jsluice_urls_file) if _match(json.dumps(u))][:50]
    secrets = parse_jsonl(config.jsluice_secrets_file)[:30]

    context = {
        "target": config.target,
        "counts": summary.get("counts", {}),
        "matching_hosts": hosts,
        "matching_urls": urls,
        "matching_jsluice_urls": js_urls,
        "jsluice_secrets": secrets,
    }
    system_prompt = (
        "You are a concise bug bounty assistant. Answer the user's question using ONLY "
        "the provided recon scan data. Cite exact URLs, status codes, or findings."
    )
    return call_chat_completion(
        cfg,
        system_prompt,
        f"Question: {question}\n\nScan Data:\n{json.dumps(context)}",
    )

