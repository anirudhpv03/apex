"""Configuration and tool discovery for APEX."""

from dataclasses import dataclass, field
from pathlib import Path
import shutil
from typing import Dict, List, Optional


REQUIRED_TOOLS = (
    "subfinder",
    "waymore",
    "httpx",
    "gowitness",
    "katana",
    "jsluice",
)


@dataclass
class PipelineConfig:
    """Runtime configuration for a APEX scan."""

    target: str
    output_dir: Path
    threads: int = 25
    rate_limit: int = 50
    katana_depth: int = 3
    headless_katana: bool = False
    waymore_mode: str = "U"  # U = URLs only, R = URLs + responses
    skip_tools: List[str] = field(default_factory=list)
    resume: bool = True
    timeout_per_stage: Optional[int] = None
    extra_headers: List[str] = field(default_factory=list)
    exclude_patterns: List[str] = field(default_factory=list)
    max_js_files: int = 500
    use_ai: bool = False
    ai_provider: Optional[str] = None
    ai_model: Optional[str] = None
    probe_waymore: bool = False
    check_sourcemaps: bool = False
    keep_static: bool = False
    diff_enabled: bool = False
    webhook_url: Optional[str] = None

    @property
    def run_dir(self) -> Path:
        safe_target = self.target.replace("://", "_").replace("/", "_").replace(":", "_")
        return self.output_dir / safe_target

    @property
    def subdomains_file(self) -> Path:
        return self.run_dir / "01_subdomains.txt"

    @property
    def waymore_urls_file(self) -> Path:
        return self.run_dir / "02_waymore_urls.txt"

    @property
    def waymore_dir(self) -> Path:
        return self.run_dir / "waymore_responses"

    @property
    def httpx_jsonl_file(self) -> Path:
        return self.run_dir / "03_httpx_live.jsonl"

    @property
    def live_urls_file(self) -> Path:
        return self.run_dir / "03_live_urls.txt"

    @property
    def gowitness_dir(self) -> Path:
        return self.run_dir / "04_gowitness"

    @property
    def gowitness_db(self) -> Path:
        return self.gowitness_dir / "gowitness.sqlite3"

    @property
    def gowitness_screenshots_dir(self) -> Path:
        return self.gowitness_dir / "screenshots"

    @property
    def katana_urls_file(self) -> Path:
        return self.run_dir / "05_katana_urls.txt"

    @property
    def all_urls_file(self) -> Path:
        return self.run_dir / "05_all_urls.txt"

    @property
    def js_urls_file(self) -> Path:
        return self.run_dir / "05_js_urls.txt"

    @property
    def jsluice_urls_file(self) -> Path:
        return self.run_dir / "06_jsluice_urls.jsonl"

    @property
    def jsluice_secrets_file(self) -> Path:
        return self.run_dir / "06_jsluice_secrets.jsonl"

    @property
    def js_manifest_file(self) -> Path:
        return self.run_dir / "06_js_manifest.json"

    @property
    def waymore_live_jsonl_file(self) -> Path:
        return self.run_dir / "02_waymore_live.jsonl"

    @property
    def waymore_live_urls_file(self) -> Path:
        return self.run_dir / "02_waymore_live_urls.txt"

    @property
    def sourcemaps_file(self) -> Path:
        return self.run_dir / "06_sourcemaps.txt"

    @property
    def ai_triage_file(self) -> Path:
        return self.run_dir / "07_ai_triage.json"

    @property
    def ai_wordlist_file(self) -> Path:
        return self.run_dir / "07_ai_wordlist.txt"

    @property
    def diff_file(self) -> Path:
        return self.run_dir / "diff.json"

    @property
    def summary_file(self) -> Path:
        return self.run_dir / "summary.json"


def check_tools(tools: tuple = REQUIRED_TOOLS) -> Dict[str, Optional[str]]:
    """Return a mapping of tool name to resolved executable path (or None)."""
    return {tool: shutil.which(tool) for tool in tools}

