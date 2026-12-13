"""Utility helpers for file deduplication, URL filtering, and JS downloading."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import fnmatch
import hashlib
import json
from pathlib import Path
import re
import ssl
import threading
import time
from typing import Dict, Iterable, List, Optional, Set
import urllib.error
import urllib.request


JS_URL_PATTERN = re.compile(r"\.js(?:$|\?)", re.IGNORECASE)
STATIC_ASSET_PATTERN = re.compile(
    r"\.(?:png|jpe?g|gif|svg|ico|webp|bmp|tiff|woff2?|ttf|eot|otf|css|mp[34]|wav|avi|mov|pdf)(?:$|\?)",
    re.IGNORECASE,
)


def read_unique_lines(paths: Iterable[Path]) -> List[str]:
    """Read non-empty lines from one or more files, preserving order and deduplicating."""
    seen: Set[str] = set()
    result: List[str] = []
    for path in paths:
        if not path.exists():
            continue
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            for raw in fh:
                line = raw.strip()
                if line and line not in seen:
                    seen.add(line)
                    result.append(line)
    return result


def write_lines(path: Path, lines: Iterable[str]) -> int:
    """Write lines to a file and return the count written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8") as fh:
        for line in lines:
            fh.write(f"{line}\n")
            count += 1
    return count


def extract_js_urls(urls: Iterable[str]) -> List[str]:
    """Filter URLs that point to JavaScript files."""
    seen: Set[str] = set()
    js_urls: List[str] = []
    for url in urls:
        if JS_URL_PATTERN.search(url) and url not in seen:
            seen.add(url)
            js_urls.append(url)
    return js_urls


def filter_static_urls(urls: Iterable[str]) -> List[str]:
    """Remove noisy static asset URLs (images, fonts, CSS, media, PDFs)."""
    return [u for u in urls if not STATIC_ASSET_PATTERN.search(u)]


def filter_excluded(items: Iterable[str], patterns: List[str]) -> List[str]:
    """Remove items matching any exclusion pattern (glob, regex:<pat>, or substring)."""
    if not patterns:
        return list(items)
    compiled_regex = []
    globs_and_subs = []
    for pat in patterns:
        p = pat.strip()
        if not p:
            continue
        if p.startswith("regex:"):
            try:
                compiled_regex.append(re.compile(p[6:], re.IGNORECASE))
            except re.error:
                continue
        else:
            globs_and_subs.append(p.lower())

    kept: List[str] = []
    for item in items:
        low = item.lower()
        if any(rx.search(item) for rx in compiled_regex):
            continue
        if any(("*" in g or "?" in g) and fnmatch.fnmatch(low, g) or g in low for g in globs_and_subs):
            continue
        kept.append(item)
    return kept


def parse_httpx_jsonl(jsonl_path: Path) -> List[Dict]:
    """Parse httpx JSONL output into a list of dicts."""
    records: List[Dict] = []
    if not jsonl_path.exists():
        return records
    with jsonl_path.open("r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def parse_jsonl(jsonl_path: Path) -> List[Dict]:
    """Parse any JSONL file into a list of dicts."""
    return parse_httpx_jsonl(jsonl_path)


def parse_headers(extra_headers: Optional[List[str]]) -> Dict[str, str]:
    """Parse 'Key: Value' header strings into a dict with a default User-Agent."""
    headers: Dict[str, str] = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) APEX/0.1",
    }
    for raw in extra_headers or []:
        if ":" not in raw:
            continue
        key, val = raw.split(":", 1)
        key = key.strip()
        val = val.strip()
        if key:
            headers[key] = val
    return headers


def download_js_files(
    js_urls: List[str],
    dest_dir: Path,
    max_workers: int = 10,
    timeout: int = 10,
    max_files: int = 500,
    rate_limit: int = 20,
    extra_headers: Optional[List[str]] = None,
    manifest_path: Optional[Path] = None,
) -> List[Path]:
    """Concurrently download JS URLs to dest_dir with rate limiting and custom headers."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    targets = js_urls[:max_files]
    downloaded: List[Path] = []
    manifest: Dict[str, str] = {}
    req_headers = parse_headers(extra_headers)

    min_interval = 1.0 / max(1, rate_limit)
    rate_lock = threading.Lock()
    next_allowed = 0.0

    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE

    def _throttle() -> None:
        nonlocal next_allowed
        with rate_lock:
            now = time.monotonic()
            if now < next_allowed:
                sleep_for = next_allowed - now
                next_allowed += min_interval
            else:
                sleep_for = 0.0
                next_allowed = now + min_interval
        if sleep_for > 0:
            time.sleep(sleep_for)

    def _fetch(url: str) -> tuple[Path, str] | None:
        digest = hashlib.sha1(url.encode("utf-8", errors="ignore")).hexdigest()[:16]
        out_path = dest_dir / f"{digest}.js"
        if out_path.exists() and out_path.stat().st_size > 0:
            return (out_path, url)
        _throttle()
        req = urllib.request.Request(url, headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
                if resp.status >= 400:
                    return None
                data = resp.read(5 * 1024 * 1024)  # Cap at 5 MB per JS file
                if not data:
                    return None
                out_path.write_bytes(data)
                return (out_path, url)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return None

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(_fetch, u) for u in targets]
        for fut in as_completed(futures):
            res = fut.result()
            if res is not None:
                path_obj, orig_url = res
                downloaded.append(path_obj)
                manifest[path_obj.name] = orig_url

    if manifest_path is not None:
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return sorted(downloaded)


def check_sourcemaps(
    js_urls: List[str],
    max_workers: int = 10,
    timeout: int = 8,
    max_checks: int = 200,
    rate_limit: int = 20,
    extra_headers: Optional[List[str]] = None,
) -> List[str]:
    """Probe <file>.js.map for collected JS URLs and return exposed source map URLs."""
    candidates: List[str] = []
    seen: Set[str] = set()
    for url in js_urls:
        base = url.split("?", 1)[0]
        if base.lower().endswith(".js"):
            map_url = f"{base}.map"
            if map_url not in seen:
                seen.add(map_url)
                candidates.append(map_url)
        if len(candidates) >= max_checks:
            break

    if not candidates:
        return []

    req_headers = parse_headers(extra_headers)
    min_interval = 1.0 / max(1, rate_limit)
    rate_lock = threading.Lock()
    next_allowed = 0.0
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE

    def _throttle() -> None:
        nonlocal next_allowed
        with rate_lock:
            now = time.monotonic()
            if now < next_allowed:
                sleep_for = next_allowed - now
                next_allowed += min_interval
            else:
                sleep_for = 0.0
                next_allowed = now + min_interval
        if sleep_for > 0:
            time.sleep(sleep_for)

    def _probe(map_url: str) -> str | None:
        _throttle()
        req = urllib.request.Request(map_url, headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
                if resp.status != 200:
                    return None
                chunk = resp.read(256).decode("utf-8", errors="ignore").lstrip()
                if chunk.startswith("{") and ("version" in chunk or "mappings" in chunk or "sources" in chunk):
                    return map_url
                return None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return None

    found: List[str] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        for res in pool.map(_probe, candidates):
            if res:
                found.append(res)
    return sorted(found)


def send_webhook(webhook_url: str, message: str, timeout: int = 10) -> bool:
    """Send a notification message to a Discord/Slack-compatible webhook URL."""
    payload = json.dumps({"content": message, "text": message}).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "APEX/0.1"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return False

