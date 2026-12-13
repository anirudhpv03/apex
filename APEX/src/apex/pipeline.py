"""Core pipeline orchestration for subfinder, waymore, httpx, gowitness, katana, and jsluice."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import subprocess
import time
from typing import Callable, Dict, List, Optional

from .ai import AIConfig, run_ai_triage
from .config import PipelineConfig, REQUIRED_TOOLS, check_tools
from .report import generate_html_report
from .utils import (
    check_sourcemaps,
    download_js_files,
    extract_js_urls,
    filter_excluded,
    filter_static_urls,
    parse_httpx_jsonl,
    parse_jsonl,
    read_unique_lines,
    send_webhook,
    write_lines,
)


@dataclass
class StageResult:
    """Outcome of a single pipeline stage."""

    name: str
    status: str  # "completed", "skipped", "failed"
    duration_sec: float = 0.0
    items_found: int = 0
    message: str = ""


@dataclass
class PipelineReport:
    """Summary of an entire APEX pipeline run."""

    target: str
    run_dir: str
    started_at: str
    finished_at: str = ""
    stages: List[StageResult] = field(default_factory=list)
    counts: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict:
        return {
            "target": self.target,
            "run_dir": self.run_dir,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "counts": self.counts,
            "stages": [
                {
                    "name": s.name,
                    "status": s.status,
                    "duration_sec": round(s.duration_sec, 2),
                    "items_found": s.items_found,
                    "message": s.message,
                }
                for s in self.stages
            ],
        }


class ReconPipeline:
    """Orchestrates the 6-stage recon pipeline."""

    def __init__(
        self,
        config: PipelineConfig,
        log_fn: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.config = config
        self.log = log_fn or (lambda msg: print(msg, flush=True))

    def _run_cmd(self, cmd: List[str], cwd: Optional[Path] = None) -> subprocess.CompletedProcess:
        self.log(f"[cmd] {' '.join(cmd)}")
        return subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=self.config.timeout_per_stage,
            check=False,
        )

    def _should_skip(self, tool_name: str, output_artifact: Path) -> Optional[StageResult]:
        if tool_name in self.config.skip_tools:
            return StageResult(name=tool_name, status="skipped", message="Skipped by user flag")
        if not shutil.which(tool_name):
            return StageResult(
                name=tool_name,
                status="failed",
                message=f"Binary '{tool_name}' not found in PATH",
            )
        if self.config.resume and output_artifact.exists() and output_artifact.stat().st_size > 0:
            return StageResult(
                name=tool_name,
                status="skipped",
                message=f"Resumed (existing output: {output_artifact.name})",
            )
        return None

    def run_subfinder(self) -> StageResult:
        t0 = time.monotonic()
        skip = self._should_skip("subfinder", self.config.subdomains_file)
        if skip:
            if skip.status == "skipped" and self.config.subdomains_file.exists():
                skip.items_found = len(read_unique_lines([self.config.subdomains_file]))
            return skip

        cmd = [
            "subfinder",
            "-d",
            self.config.target,
            "-silent",
            "-o",
            str(self.config.subdomains_file),
        ]
        proc = self._run_cmd(cmd)
        # Ensure apex domain is always included, then apply exclusions
        subs = read_unique_lines([self.config.subdomains_file])
        if self.config.target not in subs:
            subs.insert(0, self.config.target)
        subs = filter_excluded(subs, self.config.exclude_patterns)
        count = write_lines(self.config.subdomains_file, subs)

        status = "completed" if proc.returncode == 0 or count > 0 else "failed"
        return StageResult(
            name="subfinder",
            status=status,
            duration_sec=time.monotonic() - t0,
            items_found=count,
            message=proc.stderr.strip() if status == "failed" else f"Found {count} subdomains",
        )

    def run_waymore(self) -> StageResult:
        t0 = time.monotonic()
        skip = self._should_skip("waymore", self.config.waymore_urls_file)
        if skip:
            if skip.status == "skipped" and self.config.waymore_urls_file.exists():
                skip.items_found = len(read_unique_lines([self.config.waymore_urls_file]))
            return skip

        cmd = [
            "waymore",
            "-i",
            self.config.target,
            "-mode",
            self.config.waymore_mode,
            "-oU",
            str(self.config.waymore_urls_file),
        ]
        if self.config.waymore_mode.upper() == "R":
            self.config.waymore_dir.mkdir(parents=True, exist_ok=True)
            cmd.extend(["-oR", str(self.config.waymore_dir)])

        proc = self._run_cmd(cmd)
        urls = filter_excluded(
            read_unique_lines([self.config.waymore_urls_file]),
            self.config.exclude_patterns,
        )
        count = write_lines(self.config.waymore_urls_file, urls)
        status = "completed" if proc.returncode == 0 or count > 0 else "failed"
        return StageResult(
            name="waymore",
            status=status,
            duration_sec=time.monotonic() - t0,
            items_found=count,
            message=proc.stderr.strip() if status == "failed" else f"Collected {count} archived URLs",
        )

    def run_httpx(self) -> StageResult:
        t0 = time.monotonic()
        skip = self._should_skip("httpx", self.config.httpx_jsonl_file)
        if skip:
            if skip.status == "skipped" and self.config.live_urls_file.exists():
                skip.items_found = len(read_unique_lines([self.config.live_urls_file]))
            return skip

        # Build input list from subfinder (or fallback to target)
        probe_input = self.config.subdomains_file
        if not probe_input.exists() or probe_input.stat().st_size == 0:
            write_lines(probe_input, [self.config.target])

        cmd = [
            "httpx",
            "-l",
            str(probe_input),
            "-silent",
            "-json",
            "-title",
            "-tech-detect",
            "-status-code",
            "-content-length",
            "-threads",
            str(self.config.threads),
            "-rl",
            str(self.config.rate_limit),
            "-o",
            str(self.config.httpx_jsonl_file),
        ]
        for hdr in self.config.extra_headers:
            cmd.extend(["-H", hdr])

        proc = self._run_cmd(cmd)
        records = parse_httpx_jsonl(self.config.httpx_jsonl_file)
        live_urls = []
        seen = set()
        for rec in records:
            url = rec.get("url")
            if url and url not in seen:
                seen.add(url)
                live_urls.append(url)
        count = write_lines(self.config.live_urls_file, live_urls)

        status = "completed" if proc.returncode == 0 or count > 0 else "failed"
        return StageResult(
            name="httpx",
            status=status,
            duration_sec=time.monotonic() - t0,
            items_found=count,
            message=proc.stderr.strip() if status == "failed" else f"Probed {count} live hosts",
        )

    def run_gowitness(self) -> StageResult:
        t0 = time.monotonic()
        skip = self._should_skip("gowitness", self.config.gowitness_db)
        if skip:
            return skip

        if not self.config.live_urls_file.exists() or self.config.live_urls_file.stat().st_size == 0:
            return StageResult(
                name="gowitness",
                status="skipped",
                message="No live URLs to screenshot",
            )

        self.config.gowitness_screenshots_dir.mkdir(parents=True, exist_ok=True)
        gw_threads = min(self.config.threads, 5 if self.config.rate_limit <= 20 else 10)
        cmd = [
            "gowitness",
            "scan",
            "file",
            "-f",
            str(self.config.live_urls_file),
            "--screenshot-path",
            str(self.config.gowitness_screenshots_dir),
            "--write-db",
            "--write-db-uri",
            f"sqlite://{self.config.gowitness_db}",
            "--threads",
            str(gw_threads),
        ]
        for hdr in self.config.extra_headers:
            cmd.extend(["--chrome-header", hdr])
        proc = self._run_cmd(cmd)
        shot_count = len(list(self.config.gowitness_screenshots_dir.glob("*.png"))) + len(
            list(self.config.gowitness_screenshots_dir.glob("*.jpeg"))
        )
        status = "completed" if proc.returncode == 0 else "failed"
        return StageResult(
            name="gowitness",
            status=status,
            duration_sec=time.monotonic() - t0,
            items_found=shot_count,
            message=proc.stderr.strip() if status == "failed" else f"Captured {shot_count} screenshots",
        )

    def run_katana(self) -> StageResult:
        t0 = time.monotonic()
        skip = self._should_skip("katana", self.config.katana_urls_file)
        if skip:
            if skip.status == "skipped" and self.config.katana_urls_file.exists():
                skip.items_found = len(read_unique_lines([self.config.katana_urls_file]))
            return skip

        if not self.config.live_urls_file.exists() or self.config.live_urls_file.stat().st_size == 0:
            return StageResult(
                name="katana",
                status="skipped",
                message="No live URLs to crawl",
            )

        cmd = [
            "katana",
            "-list",
            str(self.config.live_urls_file),
            "-silent",
            "-d",
            str(self.config.katana_depth),
            "-c",
            str(self.config.threads),
            "-rl",
            str(self.config.rate_limit),
            "-fs",
            "dn",
            "-jc",
            "-o",
            str(self.config.katana_urls_file),
        ]
        if self.config.headless_katana:
            cmd.append("-hl")
        for hdr in self.config.extra_headers:
            cmd.extend(["-H", hdr])

        proc = self._run_cmd(cmd)
        urls = filter_excluded(
            read_unique_lines([self.config.katana_urls_file]),
            self.config.exclude_patterns,
        )
        count = write_lines(self.config.katana_urls_file, urls)
        status = "completed" if proc.returncode == 0 or count > 0 else "failed"
        return StageResult(
            name="katana",
            status=status,
            duration_sec=time.monotonic() - t0,
            items_found=count,
            message=proc.stderr.strip() if status == "failed" else f"Crawled {count} URLs",
        )

    def _merge_all_urls(self) -> tuple[List[str], List[str]]:
        all_urls = filter_excluded(
            read_unique_lines([self.config.waymore_urls_file, self.config.katana_urls_file]),
            self.config.exclude_patterns,
        )
        if not self.config.keep_static:
            all_urls = filter_static_urls(all_urls)
        write_lines(self.config.all_urls_file, all_urls)
        js_urls = extract_js_urls(all_urls)
        write_lines(self.config.js_urls_file, js_urls)
        return all_urls, js_urls

    def run_probe_waymore(self) -> StageResult:
        t0 = time.monotonic()
        if not self.config.waymore_urls_file.exists() or self.config.waymore_urls_file.stat().st_size == 0:
            return StageResult(
                name="waymore_probe",
                status="skipped",
                message="No waymore URLs to probe",
            )
        if not shutil.which("httpx"):
            return StageResult(
                name="waymore_probe",
                status="failed",
                message="Binary 'httpx' not found in PATH",
            )
        cmd = [
            "httpx",
            "-l",
            str(self.config.waymore_urls_file),
            "-silent",
            "-json",
            "-status-code",
            "-content-length",
            "-mc",
            "200,201,204,301,302,307,308,401,403",
            "-threads",
            str(self.config.threads),
            "-rl",
            str(self.config.rate_limit),
            "-o",
            str(self.config.waymore_live_jsonl_file),
        ]
        for hdr in self.config.extra_headers:
            cmd.extend(["-H", hdr])
        proc = self._run_cmd(cmd)
        records = parse_httpx_jsonl(self.config.waymore_live_jsonl_file)
        live = []
        seen = set()
        for rec in records:
            url = rec.get("url")
            if url and url not in seen:
                seen.add(url)
                live.append(url)
        count = write_lines(self.config.waymore_live_urls_file, live)
        status = "completed" if proc.returncode == 0 or count > 0 else "failed"
        return StageResult(
            name="waymore_probe",
            status=status,
            duration_sec=time.monotonic() - t0,
            items_found=count,
            message=f"Found {count} live archived URLs",
        )

    def run_jsluice(self) -> StageResult:
        t0 = time.monotonic()
        skip = self._should_skip("jsluice", self.config.jsluice_urls_file)
        if skip:
            return skip

        _, js_urls = self._merge_all_urls()

        if self.config.check_sourcemaps and js_urls:
            maps = check_sourcemaps(
                js_urls,
                max_workers=min(self.config.threads, 10),
                rate_limit=self.config.rate_limit,
                extra_headers=self.config.extra_headers,
            )
            write_lines(self.config.sourcemaps_file, maps)

        js_dir = self.config.run_dir / "06_js_files"
        downloaded_js = download_js_files(
            js_urls,
            js_dir,
            max_workers=min(self.config.threads, 10),
            max_files=self.config.max_js_files,
            rate_limit=self.config.rate_limit,
            extra_headers=self.config.extra_headers,
            manifest_path=self.config.js_manifest_file,
        )
        if self.config.waymore_dir.exists():
            downloaded_js.extend(sorted(self.config.waymore_dir.rglob("*.js")))

        if not downloaded_js:
            return StageResult(
                name="jsluice",
                status="skipped",
                duration_sec=time.monotonic() - t0,
                message="No JS files available to analyze",
            )

        file_args = [str(p) for p in downloaded_js]
        urls_proc = self._run_cmd(["jsluice", "urls", *file_args])
        self.config.jsluice_urls_file.write_text(urls_proc.stdout, encoding="utf-8")

        secrets_proc = self._run_cmd(["jsluice", "secrets", *file_args])
        self.config.jsluice_secrets_file.write_text(secrets_proc.stdout, encoding="utf-8")

        url_findings = len(parse_jsonl(self.config.jsluice_urls_file))
        secret_findings = len(parse_jsonl(self.config.jsluice_secrets_file))
        total = url_findings + secret_findings
        status = "completed" if urls_proc.returncode == 0 or total > 0 else "failed"
        return StageResult(
            name="jsluice",
            status=status,
            duration_sec=time.monotonic() - t0,
            items_found=total,
            message=f"Extracted {url_findings} JS URLs and {secret_findings} potential secrets",
        )

    def _snapshot_state(self) -> Dict[str, set]:
        return {
            "subdomains": set(read_unique_lines([self.config.subdomains_file])),
            "live_hosts": set(read_unique_lines([self.config.live_urls_file])),
            "js_urls": set(read_unique_lines([self.config.js_urls_file])),
        }

    def _write_diff(self, prev: Dict[str, set]) -> Dict[str, List[str]]:
        curr = self._snapshot_state()
        diff_data = {
            "new_subdomains": sorted(curr["subdomains"] - prev["subdomains"]),
            "new_live_hosts": sorted(curr["live_hosts"] - prev["live_hosts"]),
            "new_js_urls": sorted(curr["js_urls"] - prev["js_urls"]),
        }
        self.config.diff_file.write_text(json.dumps(diff_data, indent=2), encoding="utf-8")
        return diff_data

    def run_all(self) -> PipelineReport:
        """Execute all stages and write summary.json + report.html."""
        self.config.run_dir.mkdir(parents=True, exist_ok=True)
        prev_state = self._snapshot_state() if self.config.diff_enabled else {}
        started = datetime.now(timezone.utc).isoformat()
        report = PipelineReport(
            target=self.config.target,
            run_dir=str(self.config.run_dir),
            started_at=started,
        )

        self.log(f"[*] Starting APEX pipeline for {self.config.target}")
        self.log(f"[*] Output directory: {self.config.run_dir}")

        # Stage 1 & 2: Passive discovery (in parallel)
        self.log("[*] Running subfinder + waymore in parallel...")
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_sub = pool.submit(self.run_subfinder)
            f_way = pool.submit(self.run_waymore)
            for res in (f_sub.result(), f_way.result()):
                report.stages.append(res)
                self.log(f"[+] {res.name}: {res.status} ({res.items_found} items, {res.duration_sec:.1f}s)")

        # Stage 3: Live probing
        self.log("[*] Probing live hosts with httpx...")
        httpx_res = self.run_httpx()
        report.stages.append(httpx_res)
        self.log(f"[+] httpx: {httpx_res.status} ({httpx_res.items_found} items, {httpx_res.duration_sec:.1f}s)")

        if self.config.probe_waymore:
            self.log("[*] Probing archived waymore URLs with httpx...")
            wp_res = self.run_probe_waymore()
            report.stages.append(wp_res)
            self.log(f"[+] waymore_probe: {wp_res.status} ({wp_res.items_found} items, {wp_res.duration_sec:.1f}s)")

        # Stage 4 & 5: Visual recon + active crawling (in parallel)
        self.log("[*] Running gowitness + katana in parallel...")
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_gw = pool.submit(self.run_gowitness)
            f_kat = pool.submit(self.run_katana)
            for res in (f_gw.result(), f_kat.result()):
                report.stages.append(res)
                self.log(f"[+] {res.name}: {res.status} ({res.items_found} items, {res.duration_sec:.1f}s)")

        # Stage 6: Static JS analysis
        self.log("[*] Running jsluice JS analysis...")
        js_res = self.run_jsluice()
        report.stages.append(js_res)
        self.log(f"[+] jsluice: {js_res.status} ({js_res.items_found} items, {js_res.duration_sec:.1f}s)")

        # Ensure merged URLs exist even if jsluice was skipped
        if not self.config.all_urls_file.exists():
            self._merge_all_urls()

        report.finished_at = datetime.now(timezone.utc).isoformat()
        report.counts = {
            "subdomains": len(read_unique_lines([self.config.subdomains_file])),
            "waymore_urls": len(read_unique_lines([self.config.waymore_urls_file])),
            "waymore_live": len(read_unique_lines([self.config.waymore_live_urls_file])),
            "live_hosts": len(read_unique_lines([self.config.live_urls_file])),
            "katana_urls": len(read_unique_lines([self.config.katana_urls_file])),
            "all_urls": len(read_unique_lines([self.config.all_urls_file])),
            "js_urls": len(read_unique_lines([self.config.js_urls_file])),
            "sourcemaps": len(read_unique_lines([self.config.sourcemaps_file])),
            "jsluice_urls": len(parse_jsonl(self.config.jsluice_urls_file)),
            "jsluice_secrets": len(parse_jsonl(self.config.jsluice_secrets_file)),
        }

        diff_data: Dict[str, List[str]] = {}
        if self.config.diff_enabled:
            diff_data = self._write_diff(prev_state)

        if self.config.use_ai:
            self.log("[*] Running AI triage...")
            t_ai = time.monotonic()
            try:
                ai_cfg = AIConfig.load(
                    provider_override=self.config.ai_provider,
                    model_override=self.config.ai_model,
                )
                run_ai_triage(self.config, report.to_dict(), ai_cfg=ai_cfg)
                report.stages.append(
                    StageResult(
                        name="ai_triage",
                        status="completed",
                        duration_sec=time.monotonic() - t_ai,
                        items_found=1,
                        message=f"Saved AI triage to {self.config.ai_triage_file.name}",
                    )
                )
            except Exception as exc:  # noqa: BLE001
                report.stages.append(
                    StageResult(
                        name="ai_triage",
                        status="failed",
                        duration_sec=time.monotonic() - t_ai,
                        message=str(exc),
                    )
                )

        report_dict = report.to_dict()
        self.config.summary_file.write_text(
            json.dumps(report_dict, indent=2),
            encoding="utf-8",
        )
        html_path = generate_html_report(self.config, report_dict)

        if self.config.webhook_url:
            msg = (
                f"APEX finished `{self.config.target}`: "
                f"{report.counts['subdomains']} subdomains, "
                f"{report.counts['live_hosts']} live hosts, "
                f"{report.counts['jsluice_secrets']} JS secrets."
            )
            if diff_data:
                msg += (
                    f" (New: {len(diff_data['new_subdomains'])} subs, "
                    f"{len(diff_data['new_live_hosts'])} live)"
                )
            send_webhook(self.config.webhook_url, msg)

        self.log(f"[+] Pipeline finished. Summary: {self.config.summary_file} | Report: {html_path}")
        return report

