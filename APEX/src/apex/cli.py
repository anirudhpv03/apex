"""Command-line interface for APEX."""

import argparse
from getpass import getpass
import json
from pathlib import Path
import sys
from typing import List, Optional

from .ai import AIConfig, PROVIDER_DEFAULTS, ask_scan, run_ai_triage
from .config import PipelineConfig, REQUIRED_TOOLS, check_tools
from .pipeline import ReconPipeline
from .report import generate_html_report
from .utils import read_unique_lines


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apex",
        description="Linux CLI recon pipeline combining subfinder, waymore, httpx, gowitness, katana, and jsluice.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("check", help="Verify that all required external binaries are installed in PATH.")

    # config
    provider_choices = list(PROVIDER_DEFAULTS.keys()) + ["custom"]
    cfg_p = subparsers.add_parser("config", help="Configure AI provider and API key (OpenRouter, Venice, NVIDIA, Groq, DeepSeek, etc.).")
    cfg_p.add_argument("--provider", choices=provider_choices, help="AI provider.")
    cfg_p.add_argument("--model", help="Model name (e.g. deepseek/deepseek-chat, meta/llama-3.3-70b-instruct).")
    cfg_p.add_argument("--api-key", help="API key (if omitted, prompts securely unless provider is ollama).")
    cfg_p.add_argument("--base-url", help="Custom OpenAI-compatible chat completions URL.")

    # triage
    tri_p = subparsers.add_parser("triage", help="Run AI triage on an existing scan output directory.")
    tri_p.add_argument("run_dir", help="Path to target scan directory (e.g. ./recon_results/example.com).")
    tri_p.add_argument("--provider", choices=provider_choices, help="Override configured AI provider.")
    tri_p.add_argument("--model", help="Override configured AI model.")

    # ask
    ask_p = subparsers.add_parser("ask", help="Ask a natural-language question about a saved scan folder.")
    ask_p.add_argument("run_dir", help="Path to target scan directory (e.g. ./recon_results/example.com).")
    ask_p.add_argument("question", help="Question to ask about the scan results.")
    ask_p.add_argument("--provider", choices=provider_choices, help="Override configured AI provider.")
    ask_p.add_argument("--model", help="Override configured AI model.")

    # scan
    scan_p = subparsers.add_parser("scan", help="Run the 6-stage recon pipeline against one or more targets.")
    target_grp = scan_p.add_mutually_exclusive_group(required=True)
    target_grp.add_argument("-t", "--target", help="Single target root domain (e.g. example.com).")
    target_grp.add_argument("-l", "--list", dest="target_list", help="File containing one target domain per line.")

    scan_p.add_argument("-o", "--output", default="./recon_results", help="Base output directory (default: ./recon_results).")
    scan_p.add_argument("--threads", type=int, default=25, help="Concurrency/threads for httpx and katana (default: 25).")
    scan_p.add_argument("--rate-limit", type=int, default=50, help="Requests/sec rate limit for httpx, katana, and JS fetches (default: 50).")
    scan_p.add_argument("--depth", type=int, default=3, help="Katana crawl depth (default: 3).")
    scan_p.add_argument("--headless", action="store_true", help="Enable headless browser mode in katana.")
    scan_p.add_argument(
        "--waymore-mode",
        choices=["U", "R"],
        default="U",
        help="waymore mode: U (URLs only) or R (URLs + archived responses).",
    )
    scan_p.add_argument(
        "--skip",
        nargs="*",
        default=[],
        choices=list(REQUIRED_TOOLS),
        help="Skip one or more pipeline stages.",
    )
    scan_p.add_argument("--no-resume", action="store_true", help="Re-run stages even if output files already exist.")
    scan_p.add_argument("-H", "--header", action="append", default=[], help="Custom HTTP header for active tools.")
    scan_p.add_argument("--exclude", action="append", default=[], help="Exclude pattern (substring, glob, or regex:<pat>).")
    scan_p.add_argument("--exclude-file", help="File containing out-of-scope patterns (one per line).")
    scan_p.add_argument("--max-js", type=int, default=500, help="Maximum JS files to download for jsluice (default: 500).")
    scan_p.add_argument("--probe-waymore", action="store_true", help="Probe archived waymore URLs with httpx.")
    scan_p.add_argument("--check-sourcemaps", action="store_true", help="Check collected .js URLs for exposed .js.map files.")
    scan_p.add_argument("--keep-static", action="store_true", help="Keep static asset URLs (.png, .css, .woff, etc.) in all_urls.")
    scan_p.add_argument("--diff", action="store_true", help="Compute diff.json against previous scan results for this target.")
    scan_p.add_argument("--webhook", help="Discord/Slack webhook URL for scan completion alerts.")
    scan_p.add_argument("--ai", action="store_true", help="Run optional AI triage after jsluice completes.")
    scan_p.add_argument("--provider", choices=provider_choices, help="Override configured AI provider when --ai is set.")
    scan_p.add_argument("--model", help="Override configured AI model when --ai is set.")
    scan_p.add_argument("--timeout", type=int, default=None, help="Optional timeout in seconds per stage.")

    return parser


def cmd_check() -> int:
    status = check_tools()
    missing = 0
    print("APEX Dependency Check:")
    for tool, path in status.items():
        if path:
            print(f"  [OK]      {tool:<10} -> {path}")
        else:
            print(f"  [MISSING] {tool:<10} -> not found in PATH")
            missing += 1
    if missing:
        print("\nRun ./install.sh on Linux to install missing tools.")
        return 1
    print("\nAll required tools are installed.")
    return 0


def cmd_config(args: argparse.Namespace) -> int:
    existing = AIConfig.load()
    provider = args.provider or input(f"AI provider [nvidia/openai/ollama/custom] ({existing.provider}): ").strip() or existing.provider
    provider = provider.lower()
    defaults = PROVIDER_DEFAULTS.get(provider, PROVIDER_DEFAULTS["nvidia"])

    default_model = defaults["model"] if provider != existing.provider else existing.model
    model = args.model or input(f"Model ({default_model}): ").strip() or default_model

    default_url = defaults["base_url"] if provider != existing.provider else existing.base_url
    base_url = args.base_url or (
        input(f"Base URL ({default_url}): ").strip() if provider == "custom" else default_url
    ) or default_url

    api_key = args.api_key
    if api_key is None and provider != "ollama":
        api_key = getpass("API Key (leave blank to keep existing): ").strip() or existing.api_key
    elif api_key is None:
        api_key = ""

    saved_path = AIConfig(
        provider=provider,
        api_key=api_key,
        model=model,
        base_url=base_url,
    ).save()
    print(f"[+] AI configuration saved to {saved_path}")
    return 0


def cmd_triage(
    run_dir_str: str,
    provider: Optional[str] = None,
    model: Optional[str] = None,
) -> int:
    run_dir = Path(run_dir_str).resolve()
    if not run_dir.is_dir():
        print(f"[!] Scan directory not found: {run_dir}", file=sys.stderr)
        return 1
    summary_path = run_dir / "summary.json"
    summary: dict = {}
    if summary_path.is_file():
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    target = summary.get("target") or run_dir.name
    cfg = PipelineConfig(target=target, output_dir=run_dir.parent)
    ai_cfg = AIConfig.load(provider_override=provider, model_override=model)
    result = run_ai_triage(cfg, summary, ai_cfg=ai_cfg)
    html_path = generate_html_report(cfg, summary)
    print(f"[+] AI triage ({ai_cfg.provider} / {ai_cfg.model}) saved to {cfg.ai_triage_file}")
    print(f"[+] Updated report: {html_path}")
    return 0 if result else 1


def cmd_ask(
    run_dir_str: str,
    question: str,
    provider: Optional[str] = None,
    model: Optional[str] = None,
) -> int:
    run_dir = Path(run_dir_str).resolve()
    if not run_dir.is_dir():
        print(f"[!] Scan directory not found: {run_dir}", file=sys.stderr)
        return 1
    summary_path = run_dir / "summary.json"
    summary: dict = {}
    if summary_path.is_file():
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    target = summary.get("target") or run_dir.name
    cfg = PipelineConfig(target=target, output_dir=run_dir.parent)
    ai_cfg = AIConfig.load(provider_override=provider, model_override=model)
    answer = ask_scan(cfg, question, summary, ai_cfg=ai_cfg)
    print(answer)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "check":
        return cmd_check()

    if args.command == "config":
        return cmd_config(args)

    if args.command == "triage":
        return cmd_triage(args.run_dir, provider=args.provider, model=args.model)

    if args.command == "ask":
        return cmd_ask(args.run_dir, args.question, provider=args.provider, model=args.model)

    if args.command == "scan":
        if args.target:
            targets = [args.target.strip()]
        else:
            list_path = Path(args.target_list)
            if not list_path.is_file():
                print(f"[!] Target list file not found: {list_path}", file=sys.stderr)
                return 1
            targets = read_unique_lines([list_path])

        if not targets:
            print("[!] No valid targets provided.", file=sys.stderr)
            return 1

        excludes = list(args.exclude or [])
        if args.exclude_file:
            ex_path = Path(args.exclude_file)
            if not ex_path.is_file():
                print(f"[!] Exclude file not found: {ex_path}", file=sys.stderr)
                return 1
            excludes.extend(read_unique_lines([ex_path]))

        output_dir = Path(args.output).resolve()
        for target in targets:
            cfg = PipelineConfig(
                target=target,
                output_dir=output_dir,
                threads=args.threads,
                rate_limit=args.rate_limit,
                katana_depth=args.depth,
                headless_katana=args.headless,
                waymore_mode=args.waymore_mode,
                skip_tools=args.skip,
                resume=not args.no_resume,
                timeout_per_stage=args.timeout,
                extra_headers=args.header,
                exclude_patterns=excludes,
                max_js_files=args.max_js,
                use_ai=args.ai,
                ai_provider=args.provider,
                ai_model=args.model,
                probe_waymore=args.probe_waymore,
                check_sourcemaps=args.check_sourcemaps,
                keep_static=args.keep_static,
                diff_enabled=args.diff,
                webhook_url=args.webhook,
            )
            pipeline = ReconPipeline(cfg)
            report = pipeline.run_all()

            print(f"\n=== Summary for {target} ===")
            for stage in report.stages:
                print(
                    f"  {stage.name:<10} | {stage.status:<9} | "
                    f"{stage.items_found:>6} items | {stage.duration_sec:>5.1f}s | {stage.message}"
                )
            print(f"  Report: {cfg.run_dir / 'report.html'}\n")
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
