"""Unit tests for APEX CLI, pipeline, utils, AI triage, and offline HTML report."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from apex.ai import AIConfig, ask_scan, build_triage_payload, run_ai_triage
from apex.cli import main as cli_main
from apex.config import PipelineConfig
from apex.pipeline import ReconPipeline
from apex.utils import (
    extract_js_urls,
    filter_excluded,
    filter_static_urls,
    parse_headers,
    read_unique_lines,
    write_lines,
)


class TestUtils(unittest.TestCase):
    def test_read_unique_lines_and_extract_js(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "a.txt"
            p2 = Path(tmp) / "b.txt"
            write_lines(p1, ["https://a.com/app.js", "https://a.com/index.html", ""])
            write_lines(p2, ["https://a.com/app.js", "https://a.com/main.js?v=123"])

            merged = read_unique_lines([p1, p2])
            self.assertEqual(
                merged,
                [
                    "https://a.com/app.js",
                    "https://a.com/index.html",
                    "https://a.com/main.js?v=123",
                ],
            )
            self.assertEqual(
                extract_js_urls(merged),
                ["https://a.com/app.js", "https://a.com/main.js?v=123"],
            )

    def test_parse_headers(self) -> None:
        hdrs = parse_headers(["X-Bug-Bounty: researcher1", "User-Agent: CustomAgent/2.0", "malformed"])
        self.assertEqual(hdrs["X-Bug-Bounty"], "researcher1")
        self.assertEqual(hdrs["User-Agent"], "CustomAgent/2.0")
        self.assertNotIn("malformed", hdrs)

    def test_filter_excluded(self) -> None:
        items = [
            "api.example.com",
            "app.dev.example.com",
            "status.example.com",
            "staging-1.example.com",
        ]
        kept = filter_excluded(items, ["*.dev.*", "status.example.com", r"regex:^staging-\d+"])
        self.assertEqual(kept, ["api.example.com"])

    def test_filter_static_urls(self) -> None:
        urls = [
            "https://example.com/app.js",
            "https://example.com/logo.png",
            "https://example.com/style.css?v=1",
            "https://example.com/api/v1/users?id=1",
        ]
        self.assertEqual(
            filter_static_urls(urls),
            ["https://example.com/app.js", "https://example.com/api/v1/users?id=1"],
        )


class TestPipelineAndReport(unittest.TestCase):
    def test_full_pipeline_and_offline_html_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = PipelineConfig(
                target="example.com",
                output_dir=Path(tmp),
                rate_limit=15,
                extra_headers=["X-Bug-Bounty: test-handle"],
                exclude_patterns=["outofscope.example.com"],
                max_js_files=250,
                probe_waymore=True,
                check_sourcemaps=True,
                diff_enabled=True,
                webhook_url="https://hooks.example.invalid/webhook",
                resume=False,
            )
            cfg.run_dir.mkdir(parents=True, exist_ok=True)
            write_lines(cfg.subdomains_file, ["example.com", "www.example.com"])
            pipeline = ReconPipeline(cfg, log_fn=lambda _: None)
            recorded_cmds = []

            def fake_which(name: str) -> str:
                return f"/usr/bin/{name}"

            def fake_run(cmd, cwd=None, capture_output=True, text=True, timeout=None, check=False):
                recorded_cmds.append(cmd)
                tool = cmd[0]
                if tool == "subfinder":
                    write_lines(
                        cfg.subdomains_file,
                        ["api.example.com", "www.example.com", "outofscope.example.com"],
                    )
                elif tool == "waymore":
                    write_lines(cfg.waymore_urls_file, ["https://www.example.com/old.js"])
                elif tool == "httpx":
                    out_file = Path(cmd[cmd.index("-o") + 1])
                    if out_file == cfg.waymore_live_jsonl_file:
                        out_file.write_text(
                            json.dumps({"url": "https://www.example.com/old.js", "status_code": 200}) + "\n",
                            encoding="utf-8",
                        )
                    else:
                        out_file.write_text(
                            json.dumps({
                                "url": "https://www.example.com",
                                "status_code": 200,
                                "title": "Example <Site>",
                                "tech": ["Nginx"],
                                "content_length": 1234,
                            }) + "\n",
                            encoding="utf-8",
                        )
                elif tool == "gowitness":
                    cfg.gowitness_screenshots_dir.mkdir(parents=True, exist_ok=True)
                    (cfg.gowitness_screenshots_dir / "https_www.example.com.png").write_bytes(b"PNGDATA")
                    cfg.gowitness_db.write_text("sqlite", encoding="utf-8")
                elif tool == "katana":
                    write_lines(
                        cfg.katana_urls_file,
                        ["https://www.example.com/app.js", "https://www.example.com/login"],
                    )
                elif tool == "jsluice":
                    if cmd[1] == "urls":
                        return type("Proc", (), {"returncode": 0, "stdout": '{"url":"/api/v1/users","filename":"sample.js"}\n', "stderr": ""})()
                    return type("Proc", (), {"returncode": 0, "stdout": '{"kind":"api_key","data":"test","filename":"sample.js"}\n', "stderr": ""})()
                return type("Proc", (), {"returncode": 0, "stdout": "", "stderr": ""})()

            def fake_download(
                js_urls,
                dest_dir,
                max_workers=10,
                max_files=500,
                rate_limit=20,
                extra_headers=None,
                manifest_path=None,
            ):
                self.assertEqual(max_files, 250)
                self.assertEqual(rate_limit, 15)
                self.assertEqual(extra_headers, ["X-Bug-Bounty: test-handle"])
                dest_dir.mkdir(parents=True, exist_ok=True)
                js_file = dest_dir / "sample.js"
                js_file.write_text("fetch('/api/v1/users')", encoding="utf-8")
                if manifest_path is not None:
                    manifest_path.write_text(
                        json.dumps({"sample.js": "https://www.example.com/app.js"}),
                        encoding="utf-8",
                    )
                return [js_file]

            with (
                patch("shutil.which", side_effect=fake_which),
                patch("subprocess.run", side_effect=fake_run),
                patch("apex.pipeline.download_js_files", side_effect=fake_download),
                patch("apex.pipeline.check_sourcemaps", return_value=["https://www.example.com/app.js.map"]),
                patch("apex.pipeline.send_webhook", return_value=True) as mock_hook,
            ):
                report = pipeline.run_all()

            self.assertEqual(len(report.stages), 7)  # 6 core + waymore_probe
            self.assertTrue(all(s.status == "completed" for s in report.stages))
            self.assertEqual(report.counts["subdomains"], 3)  # outofscope.example.com excluded
            self.assertNotIn("outofscope.example.com", read_unique_lines([cfg.subdomains_file]))
            self.assertEqual(report.counts["live_hosts"], 1)
            self.assertEqual(report.counts["waymore_live"], 1)
            self.assertEqual(report.counts["sourcemaps"], 1)
            self.assertEqual(report.counts["js_urls"], 2)
            self.assertTrue(cfg.summary_file.exists())
            self.assertTrue(cfg.diff_file.exists())
            diff_data = json.loads(cfg.diff_file.read_text(encoding="utf-8"))
            self.assertEqual(diff_data["new_subdomains"], ["api.example.com"])
            mock_hook.assert_called_once()

            gw_cmd = next(c for c in recorded_cmds if c[0] == "gowitness")
            self.assertIn("--chrome-header", gw_cmd)
            self.assertIn("X-Bug-Bounty: test-handle", gw_cmd)
            self.assertEqual(gw_cmd[gw_cmd.index("--threads") + 1], "5")

            katana_cmd = next(c for c in recorded_cmds if c[0] == "katana")
            self.assertIn("-fs", katana_cmd)
            self.assertIn("dn", katana_cmd)

            html_report = cfg.run_dir / "report.html"
            self.assertTrue(html_report.exists())
            content = html_report.read_text(encoding="utf-8")
            self.assertIn("Example &lt;Site&gt;", content)
            self.assertIn("./04_gowitness/screenshots/https_www.example.com.png", content)
            self.assertIn("https://www.example.com/app.js", content)
            self.assertIn("filterTable", content)


class TestAITriage(unittest.TestCase):
    def test_ai_config_and_triage_mocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = PipelineConfig(target="example.com", output_dir=Path(tmp))
            cfg.run_dir.mkdir(parents=True)
            js_dir = cfg.run_dir / "06_js_files"
            js_dir.mkdir(parents=True)
            (js_dir / "abc.js").write_text("const key = 'secret123';\nconsole.log(key);", encoding="utf-8")
            cfg.js_manifest_file.write_text(
                json.dumps({"abc.js": "https://example.com/main.js"}),
                encoding="utf-8",
            )
            cfg.jsluice_secrets_file.write_text(
                json.dumps({"kind": "api_key", "line": 1, "filename": "abc.js"}) + "\n",
                encoding="utf-8",
            )
            payload = build_triage_payload(cfg, {"counts": {"live_hosts": 1}})
            self.assertEqual(payload["jsluice_secrets_sample"][0]["source_url"], "https://example.com/main.js")
            self.assertIn("secret123", payload["jsluice_secrets_sample"][0]["code_context"])

            ai_cfg = AIConfig(provider="nvidia", api_key="nvapi-test", model="meta/llama-3.3-70b-instruct")
            fake_json = json.dumps({
                "priority_targets": [{"url": "https://example.com", "reason": "Admin panel"}],
                "secret_triage": [],
                "high_risk_endpoints": [],
                "parameter_candidates": [{"url": "https://example.com?next=/", "bug_class": "Open Redirect", "reason": "next param"}],
                "suggested_paths": ["/api/v2/admin", "/api/v2/export"],
                "next_steps": ["Check auth"],
            })
            with patch("apex.ai.call_chat_completion", return_value=fake_json):
                res = run_ai_triage(cfg, {"counts": {}}, ai_cfg=ai_cfg)
            self.assertEqual(res["provider"], "nvidia")
            self.assertTrue(cfg.ai_triage_file.exists())
            self.assertTrue(cfg.ai_wordlist_file.exists())
            self.assertEqual(read_unique_lines([cfg.ai_wordlist_file]), ["/api/v2/admin", "/api/v2/export"])

            with patch("apex.ai.call_chat_completion", return_value="Found Nginx on https://example.com"):
                ans = ask_scan(cfg, "Which host runs Nginx?", {"counts": {}}, ai_cfg=ai_cfg)
                self.assertIn("Nginx", ans)

            # Multi-provider profile saving & switching
            cfg_file = Path(tmp) / "ai_config.json"
            AIConfig(
                provider="openrouter",
                api_key="sk-or-test",
                model="deepseek/deepseek-chat",
                base_url="https://openrouter.ai/api/v1/chat/completions",
            ).save(cfg_file)
            AIConfig(
                provider="venice",
                api_key="ven-test",
                model="llama-3.3-70b",
                base_url="https://api.venice.ai/api/v1/chat/completions",
            ).save(cfg_file)

            loaded_or = AIConfig.load(config_path=cfg_file, provider_override="openrouter")
            self.assertEqual(loaded_or.api_key, "sk-or-test")
            self.assertEqual(loaded_or.model, "deepseek/deepseek-chat")

            loaded_ven = AIConfig.load(config_path=cfg_file, provider_override="venice")
            self.assertEqual(loaded_ven.api_key, "ven-test")

            # Environment-variable-only loading (no config file)
            missing_cfg = Path(tmp) / "does_not_exist.json"
            with patch.dict(
                "os.environ",
                {
                    "APEX_AI_PROVIDER": "nvidia",
                    "NVIDIA_API_KEY": "nvapi-env-only",
                },
                clear=False,
            ):
                env_cfg = AIConfig.load(config_path=missing_cfg)
                self.assertEqual(env_cfg.provider, "nvidia")
                self.assertEqual(env_cfg.api_key, "nvapi-env-only")
                self.assertFalse(missing_cfg.exists())


class TestCLI(unittest.TestCase):
    def test_cli_check_and_scan(self) -> None:
        with patch("apex.cli.check_tools", return_value={"subfinder": "/usr/bin/subfinder"}):
            rc = cli_main(["check"])
            self.assertEqual(rc, 0)

        with tempfile.TemporaryDirectory() as tmp:
            with patch("apex.cli.ReconPipeline") as mock_pipe:
                mock_pipe.return_value.run_all.return_value = type("Rep", (), {"stages": []})()
                rc = cli_main([
                    "scan", "-t", "example.com", "-o", tmp,
                    "--skip", "gowitness", "--exclude", "*.dev.example.com", "--max-js", "100",
                ])
                self.assertEqual(rc, 0)
                mock_pipe.assert_called_once()


if __name__ == "__main__":
    unittest.main()
