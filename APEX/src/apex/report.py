"""Static offline HTML report generator for APEX."""

import html
import json
from pathlib import Path
from typing import Dict, List

from .config import PipelineConfig
from .utils import parse_httpx_jsonl, parse_jsonl, read_unique_lines


def _load_json(path: Path) -> Dict:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _attach_source_urls(items: List[Dict], manifest: Dict[str, str]) -> List[Dict]:
    if not manifest:
        return items
    mapped: List[Dict] = []
    for item in items:
        copy = dict(item)
        fname = copy.get("filename")
        if isinstance(fname, str):
            base = Path(fname).name
            if base in manifest:
                copy["source_url"] = manifest[base]
        mapped.append(copy)
    return mapped


def _render_ai_section(ai_data: Dict, esc) -> str:
    if not ai_data:
        return ""

    if "raw_analysis" in ai_data and not ai_data.get("priority_targets"):
        return (
            f"<h2>AI Triage ({esc(ai_data.get('provider', ''))} / {esc(ai_data.get('model', ''))})</h2>"
            f"<pre>{esc(ai_data.get('raw_analysis', ''))}</pre>"
        )

    targets_html = "".join(
        f"<li><b><a href=\"{esc(t.get('url', ''))}\" target=\"_blank\" rel=\"noreferrer\">{esc(t.get('url', ''))}</a></b>"
        f" &mdash; {esc(t.get('reason', ''))}</li>"
        for t in (ai_data.get("priority_targets") or [])
    )
    secrets_html = "".join(
        f"<li><b>[{esc(s.get('likelihood', 'unknown'))}]</b> {esc(s.get('finding', ''))} &mdash; {esc(s.get('reason', ''))}</li>"
        for s in (ai_data.get("secret_triage") or [])
    )
    endpoints_html = "".join(
        f"<li><code>{esc(e.get('endpoint', ''))}</code> &mdash; {esc(e.get('test_idea', ''))}</li>"
        for e in (ai_data.get("high_risk_endpoints") or [])
    )
    params_html = "".join(
        f"<li><b>[{esc(p.get('bug_class', ''))}]</b> <code>{esc(p.get('url', ''))}</code> &mdash; {esc(p.get('reason', ''))}</li>"
        for p in (ai_data.get("parameter_candidates") or [])
    )
    paths_html = "".join(
        f"<li><code>{esc(p)}</code></li>"
        for p in (ai_data.get("suggested_paths") or [])
    )
    steps_html = "".join(f"<li>{esc(step)}</li>" for step in (ai_data.get("next_steps") or []))

    return f"""
    <section class="ai-box">
      <h2>AI Triage ({esc(ai_data.get('provider', ''))} / {esc(ai_data.get('model', ''))})</h2>
      <div class="ai-grid">
        <div><h3>Priority Targets</h3><ul>{targets_html or '<li>None highlighted.</li>'}</ul></div>
        <div><h3>Secret Triage</h3><ul>{secrets_html or '<li>No secrets to triage.</li>'}</ul></div>
        <div><h3>High-Risk Endpoints</h3><ul>{endpoints_html or '<li>None highlighted.</li>'}</ul></div>
        <div><h3>Parameter Candidates</h3><ul>{params_html or '<li>None highlighted.</li>'}</ul></div>
        <div><h3>Suggested Fuzz Paths</h3><ul>{paths_html or '<li>None generated.</li>'}</ul></div>
        <div><h3>Recommended Next Steps</h3><ul>{steps_html or '<li>No next steps.</li>'}</ul></div>
      </div>
    </section>
    """


def _render_diff_section(diff_data: Dict, esc) -> str:
    if not diff_data:
        return ""
    new_subs = diff_data.get("new_subdomains") or []
    new_live = diff_data.get("new_live_hosts") or []
    new_js = diff_data.get("new_js_urls") or []
    if not (new_subs or new_live or new_js):
        return '<section class="ai-box"><h2>Scan Diff</h2><p>No new subdomains, live hosts, or JS URLs since last scan.</p></section>'
    subs_html = "".join(f"<li>{esc(s)}</li>" for s in new_subs[:100])
    live_html = "".join(f"<li>{esc(u)}</li>" for u in new_live[:100])
    js_html = "".join(f"<li>{esc(j)}</li>" for j in new_js[:100])
    return f"""
    <section class="ai-box">
      <h2>Changes Since Last Scan</h2>
      <div class="ai-grid">
        <div><h3>New Subdomains ({len(new_subs)})</h3><ul>{subs_html or '<li>None</li>'}</ul></div>
        <div><h3>New Live Hosts ({len(new_live)})</h3><ul>{live_html or '<li>None</li>'}</ul></div>
        <div><h3>New JS URLs ({len(new_js)})</h3><ul>{js_html or '<li>None</li>'}</ul></div>
      </div>
    </section>
    """


def generate_html_report(config: PipelineConfig, report_dict: Dict) -> Path:
    """Write a self-contained offline report.html inside config.run_dir."""
    hosts = parse_httpx_jsonl(config.httpx_jsonl_file)
    manifest = _load_json(config.js_manifest_file)
    jsluice_urls = _attach_source_urls(parse_jsonl(config.jsluice_urls_file), manifest)
    jsluice_secrets = _attach_source_urls(parse_jsonl(config.jsluice_secrets_file), manifest)
    all_urls = read_unique_lines([config.all_urls_file])
    sourcemaps = read_unique_lines([config.sourcemaps_file])
    ai_data = _load_json(config.ai_triage_file)
    diff_data = _load_json(config.diff_file)

    shots: List[str] = []
    if config.gowitness_screenshots_dir.is_dir():
        for img in sorted(config.gowitness_screenshots_dir.iterdir()):
            if img.is_file() and img.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"}:
                shots.append(img.name)

    counts = report_dict.get("counts", {})
    stages = report_dict.get("stages", [])

    def esc(val: object) -> str:
        return html.escape(str(val if val is not None else ""))

    cards_html = "".join(
        f'<div class="card"><div class="label">{esc(label)}</div><div class="val">{esc(counts.get(key, 0))}</div></div>'
        for label, key in [
            ("Subdomains", "subdomains"),
            ("Live Hosts", "live_hosts"),
            ("Archived URLs", "waymore_urls"),
            ("Crawled URLs", "katana_urls"),
            ("JS Files", "js_urls"),
            ("JSluice URLs", "jsluice_urls"),
            ("JSluice Secrets", "jsluice_secrets"),
        ]
    )

    stages_rows = "".join(
        f"<tr><td><b>{esc(s.get('name'))}</b></td><td>{esc(s.get('status'))}</td>"
        f"<td>{esc(s.get('items_found'))}</td><td>{esc(s.get('duration_sec'))}s</td>"
        f"<td>{esc(s.get('message'))}</td></tr>"
        for s in stages
    )

    hosts_rows = "".join(
        f"<tr><td><a href=\"{esc(h.get('url', ''))}\" target=\"_blank\" rel=\"noreferrer\">{esc(h.get('url', ''))}</a></td>"
        f"<td>{esc(h.get('status_code', ''))}</td>"
        f"<td>{esc(h.get('title', ''))}</td>"
        f"<td>{esc(', '.join(h.get('tech') or []))}</td>"
        f"<td>{esc(h.get('content_length', ''))}</td></tr>"
        for h in hosts
    )

    shots_html = "".join(
        f'<div class="shot" onclick="openLightbox(\'./04_gowitness/screenshots/{esc(name)}\')">'
        f'<img src="./04_gowitness/screenshots/{esc(name)}" loading="lazy" alt="{esc(name)}" />'
        f'<div class="cap">{esc(name)}</div></div>'
        for name in shots
    )

    secrets_json = esc(json.dumps(jsluice_secrets, indent=2)) if jsluice_secrets else "No secrets detected."
    js_urls_json = esc(json.dumps(jsluice_urls[:300], indent=2)) if jsluice_urls else "No JS URLs extracted."
    url_preview = "".join(f"<li>{esc(u)}</li>" for u in all_urls[:1000])
    sourcemaps_html = (
        "<h2>Exposed Source Maps</h2><ul>" + "".join(f"<li>{esc(m)}</li>" for m in sourcemaps) + "</ul>"
        if sourcemaps
        else ""
    )
    ai_section = _render_ai_section(ai_data, esc)
    diff_section = _render_diff_section(diff_data, esc)

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>APEX Report - {esc(config.target)}</title>
<style>
  body {{ margin:0; font-family:system-ui,-apple-system,sans-serif; background:#0d1117; color:#e6edf3; padding:24px; }}
  h1,h2,h3 {{ margin-top:22px; }}
  .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:12px; margin:16px 0; }}
  .card {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:12px; }}
  .label {{ color:#8b949e; font-size:12px; text-transform:uppercase; }}
  .val {{ font-size:22px; font-weight:600; color:#58a6ff; margin-top:4px; }}
  .ai-box {{ background:#161b22; border:1px solid #388bfd; border-radius:8px; padding:16px; margin:18px 0; }}
  .ai-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:14px; }}
  .filter {{ width:100%; max-width:420px; background:#0d1117; color:#e6edf3; border:1px solid #30363d; border-radius:6px; padding:8px 10px; margin:8px 0; font-size:14px; }}
  table {{ width:100%; border-collapse:collapse; background:#161b22; border:1px solid #30363d; margin-top:8px; }}
  th,td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #30363d; font-size:13px; }}
  th {{ background:#1c2128; color:#8b949e; }}
  a {{ color:#58a6ff; text-decoration:none; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(240px,1fr)); gap:12px; margin-top:10px; }}
  .shot {{ background:#161b22; border:1px solid #30363d; border-radius:8px; overflow:hidden; cursor:pointer; }}
  .shot:hover {{ border-color:#58a6ff; }}
  .shot img {{ width:100%; height:160px; object-fit:cover; display:block; background:#000; }}
  .cap {{ padding:8px; font-size:12px; color:#8b949e; word-break:break-all; }}
  pre {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:12px; overflow-x:auto; font-size:12px; }}
  ul.url-list {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:12px 28px; font-size:13px; max-height:360px; overflow-y:auto; }}
  .modal {{ display:none; position:fixed; inset:0; background:rgba(0,0,0,0.88); align-items:center; justify-content:center; z-index:999; padding:24px; }}
  .modal.open {{ display:flex; }}
  .modal img {{ max-width:95vw; max-height:90vh; border-radius:6px; border:1px solid #30363d; }}
</style>
</head>
<body>
  <h1>APEX Report: {esc(config.target)}</h1>
  <div class="cards">{cards_html}</div>
  {diff_section}
  {ai_section}
  {sourcemaps_html}

  <h2>Pipeline Stages</h2>
  <table><thead><tr><th>Stage</th><th>Status</th><th>Items</th><th>Duration</th><th>Details</th></tr></thead><tbody>{stages_rows}</tbody></table>

  <h2>Live Hosts (httpx)</h2>
  <input class="filter" id="hostFilter" placeholder="Filter live hosts by URL, status, title, or tech..." oninput="filterTable('hostFilter', 'hostTable')" />
  <table id="hostTable"><thead><tr><th>URL</th><th>Status</th><th>Title</th><th>Tech</th><th>Length</th></tr></thead><tbody>{hosts_rows or '<tr><td colspan="5">No live hosts recorded.</td></tr>'}</tbody></table>

  <h2>Screenshots (gowitness)</h2>
  <div class="grid">{shots_html or '<p>No screenshots captured.</p>'}</div>

  <h2>JSluice Secrets ({len(jsluice_secrets)})</h2>
  <pre>{secrets_json}</pre>

  <h2>JSluice Extracted URLs ({len(jsluice_urls)})</h2>
  <pre>{js_urls_json}</pre>

  <h2>All Discovered URLs (showing up to 1000 of {len(all_urls)})</h2>
  <input class="filter" id="urlFilter" placeholder="Filter URLs (e.g. .js, api, admin, token)..." oninput="filterList('urlFilter', 'urlList')" />
  <ul class="url-list" id="urlList">{url_preview or '<li>No URLs discovered.</li>'}</ul>

  <div class="modal" id="lightbox" onclick="this.classList.remove('open')">
    <img id="lightboxImg" src="" alt="Screenshot preview" />
  </div>
<script>
function filterTable(inputId, tableId) {{
  const q = document.getElementById(inputId).value.toLowerCase();
  const rows = document.getElementById(tableId).tBodies[0].rows;
  for (const r of rows) {{
    r.style.display = r.textContent.toLowerCase().includes(q) ? '' : 'none';
  }}
}}
function filterList(inputId, listId) {{
  const q = document.getElementById(inputId).value.toLowerCase();
  const items = document.getElementById(listId).children;
  for (const li of items) {{
    li.style.display = li.textContent.toLowerCase().includes(q) ? '' : 'none';
  }}
}}
function openLightbox(src) {{
  document.getElementById('lightboxImg').src = src;
  document.getElementById('lightbox').classList.add('open');
}}
</script>
</body>
</html>
"""
    out_path = config.run_dir / "report.html"
    out_path.write_text(doc, encoding="utf-8")
    return out_path
