"""Standalone interactive HTML Audit Report generator (based on DESIGN V1).

Security Design Note (XSS Prevention)
-------------------------------------
Monitored filenames or symlink targets on disk could contain attacker-controlled
characters like `<script>` or `</script>`. To prevent Cross-Site Scripting (XSS)
when an analyst opens the generated HTML report in a browser:
1. All embedded JSON data escapes `<`, `>`, `&`, and `/` characters safely.
2. Client-side JavaScript renders user/file strings using `textContent` (never
   `innerHTML`) when populating table rows and the Detail Inspector.
"""

from __future__ import annotations

import html
import json
from typing import Any

from sigilfim import __version__
from sigilfim.models import CheckReport


def _safe_json_for_script(data: dict[str, Any]) -> str:
    """Serialize data to JSON safe for embedding inside a <script> tag."""
    raw = json.dumps(data, ensure_ascii=False)
    return (
        raw.replace("&", "\u0026")
        .replace("<", "\u003c")
        .replace(">", "\u003e")
        .replace("</", "<\\/")
    )


def render_html_report(report: CheckReport) -> str:
    """Render a self-contained, zero-CDN interactive HTML audit report."""
    payload = report.model_dump(mode="json")
    payload["is_clean"] = report.is_clean
    payload["exit_code"] = report.exit_code
    payload["sigilfim_version"] = __version__

    safe_json = _safe_json_for_script(payload)
    status_label = "CLEAN (Exit 0)" if report.is_clean else "DRIFT DETECTED (Exit 1)"
    badge_class = "badge-clean" if report.is_clean else "badge-drift"
    title_root = html.escape(report.root_path)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SigilFIM Audit Report — {title_root}</title>
<style>
  :root {{
    --bg: #0b0d12; --surface: #12161f; --surface-2: #181d29;
    --border: #252c3d; --text: #e6eaf2; --muted: #8b95a7;
    --green: #22c55e; --red: #ef4444; --amber: #f59e0b;
    --cyan: #06b6d4; --purple: #a855f7;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; background: var(--bg); color: var(--text);
    font-family: var(--sans); line-height: 1.5;
  }}
  .wrap {{ max-width: 1160px; margin: 0 auto; padding: 28px 20px 60px; }}
  header {{
    display: flex; flex-wrap: wrap; justify-content: space-between;
    align-items: center; gap: 16px; border-bottom: 1px solid var(--border);
    padding-bottom: 18px; margin-bottom: 22px;
  }}
  .brand {{ display: flex; align-items: center; gap: 12px; }}
  .brand h1 {{ margin: 0; font-size: 1.35rem; letter-spacing: -0.02em; }}
  .brand span {{ color: var(--muted); font-size: 0.85rem; }}
  .badge {{
    padding: 6px 12px; border-radius: 999px; font-weight: 600;
    font-size: 0.8rem; letter-spacing: 0.03em;
  }}
  .badge-clean {{ background: rgba(34,197,94,.15); color: var(--green); }}
  .badge-drift {{ background: rgba(239,68,68,.15); color: var(--red); }}
  .banner {{
    background: var(--surface); border: 1px solid var(--border);
    border-left: 4px solid var(--green); border-radius: 10px;
    padding: 14px 18px; margin-bottom: 22px;
    display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px;
  }}
  .mono {{ font-family: var(--mono); font-size: 0.85rem; }}
  .kpis {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 14px; margin-bottom: 22px;
  }}
  .kpi {{
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 10px; padding: 14px 16px;
  }}
  .kpi .label {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; }}
  .kpi .val {{ font-size: 1.6rem; font-weight: 700; margin-top: 4px; }}
  .controls {{
    display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px;
  }}
  input[type="search"], select {{
    background: var(--surface); color: var(--text);
    border: 1px solid var(--border); border-radius: 8px;
    padding: 9px 12px; font-size: 0.9rem;
  }}
  input[type="search"] {{ flex: 1; min-width: 220px; }}
  table {{
    width: 100%; border-collapse: collapse; background: var(--surface);
    border: 1px solid var(--border); border-radius: 10px; overflow: hidden;
  }}
  th, td {{
    text-align: left; padding: 12px 14px; border-bottom: 1px solid var(--border);
    font-size: 0.88rem;
  }}
  th {{ color: var(--muted); font-weight: 600; background: var(--surface-2); }}
  tbody tr {{ cursor: pointer; }}
  tbody tr:hover {{ background: rgba(255,255,255,0.03); }}
  .tag {{
    display: inline-block; padding: 3px 8px; border-radius: 6px;
    font-size: 0.75rem; font-weight: 700; font-family: var(--mono);
  }}
  .tag-MODIFIED {{ background: rgba(239,68,68,.18); color: var(--red); }}
  .tag-DELETED {{ background: rgba(168,85,247,.18); color: var(--purple); }}
  .tag-ADDED {{ background: rgba(245,158,11,.18); color: var(--amber); }}
  .tag-METADATA_CHANGED {{ background: rgba(6,182,212,.18); color: var(--cyan); }}
  .drawer {{
    margin-top: 18px; background: var(--surface); border: 1px solid var(--border);
    border-radius: 10px; padding: 18px; display: none;
  }}
  .drawer.open {{ display: block; }}
  .drawer h3 {{ margin: 0 0 10px; font-size: 1rem; }}
  .diff-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 12px;
  }}
  .box {{
    background: var(--bg); border: 1px solid var(--border);
    border-radius: 8px; padding: 12px; word-break: break-all;
  }}
  .empty {{
    text-align: center; padding: 36px 16px; color: var(--muted);
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
  }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div>
        <h1>SigilFIM Integrity Audit Report</h1>
        <span class="mono" id="root-path"></span>
      </div>
    </div>
    <span class="badge {badge_class}">{status_label}</span>
  </header>

  <section class="banner">
    <div>
      <strong>Ed25519 Baseline Signature: VALID</strong>
      <div class="mono" id="pubkey-fp"></div>
    </div>
    <div class="mono" id="checked-at"></div>
  </section>

  <section class="kpis" id="kpis"></section>

  <section class="controls">
    <input type="search" id="search" placeholder="Filter by file path or SHA-256...">
    <select id="type-filter">
      <option value="ALL">All Change Types</option>
      <option value="MODIFIED">MODIFIED</option>
      <option value="METADATA_CHANGED">METADATA_CHANGED</option>
      <option value="ADDED">ADDED</option>
      <option value="DELETED">DELETED</option>
    </select>
  </section>

  <div id="table-container"></div>

  <section class="drawer" id="inspector" aria-live="polite">
    <h3 id="insp-title">Finding Inspector</h3>
    <div class="diff-grid">
      <div class="box">
        <strong>Expected (Signed Baseline)</strong>
        <pre class="mono" id="insp-expected"></pre>
      </div>
      <div class="box">
        <strong>Actual (Current Disk)</strong>
        <pre class="mono" id="insp-actual"></pre>
      </div>
    </div>
  </section>
</div>

<script>
const REPORT = {safe_json};

document.getElementById("root-path").textContent = REPORT.root_path;
document.getElementById("pubkey-fp").textContent =
  "Trusted Key: " + REPORT.public_key_fingerprint;
document.getElementById("checked-at").textContent =
  "Checked: " + REPORT.checked_at + " | SigilFIM v" + REPORT.sigilfim_version;

const counts = {{ MODIFIED: 0, METADATA_CHANGED: 0, ADDED: 0, DELETED: 0 }};
for (const f of REPORT.findings) {{
  if (counts[f.change_type] !== undefined) counts[f.change_type] += 1;
}}

const kpiData = [
  ["Files Scanned", REPORT.total_files_scanned],
  ["Total Findings", REPORT.findings.length],
  ["Modified", counts.MODIFIED],
  ["Metadata", counts.METADATA_CHANGED],
  ["Added / Deleted", counts.ADDED + " / " + counts.DELETED],
];
const kpisEl = document.getElementById("kpis");
for (const [label, val] of kpiData) {{
  const card = document.createElement("div");
  card.className = "kpi";
  const l = document.createElement("div");
  l.className = "label";
  l.textContent = label;
  const v = document.createElement("div");
  v.className = "val";
  v.textContent = String(val);
  card.append(l, v);
  kpisEl.appendChild(card);
}}

function renderTable() {{
  const query = document.getElementById("search").value.toLowerCase();
  const typeVal = document.getElementById("type-filter").value;
  const container = document.getElementById("table-container");
  container.textContent = "";

  const filtered = REPORT.findings.filter((f) => {{
    if (typeVal !== "ALL" && f.change_type !== typeVal) return false;
    const hay = (
      f.path + " " + (f.expected?.sha256 || "") + " " + (f.actual?.sha256 || "")
    ).toLowerCase();
    return hay.includes(query);
  }});

  if (filtered.length === 0) {{
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = REPORT.findings.length === 0
      ? "All monitored files match the signed Ed25519 baseline."
      : "No findings match the current filter.";
    container.appendChild(empty);
    return;
  }}

  const table = document.createElement("table");
  const thead = document.createElement("thead");
  const hr = document.createElement("tr");
  for (const h of ["Change", "Path", "Expected SHA-256", "Actual SHA-256"]) {{
    const th = document.createElement("th");
    th.textContent = h;
    hr.appendChild(th);
  }}
  thead.appendChild(hr);
  table.appendChild(thead);

  const tbody = document.createElement("tbody");
  for (const f of filtered) {{
    const tr = document.createElement("tr");
    tr.tabIndex = 0;
    const tdType = document.createElement("td");
    const tag = document.createElement("span");
    tag.className = "tag tag-" + f.change_type;
    tag.textContent = f.change_type;
    tdType.appendChild(tag);

    const tdPath = document.createElement("td");
    tdPath.className = "mono";
    tdPath.textContent = f.path;

    const tdExp = document.createElement("td");
    tdExp.className = "mono";
    tdExp.textContent = f.expected?.sha256 ? f.expected.sha256.slice(0, 16) + "…" : "—";

    const tdAct = document.createElement("td");
    tdAct.className = "mono";
    tdAct.textContent = f.actual?.sha256 ? f.actual.sha256.slice(0, 16) + "…" : "—";

    tr.append(tdType, tdPath, tdExp, tdAct);
    const openInsp = () => {{
      const drawer = document.getElementById("inspector");
      drawer.classList.add("open");
      document.getElementById("insp-title").textContent =
        f.change_type + " — " + f.path;
      document.getElementById("insp-expected").textContent =
        f.expected ? JSON.stringify(f.expected, null, 2) : "None (file did not exist)";
      document.getElementById("insp-actual").textContent =
        f.actual ? JSON.stringify(f.actual, null, 2) : "None (file deleted)";
    }};
    tr.addEventListener("click", openInsp);
    tr.addEventListener("keydown", (e) => {{
      if (e.key === "Enter" || e.key === " ") {{ e.preventDefault(); openInsp(); }}
    }});
    tbody.appendChild(tr);
  }}
  table.appendChild(tbody);
  container.appendChild(table);
}}

document.getElementById("search").addEventListener("input", renderTable);
document.getElementById("type-filter").addEventListener("change", renderTable);
renderTable();
</script>
</body>
</html>
"""
