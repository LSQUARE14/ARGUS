"""Tests-only shell preview. No database, scanners or operational data."""

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape

ROOT = Path(__file__).resolve().parents[2]
app = FastAPI()
app.mount("/static", StaticFiles(directory=ROOT / "app/static"), name="static")
environment = Environment(
    loader=FileSystemLoader(ROOT / "app/templates"), autoescape=select_autoescape()
)
TEMPLATE = environment.from_string("""{% extends "base.html" %}
{% block title %}Shell verification{% endblock %}
{% block content %}
<div class="page-heading"><div><p class="eyebrow">Shell verification fixture</p>
<h1>Reporting workspace</h1><p class="page-description">Tests-only layout preview.</p></div></div>
<div class="metric-grid"><section class="card card-body">
<span class="metric-label">Fixture scope</span>
<strong class="metric-value">—</strong></section><section class="card card-body">
<span class="metric-label">Fixture findings</span>
<strong class="metric-value">—</strong></section></div>
<section class="card"><div class="card-heading"><h2>Table layout</h2></div>
<div class="table-scroll" role="region" aria-label="Fixture table" tabindex="0">
<table><thead><tr><th>Target</th><th>Tool</th><th>Severity</th></tr></thead>
<tbody><tr><td>{{ target }}</td><td>Fixture</td><td>Unrated</td></tr></tbody>
</table></div></section>
<section class="card empty-state" style="margin-top:24px"><h2>No report loaded</h2>
<p>This fixture verifies the reporting shell. Operational records come from the backend.</p>
</section>
{% endblock %}""")


@app.get("/{path:path}", response_class=HTMLResponse)
def shell(request: Request, path: str) -> str:
    return TEMPLATE.render(request=request, target="long-target-" * 18 + ".invalid")
