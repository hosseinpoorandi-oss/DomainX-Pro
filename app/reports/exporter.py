"""Report generation (TXT / JSON / CSV / HTML-for-PDF). Only real, collected data is exported."""
from __future__ import annotations

import csv
import html
import io
import json

from app.core import presenters as pr
from app.core.paths import APP_NAME, TAGLINE
from app.core.summary import LEVEL_TEXT, build_summary, findings


def report_model(result: dict) -> list[tuple[str, list[str], list[list]]]:
    s = result.get("sections", {})
    model = []
    cards = build_summary(result)
    model.append(("Executive Summary", ["Metric", "Value", "Status"], [[c["label"], c["value"], LEVEL_TEXT[c["level"]]] for c in cards.values()]))
    model.append(("Diagnostic Findings", ["Finding"], [[f] for f in findings(result)]))
    model.append(("Domain Registration Information", ["Field", "Value"], [list(r) for r in pr.domain_rows(s.get("domain"))] or [["Status", "Not collected"]]))
    dns = s.get("dns")
    if dns:
        model.append((f"DNS Records (resolver: {dns['resolver']})", ["Type", "Value", "TTL", "Query Time", "Resolver", "Timestamp"], pr.dns_rows(dns)))
        ea = dns.get("email_auth", {})
        model.append(("Email Authentication DNS Records", ["Check", "Result"],
                      [["SPF", ea.get("spf", {}).get("value") or "Not found"], ["DMARC", ea.get("dmarc", {}).get("value") or "Not found"]] +
                      [[f"DKIM ({d['selector']})", "Found" if d["present"] else "Not found"] for d in ea.get("dkim", [])]))
        model.append(("DNSSEC", ["Information"], [[dns["dnssec"]["explanation"]]]))
    perf_rows = [list(r) for r in pr.page_rows(s.get("page"))]
    model.append(("Network Performance (single analysis request)", ["Metric", "Value"], perf_rows or [["Status", "Not collected"]]))
    perf = s.get("performance")
    if perf:
        model.append((f"Repeated Performance Test - {perf['source']}", ["#", "DNS ms", "TCP ms", "TLS ms", "TTFB ms", "Response ms", "Status"],
                      [[x["n"], x["dns_ms"], x["tcp_ms"], x["tls_ms"], x["ttfb_ms"], x["response_ms"], x["status"] or x["error"]] for x in perf["samples"]]))
    model.append(("SSL Information", ["Field", "Value"], [list(r) for r in pr.ssl_rows(s.get("ssl"))] or [["Status", "Not collected"]]))
    sec = s.get("security")
    if sec:
        model.append(("Security Headers", ["Header", "Present", "Value", "Note"], [[h["header"], "Yes" if h["present"] else "No", h["value"] or "-", h["note"]] for h in sec["headers"]]))
    red = s.get("redirect")
    if red:
        model.append(("HTTP to HTTPS Redirect", ["Field", "Value"], [["HTTP status", red.get("status") or "-"], ["Location", red.get("location") or "-"], ["Redirects to HTTPS", "Yes" if red.get("redirects_to_https") else "No"], ["Error", red.get("error") or "None"]]))
    tech = s.get("tech")
    if tech:
        rows = [[t["name"], t["category"], t["status"], t["confidence"], t["evidence"]] for t in tech["technologies"]]
        rows += [["Not Detected", c, "Not Detected", "-", "No matching public signatures"] for c in tech["not_detected_categories"]]
        model.append(("Detected Technologies", ["Technology", "Category", "Status", "Confidence", "Evidence"], rows))
    host = s.get("hosting")
    if host:
        model.append(("Hosting Information", pr.HOSTING_COLUMNS, pr.hosting_ip_rows(host) or [["No IP addresses resolved"] + [""] * 8]))
        model.append(("Provider Roles", ["Role", "Provider"], [[k, v] for k, v in host["roles"].items()]))
    return model


def summary_text(result: dict) -> str:
    lines = [f"{APP_NAME} summary for {result.get('domain')} ({result.get('timestamp')})"]
    lines += [f"- {c['label']}: {c['value']}" for c in build_summary(result).values()]
    return "\n".join(lines)


def to_text(result: dict) -> str:
    out = [f"{APP_NAME} - {TAGLINE}", f"Domain: {result.get('unicode_domain') or result.get('domain')}", f"Analysis timestamp: {result.get('timestamp')}",
           "Measurements were taken from the local computer and network that ran the analysis.", ""]
    for title, headers, rows in report_model(result):
        out += [title.upper(), "-" * len(title)]
        for row in rows:
            out.append(" | ".join(str(c) for c in row) if len(headers) > 1 else str(row[0]))
        out.append("")
    return "\n".join(out)


def to_json(result: dict) -> str:
    return json.dumps(result, indent=2, ensure_ascii=False, default=str)


def to_csv(result: dict) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    for title, headers, rows in report_model(result):
        writer.writerow([f"# {title}"])
        writer.writerow(headers)
        writer.writerows(rows)
        writer.writerow([])
    return buf.getvalue()


def to_html(result: dict) -> str:
    esc = lambda x: html.escape(str(x))  # noqa: E731
    parts = [f"<html><body style='font-family:Segoe UI,Arial;color:#111'>",
             f"<h1 style='color:#1d4ed8'>{esc(APP_NAME)}</h1><p><i>{esc(TAGLINE)}</i></p>",
             f"<h2>Domain Report: {esc(result.get('unicode_domain') or result.get('domain'))}</h2>",
             f"<p>Analysis timestamp: {esc(result.get('timestamp'))}<br>Measurements were taken from the local computer and network that ran the analysis.</p>"]
    for title, headers, rows in report_model(result):
        parts.append(f"<h3 style='color:#1d4ed8'>{esc(title)}</h3><table border='1' cellspacing='0' cellpadding='4' width='100%' style='border-color:#c7d2fe'>")
        parts.append("<tr>" + "".join(f"<th bgcolor='#e0e7ff' align='left'>{esc(h)}</th>" for h in headers) + "</tr>")
        for row in rows:
            parts.append("<tr>" + "".join(f"<td>{esc(c)}</td>" for c in row) + "</tr>")
        parts.append("</table>")
    parts.append(f"<p style='color:#666'>Generated by {esc(APP_NAME)} - Developed by Hossein</p></body></html>")
    return "".join(parts)


def rows_to_csv(headers: list[str], rows: list[list]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(headers)
    writer.writerows(rows)
    return buf.getvalue()
