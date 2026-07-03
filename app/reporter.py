from typing import Any, Dict

from app.models import AnalysisReport


REPORT_LABELS: Dict[str, Dict[str, str]] = {
    "en": {
        "report": "RedLog Analysis Report",
        "generated_at": "Generated At",
        "total_lines": "Total Lines",
        "parsed_events": "Parsed Events",
        "skipped_lines": "Skipped Lines",
        "source_breakdown": "Source Breakdown",
        "severity_counts": "Severity Counts",
        "findings": "Findings",
        "top_ips": "Top IPs",
        "timeline": "Timeline",
        "rule_id": "Rule ID",
        "category": "Category",
        "severity": "Severity",
        "src_ip": "Source IP",
        "count": "Count",
        "first_seen": "First Seen",
        "last_seen": "Last Seen",
        "sources": "Sources",
        "evidence": "Evidence",
        "summary": "Summary",
        "timestamp": "Timestamp",
    },
    "id": {
        "report": "Laporan Analisis RedLog",
        "generated_at": "Waktu Dibuat",
        "total_lines": "Total Baris",
        "parsed_events": "Event Terparsing",
        "skipped_lines": "Baris Dilewati",
        "source_breakdown": "Distribusi Sumber",
        "severity_counts": "Jumlah Severity",
        "findings": "Temuan",
        "top_ips": "IP Teratas",
        "timeline": "Timeline",
        "rule_id": "Rule ID",
        "category": "Kategori",
        "severity": "Severity",
        "src_ip": "Source IP",
        "count": "Jumlah",
        "first_seen": "Pertama Terlihat",
        "last_seen": "Terakhir Terlihat",
        "sources": "Sumber",
        "evidence": "Evidence",
        "summary": "Ringkasan",
        "timestamp": "Timestamp",
    },
}


def _normalize_lang(lang: str) -> str:
    return lang if lang in {"en", "id"} else "en"


def render_json_report(report: AnalysisReport, lang: str = "en") -> Dict[str, Any]:
    selected = _normalize_lang(lang)
    labels = REPORT_LABELS[selected]
    return {
        labels["report"]: {
            labels["generated_at"]: report.generated_at.isoformat(),
            labels["total_lines"]: report.total_lines,
            labels["parsed_events"]: report.parsed_events,
            labels["skipped_lines"]: report.skipped_lines,
            labels["source_breakdown"]: dict(report.source_breakdown),
            labels["severity_counts"]: dict(report.severity_counts),
            labels["findings"]: [
                {
                    labels["rule_id"]: finding.rule_id,
                    labels["category"]: finding.category,
                    labels["severity"]: finding.severity,
                    labels["src_ip"]: finding.src_ip,
                    labels["count"]: finding.count,
                    labels["first_seen"]: finding.first_seen.isoformat(),
                    labels["last_seen"]: finding.last_seen.isoformat(),
                    labels["sources"]: finding.sources,
                    labels["evidence"]: finding.evidence,
                    labels["summary"]: (
                        finding.summary_id if selected == "id" else finding.summary_en
                    ),
                }
                for finding in report.findings
            ],
            labels["top_ips"]: [
                {labels["src_ip"]: item.src_ip, labels["count"]: item.count}
                for item in report.top_ips
            ],
            labels["timeline"]: [
                {
                    labels["timestamp"]: point.timestamp.isoformat(),
                    labels["count"]: point.count,
                }
                for point in report.timeline
            ],
        }
    }


def render_markdown_report(
    report: AnalysisReport, lang: str = "en"
) -> str:
    selected = _normalize_lang(lang)
    labels = REPORT_LABELS[selected]
    lines = [
        f"# {labels['report']}",
        "",
        f"- **{labels['generated_at']}:** {report.generated_at.isoformat()}",
        f"- **{labels['total_lines']}:** {report.total_lines}",
        f"- **{labels['parsed_events']}:** {report.parsed_events}",
        f"- **{labels['skipped_lines']}:** {report.skipped_lines}",
        "",
        f"## {labels['source_breakdown']}",
        "",
        f"| {labels['src_ip']} | {labels['count']} |",
        "|---|---:|",
    ]
    for source, count in report.source_breakdown.items():
        lines.append(f"| {source} | {count} |")

    lines.extend(
        [
            "",
            f"## {labels['severity_counts']}",
            "",
            f"| {labels['severity']} | {labels['count']} |",
            "|---|---:|",
        ]
    )
    for severity, count in report.severity_counts.items():
        lines.append(f"| {severity} | {count} |")

    lines.extend(
        [
            "",
            f"## {labels['findings']}",
            "",
            (
                f"| {labels['severity']} | {labels['rule_id']} | "
                f"{labels['src_ip']} | {labels['count']} | "
                f"{labels['summary']} |"
            ),
            "|---|---|---|---:|---|",
        ]
    )
    for finding in report.findings:
        summary = finding.summary_id if selected == "id" else finding.summary_en
        lines.append(
            f"| {finding.severity} | {finding.rule_id} | {finding.src_ip} | "
            f"{finding.count} | {summary} |"
        )

    lines.extend(
        [
            "",
            f"## {labels['top_ips']}",
            "",
            f"| {labels['src_ip']} | {labels['count']} |",
            "|---|---:|",
        ]
    )
    for item in report.top_ips:
        lines.append(f"| {item.src_ip} | {item.count} |")

    lines.extend(
        [
            "",
            f"## {labels['timeline']}",
            "",
            f"| {labels['timestamp']} | {labels['count']} |",
            "|---|---:|",
        ]
    )
    for point in report.timeline:
        lines.append(
            f"| {point.timestamp.isoformat()} | {point.count} |"
        )

    return "\n".join(lines) + "\n"
