#!/usr/bin/env python3
"""Generate a Cryptographic Posture Assessment report.

Standalone CLI that reads findings from the database and produces a
professional pentest-style HTML and/or PDF report.

Examples::

    # HTML only (default)
    python scripts/generate_report.py --scan-id 83f4fd13-c644-4856-8aa6-64ead4811688

    # PDF only
    python scripts/generate_report.py --scan-id 83f4fd13-... --format pdf

    # Both HTML and PDF, custom output directory
    python scripts/generate_report.py --scan-id 83f4fd13-... --format both --output-dir ./reports

    # Explicit run-id + device type
    python scripts/generate_report.py --scan-id 83f4fd13-... --run-id f81c8a69-... --device-type router
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from discovery_module.db import database_from_env_configured  # noqa: E402
from report_generator.collector import ReportCollector  # noqa: E402
from report_generator.renderer import HtmlRenderer, PdfRenderer  # noqa: E402


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Generate a Cryptographic Posture Assessment report.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "--scan-id",
        required=True,
        help="UUID of the scan to generate a report for.",
    )
    p.add_argument(
        "--run-id",
        default=None,
        help="UUID of a specific crypto-analysis run. "
        "If omitted the latest run for the scan is used.",
    )
    p.add_argument(
        "--format",
        dest="fmt",
        choices=["html", "pdf", "both"],
        default="html",
        help="Output format (default: html).",
    )
    p.add_argument(
        "--output-dir",
        default=".",
        help="Directory for the output file(s) (default: current directory).",
    )
    p.add_argument(
        "--output-name",
        default=None,
        help="Base filename (without extension). "
        "Defaults to 'report_<scan-id-short>'.",
    )
    p.add_argument(
        "--device-type",
        default="server",
        help="Device profile for KB advice lookup "
        "(server, router, switch, pc, embedded, general). Default: server.",
    )
    p.add_argument(
        "--kb-path",
        default=None,
        help="Path to knowledge_base_0.json. Auto-detected if omitted.",
    )
    p.add_argument(
        "--db-dsn",
        default=None,
        help="PostgreSQL DSN override. Uses env vars / defaults if omitted.",
    )
    p.add_argument(
        "--no-db-auto-setup",
        action="store_true",
        help="Disable PostgreSQL auto-setup.",
    )
    # ── PDF / report filtering ────────────────────────────────────────────
    p.add_argument(
        "--filter-ips",
        default=None,
        help="Comma-separated list of IPs to include (e.g. '10.0.0.1,10.0.0.2').",
    )
    p.add_argument(
        "--filter-ports",
        default=None,
        help="Comma-separated list of ports to include (e.g. '22,443,8080').",
    )
    p.add_argument(
        "--filter-services",
        default=None,
        help="Comma-separated list of service types to include (e.g. 'ssh,tls').",
    )
    p.add_argument(
        "--filter-severities",
        default=None,
        help="Comma-separated list of severities to include "
        "(e.g. 'Critical,High,Medium').",
    )
    return p.parse_args()


def main() -> int:
    args = parse_args()

    # ── Database connection ───────────────────────────────────────────────
    print("[1/4] Connecting to database …")
    db = database_from_env_configured(
        dsn_override=args.db_dsn,
        auto_setup=not args.no_db_auto_setup,
    )
    if db is None:
        print("ERROR: Could not connect to the database.", file=sys.stderr)
        print(
            "       Set DISCOVERY_DB_DSN or pass --db-dsn.",
            file=sys.stderr,
        )
        return 1

    # ── Resolve the KB the scan actually used ─────────────────────────────
    # The report's advice/recommendation MUST come from the same knowledge base
    # as the stored severity and attack vector (which the scan wrote to the DB).
    # Otherwise the report mixes, e.g., kb_6 severities with kb_0 recommendations.
    # Priority: explicit --kb-path > the scan's recorded kb_filename > default.
    kb_filename = None
    try:
        scan_info = db.get_scan_by_id(args.scan_id)
        if scan_info:
            kb_filename = scan_info.get("kb_filename")
    except Exception:
        scan_info = None
    effective_kb_path = args.kb_path
    if not effective_kb_path and kb_filename:
        _cand = PROJECT_ROOT / kb_filename
        if _cand.is_file():
            effective_kb_path = str(_cand)

    # ── Collect data ──────────────────────────────────────────────────────
    print("[2/4] Collecting findings …")
    t0 = time.monotonic()
    collector = ReportCollector(
        db=db,
        kb_path=effective_kb_path,
        device_type=args.device_type,
    )
    if args.run_id:
        report_data = collector.collect_by_run_id(
            scan_id=args.scan_id,
            run_id=args.run_id,
        )
    else:
        report_data = collector.collect(scan_id=args.scan_id)
    elapsed = time.monotonic() - t0

    if not report_data.findings:
        print(
            f"WARNING: No findings found for scan {args.scan_id}.",
            file=sys.stderr,
        )
        # Still generate an (empty) report — user might want the structure.

    print(
        f"       → {report_data.summary.total_findings} findings, "
        f"{len(report_data.summary.hosts)} hosts "
        f"({elapsed:.1f}s)"
    )

    # ── KB filename for the report header (already resolved above) ────────
    kb_modified_at = None
    if not kb_filename and args.kb_path:
        kb_filename = Path(args.kb_path).name
    if kb_filename:
        kb_path_check = PROJECT_ROOT / kb_filename
        if kb_path_check.is_file():
            import datetime as dt
            mtime = kb_path_check.stat().st_mtime
            kb_modified_at = dt.datetime.fromtimestamp(
                mtime, tz=dt.timezone.utc
            ).strftime("%Y-%m-%d %H:%M UTC")

    # ── Output paths ──────────────────────────────────────────────────────
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    base = args.output_name or f"report_{args.scan_id[:8]}"

    # ── Build filter kwargs ───────────────────────────────────────────────
    filter_kw: dict = {}
    if args.filter_ips:
        filter_kw["filter_ips"] = [
            s.strip() for s in args.filter_ips.split(",") if s.strip()
        ]
    if args.filter_ports:
        filter_kw["filter_ports"] = [
            s.strip() for s in args.filter_ports.split(",") if s.strip()
        ]
    if args.filter_services:
        filter_kw["filter_services"] = [
            s.strip().lower() for s in args.filter_services.split(",") if s.strip()
        ]
    if args.filter_severities:
        filter_kw["filter_severities"] = [
            s.strip() for s in args.filter_severities.split(",") if s.strip()
        ]

    if filter_kw:
        print(f"       Filters: {filter_kw}")

    # ── Extra context (KB info for report header) ─────────────────────────
    extra_ctx: dict = {}
    if kb_filename:
        extra_ctx["kb_filename"] = kb_filename
    if kb_modified_at:
        extra_ctx["kb_modified_at"] = kb_modified_at
    if extra_ctx:
        filter_kw["extra_context"] = extra_ctx

    # ── Render ────────────────────────────────────────────────────────────
    html_renderer = HtmlRenderer()
    render_html = args.fmt in ("html", "both")
    render_pdf = args.fmt in ("pdf", "both")

    if render_html:
        print("[3/4] Generating HTML report …")
        html_path = str(out_dir / f"{base}.html")
        html_renderer.render_to_file(
            report_data,
            html_path,
            device_type=args.device_type,
            **filter_kw,
        )
        print(f"       → {html_path}")
    else:
        print("[3/4] Skipping HTML (format={})".format(args.fmt))

    if render_pdf:
        print("[4/4] Generating PDF report …")
        pdf_path = str(out_dir / f"{base}.pdf")
        pdf_renderer = PdfRenderer(html_renderer=html_renderer)
        pdf_renderer.render_to_file(
            report_data,
            pdf_path,
            device_type=args.device_type,
            **filter_kw,
        )
        print(f"       → {pdf_path}")
    else:
        print("[4/4] Skipping PDF (format={})".format(args.fmt))

    # ── Cleanup ───────────────────────────────────────────────────────────
    db.close()
    print("Done.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
