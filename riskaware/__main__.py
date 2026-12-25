"""Command line entry point.

    python -m riskaware web                 start the dashboard on http://127.0.0.1:5000
    python -m riskaware assess [--pdf F]    run an assessment in the terminal
    python -m riskaware check               test the connection to Wazuh
"""
import argparse
import json
import sys

from . import storage
from .assessment import run_assessment
from .config import load_settings
from .report import build_pdf
from .wazuh import get_client


def cmd_check(settings):
    if settings.demo_mode:
        print("DEMO_MODE is on - set DEMO_MODE=false in .env to test your Wazuh server.")
        return 0
    client = get_client(settings)
    try:
        agents = client.agents()
        print(f"[ok] Wazuh API {settings.wazuh_api_url}: {len(agents)} agent(s)")
        for a in agents:
            print(f"     {a['id']}  {a['name']:<25} {a.get('status')}")
        n = len(client.alerts(1, size=50))
        print(f"[ok] Indexer {settings.indexer_url}: {n} alert(s) in the last hour (max 50 shown)")
        return 0
    except Exception as exc:
        print(f"[fail] {exc}")
        return 1


def cmd_assess(settings, pdf, as_json, save=True):
    result = run_assessment(get_client(settings), settings)
    if save:
        result["id"] = storage.save(settings.db_path, result)
    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"\nRiskAware TCC assessment - {result['source']} - last {result['lookback_hours']} h\n")
        for r in result["results"]:
            print(f"  {r['control_id']:<10} {r['status']:<8} {r['title']}")
            print(f"  {'':<10} {r['summary']}\n")
        score = f"{result['score']}%" if result["score"] is not None else "n/a"
        print(f"  Score: {score} ({result['score_label']})")
        if save:
            print(f"  Saved as assessment #{result['id']} (see the History page)")
    if pdf:
        with open(pdf, "wb") as f:
            f.write(build_pdf(result))
        print(f"  PDF report written to {pdf}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="riskaware", description="NCA TCC compliance checks on Wazuh data")
    sub = parser.add_subparsers(dest="command", required=True)
    web = sub.add_parser("web", help="start the web dashboard")
    web.add_argument("--port", type=int, default=5000)
    assess = sub.add_parser("assess", help="run an assessment in the terminal")
    assess.add_argument("--pdf", help="also write a PDF report to this path")
    assess.add_argument("--json", action="store_true", help="print raw JSON")
    assess.add_argument("--demo", action="store_true", help="use the bundled demo data")
    assess.add_argument("--no-save", action="store_true", help="do not add this run to the history")
    sub.add_parser("check", help="test the connection to Wazuh")
    args = parser.parse_args(argv)

    settings = load_settings()
    if getattr(args, "demo", False):
        settings.demo_mode = True

    if args.command == "web":
        from .web import create_app
        create_app(settings).run(host="127.0.0.1", port=args.port, debug=False)
        return 0
    if args.command == "check":
        return cmd_check(settings)
    return cmd_assess(settings, args.pdf, args.json, save=not args.no_save)


if __name__ == "__main__":
    sys.exit(main())
