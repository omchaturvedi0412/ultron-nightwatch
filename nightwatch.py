import argparse
import json
import shutil
import subprocess

from pathlib import Path

import yaml
from dotenv import load_dotenv

from ai_analysis import analyze_with_groq
from collector import fetch_public_metadata
from reporting import write_reports
from scope import normalize_hostname, validate_scope

BASE = Path(__file__).resolve().parent
load_dotenv(BASE / ".env")

def load_config():
    path = BASE / "config" / "scope.yml"
    if not path.exists():
        raise SystemExit(f"Config missing: {path}")

    with path.open(encoding="utf-8") as f:
        config = yaml.safe_load(f) or {}

    if not isinstance(config, dict):
        raise SystemExit("Invalid scope.yml format.")
    return config


def tool_inventory():
    tools = {
        "nmap": ["--version"],
        "nuclei": ["-version"],
        "httpx": ["-version"],
        "burpsuite": None,
        "ffuf": ["-V"],
    }

    print("\n===== ULTRON TOOL INVENTORY =====\n")

    for name, version_args in tools.items():
        path = shutil.which(name)

        if not path:
            print(f"[MISSING] {name}")
            continue

        print(f"[INSTALLED] {name}")
        print(f"  Path: {path}")

        if version_args:
            try:
                result = subprocess.run(
                    [path] + version_args,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                output = (result.stdout or result.stderr).strip()
                if output:
                    print(f"  Version: {output.splitlines()[0]}")
                else:
                    print(f"  Version: unavailable (exit {result.returncode})")
            except (subprocess.TimeoutExpired, OSError) as exc:
                print(f"  Version check failed: {type(exc).__name__}")

        print()

    print("Inventory only. No target scanning was performed.")


def run_passive_pipeline(program, host, config):
    print("\nULTRON NIGHTWATCH — passive research")
    print(f"Program: {program}")
    print(f"Exact host allowlisted: {host}")
    print("Checks: robots.txt, security.txt, sitemap.xml")
    print("Redirects: disabled | Max requests: 3")

    results = fetch_public_metadata(host, config)
    analysis = analyze_with_groq(host, results)
    json_path, md_path = write_reports(program, host, results, analysis)

    print("\n===== COLLECTION SUMMARY =====")
    print(f"Evidence records: {len(results)}")
    print(f"AI status: {analysis.get('status', 'unknown')}")

    print("\n===== AI PRELIMINARY TRIAGE =====")
    print(json.dumps(analysis, indent=2, ensure_ascii=False))

    print("\n===== REPORTS SAVED =====")
    print(json_path)
    print(md_path)


def confirm_authorization():
    print("\nBefore proceeding, verify the current HackerOne program policy")
    print("and confirm this exact hostname is currently in scope.")
    confirmation = input(
        'Type "I CONFIRM AUTHORIZATION" to proceed: '
    ).strip()
    return confirmation == "I CONFIRM AUTHORIZATION"


def interactive_menu():
    print("\n╔══════════════════════════════════════╗")
    print("║         ULTRON NIGHTWATCH            ║")
    print("║      Passive Research Toolkit        ║")
    print("╚══════════════════════════════════════╝")

    print("\n[1] Start passive research")
    print("[2] Tool inventory")
    print("[3] Exit")

    choice = input("\nSelect option: ").strip()

    if choice == "2":
        tool_inventory()
        return

    if choice == "3":
        print("ULTRON offline.")
        return

    if choice != "1":
        print("Invalid option.")
        return

    print("\nAvailable programs:")
    print("[1] Affirm Sandbox")
    print("[2] Aegean Airlines VDP")

    program_choice = input("\nSelect program: ").strip()

    if program_choice == "2":
        print("\nAEGEAN: PREVIEW ONLY")
        print("Exact authorized hostname allowlist is not configured.")
        print("No requests sent.")
        return

    if program_choice != "1":
        print("Invalid program selection.")
        return

    config = load_config()

    try:
        approved_host = validate_scope("affirm", config)
    except SystemExit as exc:
        print("SCOPE BLOCKED:", exc)
        return

    raw_hostname = input("Target hostname or URL: ").strip()

    try:
        hostname = normalize_hostname(raw_hostname)
    except ValueError as exc:
        print("INVALID HOSTNAME:", exc)
        return

    if hostname != approved_host:
        print("SCOPE BLOCKED: hostname does not match approved asset.")
        return

    print("\n===== SCOPE REVIEW =====")
    print("Program: Affirm Sandbox")
    print("Hostname:", hostname)

    if not confirm_authorization():
        print("Authorization not confirmed. No requests sent.")
        return

    run_passive_pipeline("affirm", approved_host, config)


def load_targets():
    path = BASE / "targets.json"
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def add_target(value):
    host = normalize_hostname(value)
    note = input(f"Why are you allowed to test {host}? ").strip()
    if not note:
        print("No permission noted. Target not saved.")
        return
    targets = load_targets()
    targets[host] = note
    (BASE / "targets.json").write_text(json.dumps(targets, indent=2), encoding="utf-8")
    print(f"Saved: {host}")


def check_target(value):
    host = normalize_hostname(value)
    targets = load_targets()
    if host not in targets:
        print(f"Not saved yet. First run: nightwatch add {host}")
        return
    print(f"Host: {host}")
    print(f"Your permission note: {targets[host]}")
    if input("Is this permission still valid? Type yes: ").strip() != "yes":
        print("No requests sent.")
        return
    run_passive_pipeline("custom", host, {"limits": {}})


def main():
    parser = argparse.ArgumentParser(prog="ultron-nightwatch")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("tools", help="Show installed security tools")
    scan = sub.add_parser("scan", help="Run bounded passive metadata checks")
    scan.add_argument("program", help="Configured program slug, e.g. affirm")

    add = sub.add_parser("add", help="Save a host you are permitted to check")
    add.add_argument("host")
    check = sub.add_parser("check", help="Check a saved host")
    check.add_argument("host")

    args = parser.parse_args()

    if args.command is None:
        interactive_menu()
        return

    if args.command == "tools":
        tool_inventory()
        return

    if args.command in ("add", "check"):
        action = add_target if args.command == "add" else check_target
        try:
            action(args.host)
        except ValueError as exc:
            print("INVALID HOSTNAME:", exc)
        return

    if args.command == "scan":
        config = load_config()
        host = validate_scope(args.program, config)

        if not confirm_authorization():
            print("Authorization not confirmed. No requests sent.")
            return

        run_passive_pipeline(args.program, host, config)


if __name__ == "__main__":
    main()
