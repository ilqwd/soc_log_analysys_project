"""Loading logs and printing statistics"""
import argparse
import os
import sys
from datetime import datetime

from parsers import parse_firewall_line, parse_auth_line, load_log, load_watchlist
from analysys import analyse_firewall, analyse_auth, count_reasons, time_range
from detectors import run_all_detectors, check_watchlist
from scoring import score_ips
from report import build_text_report, save_reports

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def positive_int(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value

def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(
        description="Investigate firewall and authentication logs for suspicious activity.")
    parser.add_argument("--firewall", default=os.path.join(BASE_DIR, "data", "firewall.log"),
                        help="path to the firewall log")
    parser.add_argument("--auth", default=os.path.join(BASE_DIR, "data", "authentication.log"),
                        help="path to the authentication log")
    parser.add_argument("--watchlist", default=os.path.join(BASE_DIR, "data", "suspicious_ips.txt"),
                        help="path to a list of suspicious IPs (optional)")
    parser.add_argument("--output", default=os.path.join(BASE_DIR, "output"),
                        help="folder for the saved reports")
    parser.add_argument("--top", type=positive_int, default=5,
                        help="how many items to show in each top list (default 5)")
    parser.add_argument("--brute-force", type=positive_int, default=10,
                        help="failed logins on one account before it counts as brute force (default 10)")
    parser.add_argument("--spray-users", type=positive_int, default=3,
                        help="different accounts targeted before it counts as spraying (default 3)")
    # CHANGED: new option - the spraying rule used to reuse --brute-force as its minimum number of failures without saying so
    parser.add_argument("--spray-failures", type=positive_int, default=10,
                        help="total failed logins from one IP before spraying is reported (default 10)")
    parser.add_argument("--scan-ports", type=positive_int, default=10,
                        help="different ports contacted before it counts as a port scan (default 10)")
    parser.add_argument("--success-after", type=positive_int, default=5,
                        help="failures before a success is treated as suspicious (default 5)")
    # CHANGED: new option - attempts further apart than this are no longer added together by the success-after-failures rule
    parser.add_argument("--success-window", type=positive_int, default=60,
                        help="most minutes allowed between attempts that belong to one attack (default 60)")
    # CHANGED: help text now says --blocked is also used by the new allowed-after-blocked rule
    parser.add_argument("--blocked", type=positive_int, default=20,
                        help="blocked connections before an IP is flagged; also used by the "
                             "allowed-after-blocked rule (default 20)")
    parser.add_argument("--no-save", action="store_true",
                        help="print the report without saving files")
    return parser.parse_args(argv)

def build_investigation(args):
    fw_events, fw_skipped = load_log(args.firewall, parse_firewall_line)
    auth_events, auth_skipped = load_log(args.auth, parse_auth_line)
    watchlist = load_watchlist(args.watchlist)

    for path, events, skipped in ((args.firewall, fw_events, fw_skipped),
                                  (args.auth, auth_events, auth_skipped)):
        if len(skipped) > len(events):
            print(f"[WARNING] {os.path.basename(path)}: {len(skipped)} of {len(events) + len(skipped)} "
                  "lines were rejected. Is this the right file?")
    if not fw_events and not auth_events:
        sys.exit("[ERROR] No valid events found in either log. Check the input files.")

    thresholds = {
        "brute_force": args.brute_force,
        "spray_users": args.spray_users,
        "spray_failures": args.spray_failures,
        "scan_ports": args.scan_ports,
        "success_after": args.success_after,
        "success_window": args.success_window,
        "blocked": args.blocked,
    }
    findings = run_all_detectors(fw_events, auth_events, thresholds)
    watch_findings, not_seen = check_watchlist(fw_events, auth_events, watchlist)
    findings += watch_findings

    return {
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "inputs": {"firewall": os.path.basename(args.firewall),
                   "auth": os.path.basename(args.auth),
                   "watchlist": os.path.basename(args.watchlist)},
        "thresholds": thresholds,
        "period": time_range(fw_events, auth_events),
        "data_quality": {
            "firewall_skipped": fw_skipped,
            "auth_skipped": auth_skipped,
            "reasons": count_reasons(fw_skipped + auth_skipped),
        },
        "firewall": analyse_firewall(fw_events, args.top),
        "auth": analyse_auth(auth_events, args.top),
        "ranked": score_ips(findings),
        "watchlist_not_seen": not_seen,
    }


def main(argv=None):
    args = parse_arguments(argv)
    data = build_investigation(args)
    text = build_text_report(data)
    print(text)

    if not args.no_save:
        saved = save_reports(data, text, args.output)
        for path in saved:
            print(f"[SAVED] {path}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[STOPPED] Cancelled by user.")