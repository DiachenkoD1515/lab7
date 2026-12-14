import argparse
import collections
import json
import sys


def analyze(path: str, action_filter: str = None, proto_filter: str = None, src_filter: str = None):
    events = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))

    filtered = []
    for e in events:
        if action_filter and e.get("action") != action_filter:
            continue
        if proto_filter and e.get("proto", "").upper() != proto_filter.upper():
            continue
        if src_filter:
            src_val = e.get("src", "")
            src_str = src_val[0] if isinstance(src_val, list) and src_val else str(src_val)
            if src_filter not in src_str:
                continue
        filtered.append(e)

    by_event = collections.Counter(e.get("event", "unknown") for e in filtered)
    by_action = collections.Counter(e.get("action", "none") for e in filtered)
    denies = [e for e in filtered if e.get("action") == "deny"]

    top_src = collections.Counter(
        (e["src"][0] if isinstance(e.get("src"), list) and e["src"] else str(e.get("src", "?")), e.get("proto", "?"))
        for e in denies
    ).most_common(5)

    # Detect repeated identical traffic events (potential port scan / flood / duplicate pattern)
    traffic_sigs = collections.Counter(
        (
            e.get("event"),
            e.get("proto"),
            tuple(e["src"]) if isinstance(e.get("src"), list) else str(e.get("src")),
            tuple(e["dst"]) if isinstance(e.get("dst"), list) else str(e.get("dst")),
            e.get("action"),
            e.get("rule_id"),
        )
        for e in filtered
        if e.get("event") in ("tcp.connect", "udp.packet")
    )
    repeated = [(sig, cnt) for sig, cnt in traffic_sigs.items() if cnt >= 2]

    print("Total filtered events:", len(filtered))
    print("By event:", dict(by_event))
    print("By action:", dict(by_action))
    print("Denied count:", len(denies))
    print("Top denied sources:", top_src)
    print("Repeated traffic patterns (>=2):", len(repeated))
    for sig, cnt in repeated[:5]:
        print("  REPEAT:", sig, "count=", cnt)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Firewall JSONL Log Analyzer")
    ap.add_argument("logfile", nargs="?", default="logs/events.jsonl")
    ap.add_argument("--action", choices=["allow", "deny", "error", "reload", "add", "update", "delete"])
    ap.add_argument("--proto", choices=["TCP", "UDP", "tcp", "udp"])
    ap.add_argument("--src", help="Filter by source IP substring")
    args = ap.parse_args()
    analyze(args.logfile, args.action, args.proto, args.src)
