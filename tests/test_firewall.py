import json
import os
import sys
import tempfile
import threading
import time
import socket
import urllib.request
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from firewall import Rule, RuleSet


def run_tests():
    rs = RuleSet()
    # Add deny rule priority 20
    r1 = rs.add(Rule(priority=20, action="deny", src_ip_cidr="127.0.0.1/32", dst_ip_cidr="127.0.0.1/32", dst_port=19000, proto="TCP"))
    assert "id" in r1
    assert rs.decide("127.0.0.1", "127.0.0.1", 50000, 19000, "TCP")[0] == "deny"

    # Duplicate check
    dup = rs.add(Rule(priority=20, action="deny", src_ip_cidr="127.0.0.1/32", dst_ip_cidr="127.0.0.1/32", dst_port=19000, proto="TCP"))
    assert dup.get("warning") == "duplicate_rule"

    # Higher priority allow (priority 5 < 20) overrides deny without restart
    r2 = rs.add(Rule(priority=5, action="allow", src_ip_cidr="127.0.0.1/32", dst_ip_cidr="127.0.0.1/32", dst_port=19000, proto="TCP"))
    assert r2.get("warning") == "overlapping_conflict"
    action, rid, _ = rs.decide("127.0.0.1", "127.0.0.1", 50000, 19000, "TCP")
    assert action == "allow" and rid == r2["id"]

    # Disable allow rule -> falls back to deny rule #1
    assert rs.update(r2["id"], enabled=False)
    action2, rid2, _ = rs.decide("127.0.0.1", "127.0.0.1", 50000, 19000, "TCP")
    assert action2 == "deny" and rid2 == r1["id"]

    # Delete deny rule -> falls back to implicit allow
    assert rs.remove(r1["id"])
    action3, rid3, _ = rs.decide("127.0.0.1", "127.0.0.1", 50000, 19000, "TCP")
    assert action3 == "allow" and rid3 == 0

    print("ALL FIREWALL RULESET TESTS PASSED")


if __name__ == "__main__":
    run_tests()
