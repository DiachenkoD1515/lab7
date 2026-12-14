import argparse
import ipaddress
import json
import os
import selectors
import socket
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

LOG_PATH = "logs/events.jsonl"
_LOG_LOCK = threading.Lock()


def jlog(obj: Dict[str, Any]):
    parent = os.path.dirname(LOG_PATH)
    if parent:
        os.makedirs(parent, exist_ok=True)
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **obj}
    with _LOG_LOCK:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


@dataclass(order=True)
class Rule:
    priority: int
    id: int = field(compare=False, default=0)
    action: str = field(compare=False, default="deny")  # "allow" | "deny"
    src_ip_cidr: str = field(compare=False, default="0.0.0.0/0")
    dst_ip_cidr: str = field(compare=False, default="0.0.0.0/0")
    src_port: int = field(compare=False, default=0)  # 0 = any
    dst_port: int = field(compare=False, default=0)  # 0 = any
    proto: str = field(compare=False, default="TCP")  # "TCP" | "UDP"
    enabled: bool = field(compare=False, default=True)

    def __post_init__(self):
        self.action = self.action.lower()
        if self.action not in ("allow", "deny"):
            raise ValueError("action must be 'allow' or 'deny'")
        self.proto = self.proto.upper()
        if self.proto not in ("TCP", "UDP"):
            raise ValueError("proto must be 'TCP' or 'UDP'")
        self.src_net = ipaddress.ip_network(self.src_ip_cidr, strict=False)
        self.dst_net = ipaddress.ip_network(self.dst_ip_cidr, strict=False)
        self.src_ip_cidr = str(self.src_net)
        self.dst_ip_cidr = str(self.dst_net)
        self.priority = int(self.priority)
        self.src_port = int(self.src_port)
        self.dst_port = int(self.dst_port)
        if not (0 <= self.src_port <= 65535) or not (0 <= self.dst_port <= 65535):
            raise ValueError("ports must be in range 0..65535")

    def matches(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, proto: str) -> bool:
        if not self.enabled:
            return False
        if self.proto != proto.upper():
            return False
        try:
            sip = ipaddress.ip_address(src_ip)
            dip = ipaddress.ip_address(dst_ip)
        except ValueError:
            return False
        if sip.version != self.src_net.version or dip.version != self.dst_net.version:
            return False
        if sip not in self.src_net or dip not in self.dst_net:
            return False
        if self.src_port and self.src_port != src_port:
            return False
        if self.dst_port and self.dst_port != dst_port:
            return False
        return True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "priority": self.priority,
            "action": self.action,
            "src_ip_cidr": self.src_ip_cidr,
            "dst_ip_cidr": self.dst_ip_cidr,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "proto": self.proto,
            "enabled": self.enabled,
        }


def _ports_overlap(p1: int, p2: int) -> bool:
    return p1 == 0 or p2 == 0 or p1 == p2


def _nets_overlap(n1, n2) -> bool:
    return n1.version == n2.version and n1.overlaps(n2)


class RuleSet:
    def __init__(self, rules: Optional[List[Rule]] = None):
        self._lock = threading.RLock()
        self.rules: List[Rule] = sorted(rules or [])
        self.next_id = max((r.id for r in self.rules), default=0) + 1

    def to_dict(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [r.to_dict() for r in self.rules]

    def inspect_conflicts(self, candidate: Rule) -> List[Dict[str, Any]]:
        warnings: List[Dict[str, Any]] = []
        for x in self.rules:
            if not x.enabled or x.proto != candidate.proto:
                continue
            same_nets = (x.src_net == candidate.src_net) and (x.dst_net == candidate.dst_net)
            same_ports = (x.src_port == candidate.src_port) and (x.dst_port == candidate.dst_port)
            if same_nets and same_ports and x.priority == candidate.priority and x.action == candidate.action:
                warnings.append({
                    "type": "duplicate_rule",
                    "existing_id": x.id,
                    "detail": f"Exact duplicate of rule #{x.id}",
                })
                continue

            overlap_nets = _nets_overlap(x.src_net, candidate.src_net) and _nets_overlap(x.dst_net, candidate.dst_net)
            overlap_ports = _ports_overlap(x.src_port, candidate.src_port) and _ports_overlap(x.dst_port, candidate.dst_port)
            if overlap_nets and overlap_ports and x.action != candidate.action:
                if x.priority < candidate.priority:
                    effective = f"Rule #{x.id} (priority {x.priority}, {x.action}) takes precedence over new rule (priority {candidate.priority}, {candidate.action})"
                elif x.priority > candidate.priority:
                    effective = f"New rule (priority {candidate.priority}, {candidate.action}) overrides lower-priority rule #{x.id} (priority {x.priority}, {x.action})"
                else:
                    effective = f"Equal priority ({x.priority}) conflict between {x.action} (rule #{x.id}) and {candidate.action}"
                warnings.append({
                    "type": "overlapping_action_conflict",
                    "existing_id": x.id,
                    "detail": effective,
                })
        return warnings

    def add(self, r: Rule) -> Dict[str, Any]:
        with self._lock:
            warnings = self.inspect_conflicts(r)
            if any(w["type"] == "duplicate_rule" for w in warnings):
                return {"warning": "duplicate_rule", "conflicts": warnings}
            r.id = self.next_id
            self.next_id += 1
            self.rules.append(r)
            self.rules.sort()
            res: Dict[str, Any] = {"id": r.id, "rule": r.to_dict()}
            if warnings:
                res["warning"] = "overlapping_conflict"
                res["conflicts"] = warnings
            return res

    def remove(self, rid: int) -> bool:
        with self._lock:
            before = len(self.rules)
            self.rules = [r for r in self.rules if r.id != rid]
            return len(self.rules) < before

    def update(self, rid: int, **kw) -> bool:
        with self._lock:
            for r in self.rules:
                if r.id == rid:
                    updated = Rule(
                        priority=kw.get("priority", r.priority),
                        id=r.id,
                        action=kw.get("action", r.action),
                        src_ip_cidr=kw.get("src_ip_cidr", r.src_ip_cidr),
                        dst_ip_cidr=kw.get("dst_ip_cidr", r.dst_ip_cidr),
                        src_port=kw.get("src_port", r.src_port),
                        dst_port=kw.get("dst_port", r.dst_port),
                        proto=kw.get("proto", r.proto),
                        enabled=kw.get("enabled", r.enabled),
                    )
                    idx = self.rules.index(r)
                    self.rules[idx] = updated
                    self.rules.sort()
                    return True
            return False

    def decide(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, proto: str) -> Tuple[str, int, str]:
        with self._lock:
            for r in self.rules:
                if r.matches(src_ip, dst_ip, src_port, dst_port, proto):
                    reason = f"matched_rule_{r.id}_prio_{r.priority}"
                    return r.action, r.id, reason
            return "allow", 0, "implicit_allow_default"


def tcp_proxy(listen_host: str, listen_port: int, target_host: str, target_port: int, ruleset: RuleSet):
    sel = selectors.DefaultSelector()
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((listen_host, listen_port))
    ls.listen(128)
    ls.setblocking(False)
    sel.register(ls, selectors.EVENT_READ)

    def accept(sock: socket.socket):
        conn, addr = sock.accept()
        conn.setblocking(False)
        src_ip, src_port = addr[0], addr[1]
        try:
            dst_ip = socket.gethostbyname(target_host)
        except socket.gaierror:
            dst_ip = target_host
        dst_port = target_port
        action, rid, reason = ruleset.decide(src_ip, dst_ip, src_port, dst_port, "TCP")
        jlog({
            "event": "tcp.connect",
            "proto": "TCP",
            "src": [src_ip, src_port],
            "dst": [dst_ip, dst_port],
            "action": action,
            "rule_id": rid,
            "reason": reason,
        })
        if action != "allow":
            conn.close()
            return
        try:
            upstream = socket.create_connection((dst_ip, target_port), timeout=5)
            upstream.setblocking(False)
        except Exception as e:
            jlog({
                "event": "tcp.error",
                "proto": "TCP",
                "src": [src_ip, src_port],
                "dst": [dst_ip, target_port],
                "action": "error",
                "reason": f"upstream_error: {e}",
            })
            conn.close()
            return
        sel.register(conn, selectors.EVENT_READ, data=("c", upstream))
        sel.register(upstream, selectors.EVENT_READ, data=("u", conn))

    def forward(src: socket.socket, dst: socket.socket):
        try:
            data = src.recv(4096)
            if not data:
                try:
                    sel.unregister(src)
                except Exception:
                    pass
                try:
                    sel.unregister(dst)
                except Exception:
                    pass
                src.close()
                dst.close()
                return
            dst.sendall(data)
        except Exception:
            for s in (src, dst):
                try:
                    sel.unregister(s)
                except Exception:
                    pass
                try:
                    s.close()
                except Exception:
                    pass

    while True:
        for key, _ in sel.select(timeout=0.5):
            if key.fileobj is ls:
                accept(ls)
            else:
                _, peer = key.data
                forward(key.fileobj, peer)


def udp_proxy(listen_host: str, listen_port: int, target_host: str, target_port: int, ruleset: RuleSet):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((listen_host, listen_port))
    while True:
        data, addr = sock.recvfrom(65535)
        src_ip, src_port = addr[0], addr[1]
        try:
            dst_ip = socket.gethostbyname(target_host)
        except socket.gaierror:
            dst_ip = target_host
        dst_port = target_port
        action, rid, reason = ruleset.decide(src_ip, dst_ip, src_port, dst_port, "UDP")
        jlog({
            "event": "udp.packet",
            "proto": "UDP",
            "bytes": len(data),
            "src": [src_ip, src_port],
            "dst": [dst_ip, dst_port],
            "action": action,
            "rule_id": rid,
            "reason": reason,
        })
        if action != "allow":
            continue
        try:
            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            upstream.settimeout(2)
            upstream.sendto(data, (dst_ip, dst_port))
            try:
                resp, _ = upstream.recvfrom(65535)
                sock.sendto(resp, addr)
            except socket.timeout:
                pass
            upstream.close()
        except Exception as e:
            jlog({
                "event": "udp.error",
                "proto": "UDP",
                "src": [src_ip, src_port],
                "dst": [dst_ip, dst_port],
                "action": "error",
                "reason": f"udp_relay_error: {e}",
            })


class RuleManager:
    def __init__(self, path: str):
        self.path = path
        self.ruleset = RuleSet([])
        self.services: List[Dict[str, Any]] = []
        self.admin_cfg = {"host": "127.0.0.1", "port": 8081}
        self.load()

    def load(self):
        with open(self.path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        global LOG_PATH
        LOG_PATH = cfg.get("logging", {}).get("path", LOG_PATH)
        self.admin_cfg = cfg.get("admin", self.admin_cfg)
        base_rules = []
        for idx, r in enumerate(cfg.get("rules", []), start=1):
            base_rules.append(
                Rule(
                    priority=r.get("priority", 100),
                    id=r.get("id", idx),
                    action=r.get("action", "deny"),
                    src_ip_cidr=r.get("src_ip_cidr", "0.0.0.0/0"),
                    dst_ip_cidr=r.get("dst_ip_cidr", "0.0.0.0/0"),
                    src_port=r.get("src_port", 0),
                    dst_port=r.get("dst_port", 0),
                    proto=r.get("proto", "TCP"),
                    enabled=r.get("enabled", True),
                )
            )
        self.ruleset = RuleSet(base_rules)
        self.services = cfg.get("services", [])


def make_admin_handler(mgr: RuleManager):
    class Admin(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _json(self, code: int, payload: Any):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.startswith("/rules"):
                self._json(200, mgr.ruleset.to_dict())
            elif self.path.startswith("/health"):
                self._json(200, {"status": "ok", "rules_count": len(mgr.ruleset.rules)})
            else:
                self._json(404, {"error": "not_found"})

        def do_POST(self):
            if self.path.startswith("/rules"):
                ln = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(ln) if ln > 0 else b"{}"
                try:
                    body = json.loads(raw.decode("utf-8"))
                    r = Rule(
                        priority=int(body.get("priority", 100)),
                        action=body.get("action", "deny"),
                        src_ip_cidr=body.get("src_ip_cidr", "0.0.0.0/0"),
                        dst_ip_cidr=body.get("dst_ip_cidr", "0.0.0.0/0"),
                        src_port=int(body.get("src_port", 0)),
                        dst_port=int(body.get("dst_port", 0)),
                        proto=body.get("proto", "TCP"),
                        enabled=bool(body.get("enabled", True)),
                    )
                except Exception as e:
                    return self._json(400, {"error": "bad_rule", "detail": str(e)})
                res = mgr.ruleset.add(r)
                jlog({"event": "rule.add", "action": r.action, "proto": r.proto, "rule": r.to_dict(), "result": res})
                self._json(200, res)
            elif self.path.startswith("/reload"):
                mgr.load()
                jlog({"event": "config.reload", "action": "reload", "rules_count": len(mgr.ruleset.rules)})
                self._json(200, {"ok": True, "rules_count": len(mgr.ruleset.rules)})
            else:
                self._json(404, {"error": "not_found"})

        def do_PATCH(self):
            if self.path.startswith("/rules/"):
                try:
                    rid = int(self.path.split("/")[-1])
                except ValueError:
                    return self._json(400, {"error": "bad_id"})
                ln = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(ln) if ln > 0 else b"{}"
                try:
                    body = json.loads(raw.decode("utf-8"))
                    ok = mgr.ruleset.update(rid, **body)
                except Exception as e:
                    return self._json(400, {"error": "bad_patch", "detail": str(e)})
                if ok:
                    jlog({"event": "rule.update", "action": "update", "rule_id": rid, "patch": body})
                self._json(200 if ok else 404, {"ok": ok})
            else:
                self._json(404, {"error": "not_found"})

        def do_DELETE(self):
            if self.path.startswith("/rules/"):
                try:
                    rid = int(self.path.split("/")[-1])
                except ValueError:
                    return self._json(400, {"error": "bad_id"})
                ok = mgr.ruleset.remove(rid)
                if ok:
                    jlog({"event": "rule.delete", "action": "delete", "rule_id": rid})
                self._json(200 if ok else 404, {"ok": ok})
            else:
                self._json(404, {"error": "not_found"})

    return Admin


def main():
    ap = argparse.ArgumentParser(description="User-space TCP/UDP Firewall Proxy with Admin API")
    ap.add_argument("--config", default="config.json")
    args = ap.parse_args()

    mgr = RuleManager(args.config)
    admin_host = mgr.admin_cfg.get("host", "127.0.0.1")
    admin_port = int(mgr.admin_cfg.get("port", 8081))

    admin_srv = ThreadingHTTPServer((admin_host, admin_port), make_admin_handler(mgr))
    threading.Thread(target=admin_srv.serve_forever, daemon=True).start()

    threads = []
    for s in mgr.services:
        proto = s.get("proto", "TCP").upper()
        if proto == "TCP":
            t = threading.Thread(
                target=tcp_proxy,
                args=(s["listen_host"], int(s["listen_port"]), s["target_host"], int(s["target_port"]), mgr.ruleset),
                daemon=True,
            )
        else:
            t = threading.Thread(
                target=udp_proxy,
                args=(s["listen_host"], int(s["listen_port"]), s["target_host"], int(s["target_port"]), mgr.ruleset),
                daemon=True,
            )
        t.start()
        threads.append(t)

    print(f"Admin API http://{admin_host}:{admin_port} | Services: {mgr.services}", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        admin_srv.shutdown()


if __name__ == "__main__":
    main()
