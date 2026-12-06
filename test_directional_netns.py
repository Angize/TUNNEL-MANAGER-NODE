import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


HERE = Path(__file__).resolve().parent
RID = "1a2b3c4d5e6f"
BRIDGE = "route1"


def run(*args, data=None):
    result = subprocess.run(list(args), input=data, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(f"{args}: {result.stderr or result.stdout}")
    return result.stdout


def ns(name, *args, data=None):
    return run("ip", "netns", "exec", name, *args, data=data)


def agent():
    spec = importlib.util.spec_from_file_location("agent", HERE / "tnl-node.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def handle(action, directory):
    mod = agent()
    mod.CONFIG_DIR = directory
    plan = json.loads(sys.stdin.readline())
    if action == "set":
        result = mod.OPS[mod.WIRE["dr"]]({"routes": plan})
        assert not result["errors"], result
    elif action in ("probe", "serve", "speed"):
        mod._direction_resume()
        spec = mod._direction_report[0][RID]
        req = dict(id=RID, name=BRIDGE, plan=spec, secs=3, streams=1)
        net = mod.OPS["ping"]({})["stats"]["net"]
        assert (BRIDGE in net) == (spec["role"] == "entry"), net
        assert not mod.OPS[mod.WIRE["dc"]](dict(req, plan={}))["ok"]
        if action == "probe":
            result = mod.OPS[mod.WIRE["dc"]](req)
            assert result["ok"], result
            print(json.dumps(dict(result, net=net[BRIDGE])))
        elif action == "serve":
            result = mod.OPS[mod.WIRE["sd"]](dict(req, mode="serve"))
            assert result["ok"], result
            print(json.dumps(result), flush=True)
            sys.stdin.readline()
        else:
            result = mod.OPS[mod.WIRE["sd"]](dict(req, mode="run", peer_ip=plan["ip"], port=plan["port"]))
            print(json.dumps(result))
    elif action == "portfw":
        local_conf = Path(directory) / "sysctl.conf"
        local_conf.touch()
        if Path("/etc/sysctl.conf").is_file():
            run("mount", "--bind", str(local_conf), "/etc/sysctl.conf")
        else:
            run("mount", "-t", "tmpfs", "tmpfs", "/etc")
        result = mod.OPS["portfw"](plan)
        assert result["ok"], result
    elif action == "bad-name":
        before = Path(mod._direction_file()).read_bytes()
        with unittest.TestCase().assertRaisesRegex(ValueError, "invalid directional name"):
            mod.OPS["directional"]({"routes": plan})
        assert Path(mod._direction_file()).read_bytes() == before
    elif action == "conflict":
        result = mod.OPS["directional"]({"routes": plan})
        assert result["errors"] == {RID: "subnet_busy"}, result
    elif action == "changed":
        mod._direction_resume()
        assert mod._direction_report[1] == {RID: "member_changed"}, mod._direction_report
    else:
        mod._direction_resume()
        assert mod._direction_report == (plan, {}), mod._direction_report


@unittest.skipUnless(sys.platform == "linux" and os.environ.get("TNL_DIRECTION_NETNS") == "1",
                     "run inside a private mount and network namespace")
class KernelPaths(unittest.TestCase):
    def phone(self, temp):
        run("ip", "netns", "add", "phone")
        self.addCleanup(run, "ip", "netns", "del", "phone")
        run("ip", "link", "add", "phone0", "type", "veth", "peer", "name", "public0")
        for dev, role, host in (("public0", "entry", "1"), ("phone0", "phone", "2")):
            run("ip", "link", "set", dev, "netns", role)
            ns(role, "ip", "addr", "add", "192.0.2." + host + "/30", "dev", dev)
            ns(role, "ip", "link", "set", dev, "up")
        ns("entry", "unshare", "-m", sys.executable, __file__, "portfw", str(Path(temp) / "entry"),
           data=json.dumps(dict(iface="public0", listen_port=41377, dst_port=41378, dst_ips=["10.243.84.2"])))
        ready = Path(temp) / "listening"
        server = """import socket, sys
from pathlib import Path
with socket.socket() as s:
    s.bind(('10.243.84.2', 41378))
    s.listen(1)
    s.settimeout(8)
    Path(sys.argv[1]).touch()
    conn, peer = s.accept()
    with conn:
        assert peer[0] == '10.243.84.1', peer
        while chunk := conn.recv(65536):
            conn.sendall(chunk)
"""
        client = """import socket
payload = bytes(range(256)) * 1024
with socket.create_connection(('192.0.2.1', 41377), timeout=5) as s:
    s.sendall(payload)
    s.shutdown(socket.SHUT_WR)
    received = b''.join(iter(lambda: s.recv(65536), b''))
    assert received == payload, len(received)
    print(len(received))
"""
        proc = subprocess.Popen(["ip", "netns", "exec", "exit", sys.executable, "-c", server, str(ready)])
        try:
            until = time.monotonic() + 5
            while not ready.exists() and proc.poll() is None and time.monotonic() < until:
                time.sleep(.025)
            self.assertTrue(ready.exists())
            self.assertEqual(ns("phone", sys.executable, "-c", client).strip(), "262144")
            self.assertEqual(proc.wait(5), 0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def exercise(self, three, ipv6):
        roles = ["entry", "exit"] + (["relay"] if three else [])
        links = [("up", "entry", "exit"), ("down", roles[-1], "entry")]
        if three:
            links.append(("via", "exit", "relay"))
        for role in roles:
            run("ip", "netns", "add", role)
            self.addCleanup(run, "ip", "netns", "del", role)
            ns(role, "ip", "link", "set", "lo", "up")
            if role == "relay":
                ns(role, "iptables", "-P", "FORWARD", "DROP")
        plan = {role: {"name": BRIDGE, "role": role, "mtu": 1280, "subnet": "10.243.84.0/30"} for role in roles}
        for i, (lane, start, end) in enumerate(links, 1):
            net = ipaddress.ip_network("fd77:%d::/64" % i if ipv6 and lane == "down" else "10.97.%d.0/30" % i)
            names = [lane + "a", lane + "b"]
            run("ip", "link", "add", names[0], "type", "veth", "peer", "name", names[1])
            for j, (role, side) in enumerate(((start, "tx"), (end, "rx"))):
                name = names[j]
                run("ip", "link", "set", name, "netns", role)
                args = ["ip", "addr", "add", str(net[j+1]) + "/" + str(net.prefixlen), "dev", name]
                ns(role, *(args + (["nodad"] if net.version == 6 else [])))
                ns(role, "ip", "link", "set", name, "up")
                plan[role][side] = {"dev": name, "lane": lane, "local": str(net[j+1]), "remote": str(net[2-j]),
                                    "outer": ["192.0.2.%d" % (j + 1), "192.0.2.%d" % (2 - j)]}
        with tempfile.TemporaryDirectory() as temp:
            def apply(role, action, desired):
                folder = Path(temp) / role
                folder.mkdir(exist_ok=True)
                return ns(role, sys.executable, __file__, action, str(folder), data=json.dumps(desired))
            def idx(role):
                return json.loads(ns(role, "ip", "-j", "link", "show", BRIDGE))[0]["ifindex"]
            for role in roles:
                folder = Path(temp) / role
                folder.mkdir()
                for side in ("rx", "tx"):
                    port = plan[role][side]
                    local, remote = port["outer"]
                    (folder / (port["dev"] + ".json")).write_text(json.dumps(dict(local_ip=local, remote_ip=remote)))
                apply(role, "set", {RID: plan[role]})
                before = idx(role)
                apply(role, "resume", {RID: plan[role]})
                self.assertEqual(idx(role), before, ("spurious rebuild", role))
            neighbour = dict(plan["entry"], name="route10", subnet="10.243.84.4/30")
            other = {"abcdef123456": neighbour}
            apply("entry", "set", {RID: plan["entry"], **other})
            def neighbour_indices():
                return {d["ifname"]: d["ifindex"] for d in json.loads(ns("entry", "ip", "-j", "link", "show"))
                        if d["ifname"] in ("route10", "route10u", "route10d")}
            indices = neighbour_indices()
            self.assertEqual(len(indices), 3)
            for invalid in ("route0", "route01", "route1000000000", "route10u", BRIDGE):
                apply("entry", "bad-name", {RID: plan["entry"], "abcdef123456": dict(neighbour, name=invalid)})
            broken = dict(plan["entry"], subnet="10.97.1.0/30")
            apply("entry", "conflict", {RID: broken, **other})
            self.assertEqual(neighbour_indices(), indices)
            apply("entry", "set", {RID: dict(plan["entry"], generation="new"), **other})
            self.assertEqual(neighbour_indices(), indices)
            apply("entry", "set", other)
            self.assertEqual(neighbour_indices(), indices)
            apply("entry", "set", {RID: plan["entry"]})
            self.assertEqual(neighbour_indices(), {})
            def packets(role, lane, key):
                device = BRIDGE + lane[0]
                rec = json.loads(ns(role, "ip", "-j", "-s", "link", "show", device))[0]
                return (rec.get("stats64") or rec["stats"])[key]["packets"]
            proof = [("entry", "up", "tx"), ("exit", "up", "rx"), ("entry", "down", "rx")]
            if three:
                proof += [("exit", "via", "tx"), ("relay", "via", "rx"), ("relay", "down", "tx")]
            else:
                proof += [("exit", "down", "tx")]
            before = [packets(*p) for p in proof]
            result = ns("entry", "ping", "-n", "-c", "4", "-i", ".15", "-W", "2", "-M", "do", "-s", "1252", "10.243.84.2")
            self.assertIn("0% packet loss", result)
            after = [packets(*p) for p in proof]
            delta = [b-a for a,b in zip(before, after)]
            self.assertTrue(all(v >= 4 for v in delta), (proof, delta))
            print("packet deltas", dict(zip(["/".join(p) for p in proof], delta)), flush=True)
            probe = json.loads(apply("entry", "probe", {}))
            self.assertGreater(probe["received"], 0, probe)
            self.assertEqual(probe["received"], probe["sent"])
            self.assertIsNotNone(probe["rtt_ms"])
            self.assertTrue(all(v > 0 for v in probe["net"]), probe)
            with subprocess.Popen(["ip", "netns", "exec", "exit", sys.executable, __file__, "serve", str(Path(temp) / "exit")],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as server:
                try:
                    server.stdin.write("{}\n")
                    server.stdin.flush()
                    address = json.loads(server.stdout.readline())
                    speed = json.loads(apply("entry", "speed", address))
                    self.assertTrue(speed["ok"] and speed["up_mbit"] > 0 and speed["down_mbit"] > 0, speed)
                finally:
                    server.stdin.close()
                    server.wait(timeout=10)
            net = json.loads(apply("entry", "probe", {}))["net"]
            self.assertTrue(all(b > a for a, b in zip(probe["net"], net)), (net, probe))
            print("route diagnostics", three, probe, speed, net, flush=True)
            firewall = "ip6tables" if ipv6 else "iptables"
            drop = ("OUTPUT", "-o", plan[roles[-1]]["tx"]["dev"], "-p", "gre", "-j", "DROP")
            ns(roles[-1], firewall, "-I", *drop)
            probe = json.loads(apply("entry", "probe", {}))
            self.assertGreater(probe["sent"], 0)
            self.assertEqual(probe["received"], 0)
            ns(roles[-1], firewall, "-D", *drop)
            for role in roles:
                before = idx(role)
                plan[role]["generation"] = "rebuild"
                apply(role, "set", {RID: plan[role]})
                self.assertNotEqual(idx(role), before)
            self.phone(temp)
            ns("entry", "ip", "neigh", "del", "10.243.84.2", "dev", BRIDGE)
            apply("entry", "resume", {RID: plan["entry"]})
            ns("entry", "ping", "-c", "1", "-W", "2", "10.243.84.2")
            member = Path(temp) / "entry" / (plan["entry"]["tx"]["dev"] + ".json")
            original = member.read_text()
            member.write_text(json.dumps(dict(local_ip="192.0.2.77", remote_ip="192.0.2.2")))
            apply("entry", "changed", {RID: plan["entry"]})
            self.assertNotIn(BRIDGE, ns("entry", "ip", "-o", "link", "show"))
            member.write_text(original)
            apply("entry", "resume", {RID: plan["entry"]})
            for role in roles:
                apply(role, "set", {})
                self.assertNotIn(BRIDGE, ns(role, "ip", "-o", "link", "show"))
            ns("entry", "ip", "route", "add", "blackhole", "10.243.84.2/32")
            apply("entry", "conflict", {RID: plan["entry"]})
            self.assertNotIn(BRIDGE, ns("entry", "ip", "-o", "link", "show"))
            self.assertIn("blackhole", ns("entry", "ip", "route", "show", "10.243.84.2/32"))

    def test_two_addresses_same_exit(self):
        self.exercise(False, False)

    def test_separate_exit_and_return_node_mixed_families(self):
        self.exercise(True, True)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in ("set", "resume", "portfw", "conflict", "changed", "probe", "serve", "speed", "bad-name"):
        handle(sys.argv[1], sys.argv[2])
    else:
        unittest.main()
