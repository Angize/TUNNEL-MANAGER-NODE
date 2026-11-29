import importlib.util
import itertools
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("tnl_node", Path(__file__).with_name("tnl-node.py"))
node = importlib.util.module_from_spec(spec)
spec.loader.exec_module(node)

# Inner bytes available on a 1500-byte uplink, AES-GCM, padded data, no FEC.
PROFILE_MTU = {
    "bare": 1373, "etherip": 1371, "ipcomp": 1369, "esp": 1365,
    "icmp": 1365, "udp": 1365, "l2tpv3": 1365, "sctp": 1361,
    "ah": 1349, "ipip": 1345, "gre": 1341, "tcp": 1341,
}


class RawMtuTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.uplink_mtu = 1500
        environment = patch.multiple(
            node, CONFIG_DIR=str(self.root), CORE_DIR=str(self.root / "core"), CORE_BIN=__file__,
            LOG=str(self.root / "agent.log"),
            all_ips=lambda: {"eth0": ["192.0.2.1", "192.0.2.2"]},
            _core_stop=lambda name: None, _core_relaunch=lambda cfg: True,
            _netdev_exists=lambda name: True, run=self.run_ip,
        )
        environment.start()
        self.addCleanup(environment.stop)

    def run_ip(self, args):
        self.assertEqual(args, ["ip", "link", "show", "eth0"])
        return 0, f"2: eth0: <UP> mtu {self.uplink_mtu} qdisc noqueue", ""

    def apply(self, role="client", **fields):
        client = role == "client"
        body = dict(type="core", transport="raw", role=role, id=1, name="core1",
                    self_ip="192.0.2.2" if client else "192.0.2.1",
                    peer_ip="192.0.2.1" if client else "192.0.2.2",
                    host=2 if client else 1, subnet="10.20.0.0/30",
                    cipher="aes-256-gcm", obfs=True, psk="test-key-for-mtu-only")
        body.update(fields)
        self.assertEqual(node.OPS["tunnel"](body), {"ok": True, "name": "core1"})
        return self.core_config()

    def core_config(self):
        with (self.root / "core" / "core1" / "core.json").open() as f:
            return json.load(f)

    def test_every_profile_pair_on_both_ends(self):
        self.assertEqual(PROFILE_MTU.keys(), node.RAW_HEADER_LEN.keys())
        self.assertEqual(PROFILE_MTU.keys(), node.RAW_PROTO_NUM.keys())
        for up, down, role in itertools.product(PROFILE_MTU, PROFILE_MTU, ("client", "server")):
            with self.subTest(up=up, down=down, role=role):
                cfg = self.apply(role, raw_profile=up, raw_profile_down=down)
                self.assertEqual(cfg["role"], role)
                self.assertEqual(cfg["raw_profile"], up)
                self.assertEqual(cfg.get("raw_profile_down", up), down)
                self.assertEqual(cfg["mtu"], min(PROFILE_MTU[up], PROFILE_MTU[down]))

    def test_edit_and_reapply_use_current_settings_and_uplink(self):
        self.assertEqual(self.apply()["mtu"], 1373)
        self.assertEqual(self.apply(raw_profile="esp", raw_profile_down="ah")["mtu"], 1349)
        self.assertEqual(self.apply(raw_profile="esp", fec=True)["mtu"], 1352)
        self.assertEqual(self.apply(raw_profile="gre", obfs=False, cipher="xchacha20-poly1305")["mtu"], 1394)
        self.uplink_mtu = 1400
        (self.root / "core" / "core1" / "core.json").unlink()
        node.apply_all()
        self.assertEqual(self.core_config()["mtu"], 1294)

    def test_encryption_padding_and_fec_budgets(self):
        # Plain, padded, plain with FEC, padded with FEC for AH/ESP on a 1500-byte uplink.
        standard = (1414, 1349, 1401, 1336)
        extended_nonce = (1402, 1337, 1389, 1324)
        for cipher, budgets in (
            ("auto", standard), ("aes-128-gcm", standard), ("aes-256-gcm", standard),
            ("chacha20-poly1305", standard), ("xchacha20-poly1305", extended_nonce),
        ):
            for (fec, obfs), expected in zip(itertools.product((False, True), repeat=2), budgets):
                with self.subTest(cipher=cipher, fec=fec, obfs=obfs):
                    cfg = self.apply(raw_profile="ah", raw_profile_down="esp", cipher=cipher, fec=fec, obfs=obfs)
                    self.assertEqual(cfg["mtu"], expected)


if __name__ == "__main__":
    unittest.main()
