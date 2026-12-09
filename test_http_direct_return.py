from test_raw_mtu import CoreConfigFixture, node


class HttpDirectReturn(CoreConfigFixture):
    def test_origin_tracks_listener_and_stays_separate_from_edge(self):
        fields = dict(transport="ws", cdn_carrier="http", ws_tls=True, ws_host="cdn.example.org",
                      edge_ip="203.0.113.20:443", port=25303, http_direct_return=True)
        for role in ("client", "server"):
            cfg = self.apply(role, **fields)
            self.assertEqual(cfg["http_direct_origin"], "192.0.2.1:25303")
            self.assertEqual(cfg["peer"] if role == "client" else cfg["listen"],
                             "203.0.113.20:443" if role == "client" else cfg["http_direct_origin"])
            self.assertTrue(node.read_config("core1")["http_direct_return"])
        for override in (dict(cdn_carrier="invalid"), dict(cipher="none"), dict(ws_tls=False)):
            with self.assertRaises(ValueError):
                self.apply(**dict(fields, **override))
        self.assertNotIn("http_direct_origin", self.apply(**dict(fields, http_direct_return=False)))

    def test_parallel_upload_limit_reaches_persisted_and_emitted_config(self):
        fields = dict(transport="ws", cdn_carrier="http", ws_tls=True, ws_host="cdn.example.org",
                      edge_ip="203.0.113.20:443", port=25303, http_direct_return=True)
        for role in ("client", "server"):
            cfg = self.apply(role, http_up_workers=96, **fields)
            self.assertEqual(node.read_config("core1")["http_up_workers"], 96)
            self.assertEqual(cfg["http_up_workers"], 96)
        with self.assertRaises(ValueError):
            self.apply("client", http_up_workers=97, **fields)

    def test_independent_paths_are_persisted_and_emitted_for_both_roles(self):
        for carrier in ("http", "ws", "grpc"):
            for role in ("client", "server"):
                for up in ("direct", "stream", "chunked"):
                    for down in ("direct", "stream", "chunked"):
                        cfg = self.apply(role, transport="ws", cdn_carrier=carrier, ws_tls=True, ws_host="cdn.example.org",
                                         edge_ip="203.0.113.20:443", port=25303, http_direct_return=True, cdn_uplink=up, cdn_downlink=down)
                        self.assertEqual((cfg["cdn_uplink"],cfg["cdn_downlink"]), (up,down))
                        self.assertEqual(cfg,node._core_config(node.read_config("core1")))

    def test_download_method_reaches_both_cores(self):
        for carrier in ("http", "ws", "grpc"):
            for mode in ("stream", "chunked"):
                for role in ("server", "client"):
                    cfg = self.apply(role, transport="ws", cdn_carrier=carrier, ws_tls=True, ws_host="cdn.example.org",
                                     port=25303, edge_ip="203.0.113.20:443", http_direct_return=True, http_direct_upload=True,
                                     cdn_download_mode=mode)
                    self.assertEqual(cfg["cdn_download_mode"], mode)
                    self.assertEqual(cfg, node._core_config(node.read_config("core1")))

    def test_chunked_upload_settings_reach_the_endpoint_that_consumes_them(self):
        for carrier in ("http", "ws", "grpc"):
            for role in ("client", "server"):
                with self.subTest(carrier=carrier, role=role):
                    options = dict(http_up_workers=27, http_up_batch_kb=64, http_up_rate=0)
                    if carrier != "ws":
                        options["http_streams"] = 4
                    cfg = self.apply(role, transport="ws", cdn_carrier=carrier, ws_tls=True, ws_host="cdn.example.org",
                                     edge_ip="203.0.113.20:443", port=25303, http_direct_return=True,
                                     cdn_uplink="chunked", cdn_downlink="chunked", **options)
                    expected = dict(options)
                    if role == "server":
                        expected.pop("http_up_rate")
                        expected.pop("http_streams", None)
                    elif carrier != "http":
                        expected.pop("http_up_batch_kb")
                    self.assertEqual({k: cfg[k] for k in options if k in cfg}, expected)
                    self.assertEqual(cfg, node._core_config(node.read_config("core1")))

    def test_direct_upload_is_emitted_only_by_the_dialing_node(self):
        base = dict(transport="ws", ws_tls=True, ws_host="cdn.example.org",
                    edge_ip="203.0.113.20:443", port=25303, http_direct_return=True)
        for carrier in ("http", "grpc", "ws", None):
            for enabled in (True, False):
                for role in ("client", "server"):
                    fields = dict(base, http_direct_upload=enabled)
                    if carrier:
                        fields["cdn_carrier"] = carrier
                    cfg = self.apply(role, **fields)
                    self.assertEqual(cfg.get("cdn_carrier", "ws"), carrier or "ws")
                    self.assertEqual(cfg["http_direct_origin"], "192.0.2.1:25303")
                    self.assertEqual(bool(cfg.get("http_direct_upload")), role == "client" and enabled)
                    self.assertEqual(cfg, node._core_config(node.read_config("core1")))
