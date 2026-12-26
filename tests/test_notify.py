import os, ssl, sys, unittest, urllib.error
import _setup  # noqa: F401
from shrike.radar import service


class Resp:
    def close(self): pass


class NotifyTest(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.old = service.urllib.request.urlopen
        self.cfg = service.load_config(); self.cfg["ntfy"]["topic"] = "t"; self.cfg["ntfy"]["topic_file"] = ""

    def tearDown(self): service.urllib.request.urlopen = self.old

    def test_falls_back_to_certifi_and_still_verifies(self):
        def fake(req, timeout=None, context=None):
            self.calls.append(context)
            if context is None:
                raise urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate has expired"))
            return Resp()
        service.urllib.request.urlopen = fake
        self.assertTrue(service.notify(self.cfg, "a", "b"))
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.calls[1].verify_mode, ssl.CERT_REQUIRED); self.assertTrue(self.calls[1].check_hostname)

    def test_other_errors_are_not_retried(self):
        def fake(req, timeout=None, context=None):
            self.calls.append(context); raise urllib.error.URLError(OSError("no route"))
        service.urllib.request.urlopen = fake
        with self.assertRaises(urllib.error.URLError): service.notify(self.cfg, "a", "b")
        self.assertEqual(len(self.calls), 1)

    def test_normal_path_is_one_call(self):
        service.urllib.request.urlopen = lambda req, timeout=None, context=None: (self.calls.append(context), Resp())[1]
        self.assertTrue(service.notify(self.cfg, "a", "b")); self.assertEqual(self.calls, [None])


class PerPlatformTest(unittest.TestCase):
    def test_notice_goes_out_before_the_next_platform_is_read(self):
        from shrike.radar.core import Event
        order = []
        class Src:
            def __init__(self, plat, ev): self.platform, self.kind, self.ev = plat, "api", ev
        def fake_run(store, src, **k):
            order.append("read " + src.platform); return src.ev
        olds = (service.sources, service.run_cycle, service.notify, service.export_scope, service.log)
        service.sources = lambda cfg, http, store: [("a", Src("a", [Event("NEW PROGRAM", "a", "p", "P", "u", True)]), None),
                                                    ("b", Src("b", []), None)]
        service.run_cycle = fake_run
        service.notify = lambda cfg, title, msg, **k: order.append("notify " + title)
        service.export_scope = lambda *a: None
        service.log = lambda m: None
        class Store:
            db = None
            def set_meta(self, *a): pass
            def commit(self): pass
        try:
            cfg = service.load_config(); cfg["radar"]["only_bounty"] = "yes"
            shown = service.cycle(cfg, Store(), None)
        finally:
            service.sources, service.run_cycle, service.notify, service.export_scope, service.log = olds
        self.assertEqual(order, ["read a", "notify NEW PROGRAM: P", "read b"])
        self.assertEqual(len(shown), 1)


if __name__ == "__main__":
    unittest.main()
