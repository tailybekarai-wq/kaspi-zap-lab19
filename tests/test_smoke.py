# -*- coding: utf-8 -*-
"""Функционалдық түтін (smoke) тестілері: сайт іске қосылады, кіру беті ашылады, кіру жұмыс істейді.
Бұл тестілер v1-де де, v2-де де өтеді — қауіпсіздік ақауларын ZAP тексереді (қауіпсіздік қақпасы)."""
import os
import sys
import unittest
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import kaspi_secure_server as app  # noqa: E402

V1 = open(os.path.join(os.path.dirname(__file__), "..", "app", "version.txt")).read().strip() == "v1"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Smoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.base = app.start_in_thread(0, v1=V1)
        cls.op = urllib.request.build_opener(NoRedirect)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def get(self, path):
        try:
            r = self.op.open(self.base + path)
            return r.status, r.read().decode("utf-8"), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8"), e.headers

    def test_login_page(self):
        code, body, _ = self.get("/login")
        self.assertEqual(code, 200)
        self.assertIn("Кіру", body)

    def test_dashboard_requires_login(self):
        code, _, h = self.get("/dashboard")
        self.assertEqual(code, 303)
        self.assertIn("/login", h["Location"])

    def test_login_ok(self):
        data = urllib.parse.urlencode({"phone": "+77011111111", "password": "Aray2026"}).encode()
        try:
            r = self.op.open(self.base + "/login", data)
            code, loc = r.status, r.headers["Location"]
        except urllib.error.HTTPError as e:
            code, loc = e.code, e.headers["Location"]
        self.assertEqual(code, 303)
        self.assertEqual(loc, "/dashboard")

    def test_search(self):
        code, body, _ = self.get("/search?q=Kaspi")
        self.assertEqual(code, 200)
        self.assertIn("Kaspi Gold", body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
