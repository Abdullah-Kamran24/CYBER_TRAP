"""
GeoLite2 error handling: a missing, unreadable or corrupt database must give
a clear status instead of stopping the intelligence pipeline.

Run from the project root (needs geoip2 from requirements.txt):
    python3 -m unittest tests.test_ip_geolocation -v
"""

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    from backend.intelligence import ip_geolocation as geo
except ImportError as error:  # geoip2 not installed
    geo = None
    IMPORT_ERROR = str(error)

PUBLIC_IP = "8.8.8.8"


@unittest.skipIf(geo is None, "geoip2/maxminddb not installed (pip install -r requirements.txt)")
class GeoLocationErrorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        geo._readers.clear()
        geo._warned.clear()

    def tearDown(self):
        geo._readers.clear()
        geo._warned.clear()
        self.tmp.cleanup()

    def lookup(self, city, asn, ip=PUBLIC_IP):
        stderr = io.StringIO()
        with mock.patch.object(geo, "CITY_DB", city), mock.patch.object(geo, "ASN_DB", asn), \
                contextlib.redirect_stderr(stderr):
            return geo.lookup_ip(ip), stderr.getvalue()

    def test_missing_databases(self):
        result, warnings = self.lookup(self.base / "none-city.mmdb", self.base / "none-asn.mmdb")
        self.assertEqual(result["geo_status"], "City database missing")
        self.assertEqual(result["asn_status"], "ASN database missing")
        self.assertIsNone(result["latitude"])
        self.assertIn("[WARN] City database missing", warnings)

    def test_corrupt_database(self):
        corrupt = self.base / "corrupt.mmdb"
        corrupt.write_bytes(b"this is not a MaxMind database")
        result, _ = self.lookup(corrupt, corrupt)
        self.assertTrue(result["geo_status"].startswith("City database invalid"), result["geo_status"])
        self.assertTrue(result["asn_status"].startswith("ASN database invalid"), result["asn_status"])
        self.assertIsNone(result["country"])

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can read any file")
    def test_unreadable_database(self):
        locked = self.base / "locked.mmdb"
        locked.write_bytes(b"x")
        locked.chmod(0)
        try:
            result, _ = self.lookup(locked, locked)
        finally:
            locked.chmod(0o600)
        self.assertEqual(result["geo_status"], "City database unreadable")

    def test_warning_printed_once_per_database(self):
        city, asn = self.base / "missing-city.mmdb", self.base / "missing-asn.mmdb"
        _, first = self.lookup(city, asn)
        _, second = self.lookup(city, asn)
        self.assertEqual(first.count("[WARN]"), 2, "one warning for the City and one for the ASN database")
        self.assertEqual(second, "", "repeat lookups must not print the warning again")

    def test_private_ip_never_looked_up(self):
        result, warnings = self.lookup(self.base / "missing.mmdb", self.base / "missing.mmdb", ip="172.20.0.5")
        self.assertEqual(result["geo_status"], "Non public IP")
        self.assertEqual(result["ip_type"], "Private or reserved")
        self.assertEqual(warnings, "")


if __name__ == "__main__":
    unittest.main()
