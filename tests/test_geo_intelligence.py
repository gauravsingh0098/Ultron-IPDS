"""Regression tests for GeoIP lookup, TOR refresh and persistence."""

import os
import tempfile
import unittest
from unittest.mock import Mock, patch

from network import geo_intelligence as geo


class GeoEngineTests(unittest.TestCase):
    def setUp(self):
        self.preload_patch = patch.object(geo.TorDetector, "preload", autospec=True)
        self.preload_patch.start()
        self.addCleanup(self.preload_patch.stop)

    def test_ipv4_private_address_is_classified_without_external_lookup(self):
        engine = geo.GeoEngine()
        self.addCleanup(engine.close)
        record = engine.lookup("192.168.10.20")
        self.assertTrue(record.is_private)
        self.assertEqual(record.country, "LOCAL")
        self.assertEqual(record.isp, "Internal")
        self.assertFalse(record.is_tor)

    def test_ipv6_loopback_is_classified_without_external_lookup(self):
        engine = geo.GeoEngine()
        self.addCleanup(engine.close)
        record = engine.lookup("::1")
        self.assertTrue(record.is_loopback)
        self.assertEqual(record.country, "LOCAL")

    def test_invalid_address_returns_minimal_record(self):
        engine = geo.GeoEngine()
        self.addCleanup(engine.close)
        record = engine.lookup("not-an-ip")
        self.assertEqual(record.ip, "not-an-ip")
        self.assertFalse(record.lookup_ok)
        self.assertEqual(record.country, "")

    def test_lookup_results_are_cached(self):
        engine = geo.GeoEngine(cache_size=2)
        self.addCleanup(engine.close)
        with patch.object(engine.tor, "is_tor", return_value=False):
            first = engine.lookup("8.8.8.8")
            second = engine.lookup("8.8.8.8")
        self.assertIs(first, second)
        self.assertEqual(engine.cache_size(), 1)

    def test_cache_evicts_oldest_entry_at_capacity(self):
        engine = geo.GeoEngine(cache_size=2)
        self.addCleanup(engine.close)
        with patch.object(engine.tor, "is_tor", return_value=False):
            engine.lookup("8.8.8.8")
            engine.lookup("1.1.1.1")
            engine.lookup("9.9.9.9")
        self.assertEqual(engine.cache_size(), 2)
        self.assertNotIn("8.8.8.8", engine._cache)

    def test_missing_database_paths_degrade_gracefully(self):
        engine = geo.GeoEngine(
            city_db_path="/path/that/does/not/exist/City.mmdb",
            asn_db_path="/path/that/does/not/exist/ASN.mmdb",
        )
        self.addCleanup(engine.close)
        with patch.object(engine.tor, "is_tor", return_value=False):
            record = engine.lookup("8.8.8.8")
        self.assertFalse(record.lookup_ok)
        self.assertEqual(record.country, "")

    def test_cache_hit_updates_lru_recency(self):
        engine = geo.GeoEngine(cache_size=2)
        self.addCleanup(engine.close)
        with patch.object(engine.tor, "is_tor", return_value=False):
            engine.lookup("8.8.8.8")
            engine.lookup("1.1.1.1")
            engine.lookup("8.8.8.8")
            engine.lookup("9.9.9.9")
        self.assertIn("8.8.8.8", engine._cache)
        self.assertNotIn("1.1.1.1", engine._cache)

    def test_invalid_cache_capacity_is_rejected(self):
        with self.assertRaises(ValueError):
            geo.GeoEngine(cache_size=0)

    def test_non_string_and_oversized_inputs_are_handled(self):
        engine = geo.GeoEngine()
        self.addCleanup(engine.close)
        self.assertFalse(engine.lookup(None).lookup_ok)
        self.assertLessEqual(len(engine.lookup("x" * 100).ip), 45)


class TorDetectorTests(unittest.TestCase):
    def test_unavailable_requests_dependency_does_not_fetch(self):
        detector = geo.TorDetector()
        with patch.object(geo, "REQUESTS_OK", False), patch.object(
            geo, "_requests", create=True
        ) as requests:
            detector._refresh()
        requests.get.assert_not_called()

    def test_successful_refresh_normalizes_and_filters_addresses(self):
        detector = geo.TorDetector()
        response = Mock()
        response.text = (
            "# comment\n8.8.8.8\n2001:4860:4860::8888\n"
            "192.168.1.1\nnot-an-ip\n"
        )
        with patch.object(geo, "REQUESTS_OK", True), patch.object(
            geo, "_requests", create=True
        ) as requests:
            requests.get.return_value = response
            detector._refresh()
        self.assertEqual(
            detector._exit_nodes,
            {"8.8.8.8", "2001:4860:4860::8888"},
        )
        self.assertGreater(detector._fetched_at, 0.0)

    def test_failed_refresh_uses_retry_backoff(self):
        detector = geo.TorDetector()
        with patch.object(geo, "REQUESTS_OK", True), patch.object(
            geo, "_requests", create=True
        ) as requests:
            requests.get.side_effect = OSError("network unavailable")
            detector._refresh()
            detector._refresh()
        self.assertEqual(requests.get.call_count, 1)

    def test_oversized_response_is_rejected_and_throttled(self):
        detector = geo.TorDetector()
        response = Mock()
        response.text = "8.8.8.8" * (detector.MAX_RESPONSE_CHARS // 7 + 1)
        with patch.object(geo, "REQUESTS_OK", True), patch.object(
            geo, "_requests", create=True
        ) as requests:
            requests.get.return_value = response
            detector._refresh()
            detector._refresh()
        self.assertEqual(requests.get.call_count, 1)
        self.assertEqual(detector._exit_nodes, set())
        self.assertFalse(detector.is_tor(None))


class GeoDatabaseTests(unittest.TestCase):
    def setUp(self):
        handle, self.path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(handle)
        self.db = geo.GeoDatabase(self.path)

    def tearDown(self):
        self.db.close()
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(self.path + suffix)
            except FileNotFoundError:
                pass

    def test_upsert_and_read_round_trip(self):
        record = geo.GeoRecord(
            ip="8.8.8.8", is_private=False, is_loopback=False,
            is_multicast=False, country="US", country_name="United States",
        )
        stats = geo.IPStats(
            ip="8.8.8.8", geo=record, packet_count=12, attack_count=2,
            threat_score=44.5, threat_status="SUSPICIOUS",
            attack_types=["SQLi"], first_seen="first", last_seen="last",
        )
        self.db.upsert(stats)
        saved = self.db.get("8.8.8.8")
        self.assertEqual(saved["packet_count"], 12)
        self.assertEqual(saved["attack_count"], 2)
        self.assertEqual(saved["country"], "US")
        self.assertEqual(saved["attack_types"], '["SQLi"]')

    def test_upsert_accumulates_packet_and_attack_counts(self):
        record = geo.GeoRecord(
            ip="8.8.8.8", is_private=False, is_loopback=False,
            is_multicast=False,
        )
        self.db.upsert(geo.IPStats(ip="8.8.8.8", geo=record, packet_count=2))
        self.db.upsert(geo.IPStats(ip="8.8.8.8", geo=record, packet_count=3))
        self.assertEqual(self.db.get("8.8.8.8")["packet_count"], 5)

    def test_get_all_rejects_unrecognized_where_clause(self):
        record = geo.GeoRecord(
            ip="8.8.8.8", is_private=False, is_loopback=False,
            is_multicast=False,
        )
        self.db.upsert(geo.IPStats(ip="8.8.8.8", geo=record))
        rows = self.db.get_all(where="1=1 OR 1=1; DROP TABLE geo_ip_stats")
        self.assertEqual(len(rows), 1)
        self.assertIsNotNone(self.db.get("8.8.8.8"))

    def test_get_all_bounds_limit(self):
        record = geo.GeoRecord(
            ip="8.8.8.8", is_private=False, is_loopback=False,
            is_multicast=False,
        )
        self.db.upsert(geo.IPStats(ip="8.8.8.8", geo=record))
        self.assertEqual(len(self.db.get_all(limit=-1)), 1)
        self.assertEqual(len(self.db.get_all(limit="invalid")), 1)

    def test_block_status_round_trip(self):
        record = geo.GeoRecord(
            ip="8.8.8.8", is_private=False, is_loopback=False,
            is_multicast=False,
        )
        self.db.upsert(geo.IPStats(ip="8.8.8.8", geo=record))
        self.db.mark_blocked("8.8.8.8", True)
        self.assertEqual(self.db.get("8.8.8.8")["threat_status"], "BLOCKED")
        self.db.mark_blocked("8.8.8.8", False)
        self.assertEqual(self.db.get("8.8.8.8")["threat_status"], "MALICIOUS")
