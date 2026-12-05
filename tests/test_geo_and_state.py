from datetime import UTC, datetime, timedelta

import pytest

from iam_detect.geo import FixtureGeoResolver, MaxMindResolver, haversine_km
from iam_detect.state import DynamoStateStore, MemoryStateStore


def test_haversine_one_degree_of_longitude_at_the_equator():
    distance = haversine_km(0, 0, 0, 1)
    assert 110.5 < distance < 111.5


def test_fixture_uses_longest_prefix_and_ignores_unknown_addresses(geo_path):
    resolver = FixtureGeoResolver.from_file(geo_path)
    tokyo = resolver.lookup("203.0.113.10")
    sydney = resolver.lookup("203.0.113.200")
    assert tokyo is not None and tokyo.country == "JP" and tokyo.source == "fixture"
    assert sydney is not None and sydney.country == "AU"
    assert resolver.lookup("10.0.0.5") is None
    assert resolver.lookup("not-an-ip") is None


def test_maxmind_adapter_requires_geoip2(monkeypatch):
    real_import = __import__

    def blocked(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "geoip2.database" or name == "geoip2.errors":
            raise ImportError("blocked for test")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr("builtins.__import__", blocked)
    with pytest.raises(ImportError, match="geoip2"):
        MaxMindResolver("/tmp/does-not-need-to-exist.mmdb")


def _assert_store_roundtrip(store):
    moment = datetime(2026, 4, 2, 16, 0, tzinfo=UTC)
    assert store.seen("evt-1") is False
    store.mark_seen("evt-1")
    assert store.seen("evt-1") is True
    store.save_location(
        "arn:aws:iam::123456789012:user/anaya",
        {
            "country": "US",
            "city": "New York (fixture)",
            "latitude": 40.7,
            "longitude": -74.0,
            "seen_at": "2026-04-02T16:00:00Z",
            "source_ip": "192.0.2.10",
            "event_id": "evt-1",
            "geo_source": "fixture",
        },
    )
    older = {
        "country": "DE",
        "city": "Frankfurt (fixture)",
        "latitude": 50.1,
        "longitude": 8.6,
        "seen_at": "2026-04-02T15:00:00Z",
        "source_ip": "198.51.100.10",
        "event_id": "evt-0",
        "geo_source": "fixture",
    }
    store.save_location("arn:aws:iam::123456789012:user/anaya", older)
    saved = store.last_location("arn:aws:iam::123456789012:user/anaya")
    assert saved is not None
    assert saved["country"] == "US"
    store.add_country("arn:aws:iam::123456789012:user/anaya", "US")
    store.add_country("arn:aws:iam::123456789012:user/anaya", "JP")
    assert store.countries("arn:aws:iam::123456789012:user/anaya") == {"US", "JP"}
    for offset in range(3):
        store.add_failure(
            "src:198.51.100.20",
            moment + timedelta(minutes=offset),
            f"fail-{offset}",
            f"user-{offset}",
        )
    summary = store.failure_summary("src:198.51.100.20", moment + timedelta(minutes=2), 600)
    assert summary.total == 3
    assert summary.identities == {"user-0", "user-1", "user-2"}


def test_memory_store_roundtrip():
    _assert_store_roundtrip(MemoryStateStore())


class _FakeDynamo:
    def __init__(self):
        self.items = {}

    def get_item(self, *, TableName, Key):
        item = self.items.get((Key["pk"]["S"], Key["sk"]["S"]))
        return {"Item": item} if item else {}

    def put_item(self, *, TableName, Item):
        self.items[(Item["pk"]["S"], Item["sk"]["S"])] = Item

    def query(self, *, TableName, KeyConditionExpression, ExpressionAttributeValues):
        pk = ExpressionAttributeValues[":pk"]["S"]
        start = ExpressionAttributeValues[":lo"]["S"]
        end = ExpressionAttributeValues[":hi"]["S"]
        found = [
            item
            for (item_pk, item_sk), item in self.items.items()
            if item_pk == pk and start <= item_sk <= end
        ]
        return {"Items": found}


def test_dynamo_store_roundtrip():
    _assert_store_roundtrip(DynamoStateStore("demo-state", _FakeDynamo()))
