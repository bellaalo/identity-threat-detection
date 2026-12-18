"""IP location lookup for the impossible-travel and new-country rules.

The default resolver is a fixture for the documentation networks in the sample
logs (RFC 5737). It is not a GeoIP database. Real addresses return no location
until GEOIP_MMDB_PATH points at a database and the geoip2 package is installed.
"""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iam_detect.models import as_dict


@dataclass(frozen=True)
class Location:
    country: str
    city: str
    latitude: float
    longitude: float
    source: str


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in kilometres."""
    radius = 6371.0
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)
    chord = (
        math.sin(d_phi / 2) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2) ** 2
    )
    return 2 * radius * math.asin(min(1.0, math.sqrt(chord)))


class FixtureGeoResolver:
    """Longest-prefix match against a committed, fictional location table."""

    def __init__(self, entries: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, Location]]):
        self._entries = sorted(entries, key=lambda item: item[0].prefixlen, reverse=True)
        self.source = "fixture"

    @classmethod
    def from_data(cls, data: dict[str, Any]) -> FixtureGeoResolver:
        entries: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, Location]] = []
        for raw in data.get("locations", []):
            if not isinstance(raw, dict):
                continue
            network = ipaddress.ip_network(str(raw["cidr"]), strict=False)
            entries.append(
                (
                    network,
                    Location(
                        country=str(raw["country"]),
                        city=str(raw.get("city") or raw["country"]),
                        latitude=float(raw["latitude"]),
                        longitude=float(raw["longitude"]),
                        source="fixture",
                    ),
                )
            )
        return cls(entries)

    @classmethod
    def from_file(cls, path: Path) -> FixtureGeoResolver:
        return cls.from_data(as_dict(_load_structured(path)))

    def lookup(self, ip: str) -> Location | None:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for network, location in self._entries:
            if address in network:
                return location
        return None


class MaxMindResolver:
    """Optional adapter for a locally supplied MaxMind-format database.

    The database and the geoip2 package are not part of this repository.
    """

    def __init__(self, path: str):
        try:
            import geoip2.database
            import geoip2.errors
        except ImportError as exc:
            raise ImportError(
                "GEOIP_MMDB_PATH is set but the geoip2 package is not installed. "
                "Add it to the Lambda layer that ships the database."
            ) from exc
        self._errors = geoip2.errors
        self._reader = geoip2.database.Reader(path)
        self.source = "maxmind"

    def lookup(self, ip: str) -> Location | None:
        try:
            record = self._reader.city(ip)
        except (self._errors.AddressNotFoundError, ValueError):
            return None
        country = record.country.iso_code
        latitude = record.location.latitude
        longitude = record.location.longitude
        if not country or latitude is None or longitude is None:
            return None
        city = record.city.name or country
        return Location(
            country=country,
            city=city,
            latitude=float(latitude),
            longitude=float(longitude),
            source="maxmind",
        )


def _load_structured(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        import json

        return json.loads(text)
    import yaml

    return yaml.safe_load(text)
