"""
Phase 2 - IP classification and GeoLite2 lookups.

Only public (globally routable) addresses are looked up. Private, loopback,
link-local, shared (CGNAT), documentation and other reserved addresses have
no public geography and are never given coordinates.

Locations are ESTIMATED network geography from MaxMind GeoLite2. They show
where an address range is registered or routed, never where a device or a
person is. accuracy_radius (km) is reported with every estimate.
"""

import ipaddress
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import geoip2.database
import geoip2.errors
import maxminddb

ROOT = Path(__file__).resolve().parents[2]
CITY_DB = ROOT / "database/geoip/GeoLite2-City.mmdb"
ASN_DB = ROOT / "database/geoip/GeoLite2-ASN.mmdb"

SHARED_SPACE = ipaddress.ip_network("100.64.0.0/10")
DOCUMENTATION = [
    ipaddress.ip_network(net)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]

_readers = {}
_warned = set()


def classify_ip(ip):
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except (ValueError, TypeError, AttributeError):
        return "Invalid or unavailable"

    if address.is_loopback:
        return "Loopback"
    if address.is_link_local:
        return "Link local"
    if address.is_multicast:
        return "Multicast"
    if any(address in net for net in DOCUMENTATION if net.version == address.version):
        return "Documentation (reserved)"
    if address.version == 4 and address in SHARED_SPACE:
        return "Shared address space (CGNAT)"
    if address.is_global:
        return "Public"
    if address.is_private:
        return "Private or reserved"
    return "Non public"


def _reader(path, label):
    """
    Open each GeoLite2 database once per process.

    Returns (reader, problem). problem is None when the database is usable,
    otherwise a short status such as "City database missing". The problem is
    printed once per run so a broken database is noticed but does not stop
    the pipeline.
    """
    key = (label, str(path))
    if key not in _readers:
        if not path.exists():
            _readers[key] = (None, f"{label} database missing")
        elif not os.access(path, os.R_OK):
            _readers[key] = (None, f"{label} database unreadable")
        else:
            try:
                _readers[key] = (geoip2.database.Reader(str(path)), None)
            except (OSError, ValueError, maxminddb.InvalidDatabaseError) as error:
                _readers[key] = (None, f"{label} database invalid ({type(error).__name__})")
        problem = _readers[key][1]
        if problem and key not in _warned:
            _warned.add(key)
            print(f"[WARN] {problem}: {path}. Locations will be marked unavailable. "
                  "Download GeoLite2 from MaxMind into database/geoip/.", file=sys.stderr)
    return _readers[key]


def lookup_ip(ip):
    ip_type = classify_ip(ip)

    result = {
        "source_ip": ip,
        "ip_type": ip_type,
        "country": None,
        "country_code": None,
        "region": None,
        "city": None,
        "latitude": None,
        "longitude": None,
        "accuracy_radius": None,
        "asn": None,
        "organization": None,
        "geo_status": "Unavailable",
        "asn_status": "Unavailable",
        "provider": "MaxMind GeoLite2",
        "lookup_time": datetime.now(timezone.utc).isoformat(),
    }

    if ip_type != "Public":
        result["geo_status"] = "Non public IP"
        result["asn_status"] = "Non public IP"
        return result

    city, problem = _reader(CITY_DB, "City")
    if problem:
        result["geo_status"] = problem
    else:
        try:
            data = city.city(ip)
            result.update({
                "country": data.country.name,
                "country_code": data.country.iso_code,
                "region": data.subdivisions.most_specific.name,
                "city": data.city.name,
                "latitude": data.location.latitude,
                "longitude": data.location.longitude,
                "accuracy_radius": data.location.accuracy_radius,
                "geo_status": "Estimated" if data.location.latitude is not None else "Country only",
            })
        except geoip2.errors.AddressNotFoundError:
            result["geo_status"] = "Not found"
        except (ValueError, maxminddb.InvalidDatabaseError, OSError) as error:
            result["geo_status"] = f"Lookup error ({type(error).__name__})"

    asn, problem = _reader(ASN_DB, "ASN")
    if problem:
        result["asn_status"] = problem
    else:
        try:
            data = asn.asn(ip)
            result["asn"] = data.autonomous_system_number
            result["organization"] = data.autonomous_system_organization
            result["asn_status"] = "Available"
        except geoip2.errors.AddressNotFoundError:
            result["asn_status"] = "Not found"
        except (ValueError, maxminddb.InvalidDatabaseError, OSError) as error:
            result["asn_status"] = f"Lookup error ({type(error).__name__})"

    return result


if __name__ == "__main__":
    print(json.dumps(lookup_ip(sys.argv[1] if len(sys.argv) > 1 else "172.20.0.3"), indent=4))
