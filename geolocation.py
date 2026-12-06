import ipaddress
import math
import os

import requests


def lookup_ip(ip):
    address = ipaddress.ip_address(ip)
    if not address.is_global:
        raise ValueError("Only validated public IP addresses can be looked up.")
    token = os.getenv("IPINFO_TOKEN", "").strip()
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    response = requests.get(
        f"https://ipinfo.io/{address}/json",
        headers=headers,
        timeout=(3.05, 8),
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError("IPinfo returned an invalid response.")

    latitude = longitude = None
    location = payload.get("loc", "")
    if location:
        try:
            latitude, longitude = (float(part) for part in location.split(",", 1))
        except (TypeError, ValueError):
            latitude = longitude = None
        if (
            latitude is None
            or longitude is None
            or not math.isfinite(latitude)
            or not math.isfinite(longitude)
            or not -90 <= latitude <= 90
            or not -180 <= longitude <= 180
        ):
            latitude = longitude = None
    org = payload.get("org", "")
    asn, _, organization = org.partition(" ")
    return {
        "country": payload.get("country", "Unknown"),
        "country_code": payload.get("country", ""),
        "region": payload.get("region", "Unknown"),
        "city": payload.get("city", "Unknown"),
        "isp": organization or "Unknown",
        "organization": organization or "Unknown",
        "asn": asn or "Unknown",
        "latitude": latitude,
        "longitude": longitude,
        "timezone": payload.get("timezone", "Unknown"),
        "accuracy": "Approximate IP-derived estimate; not GPS or a street address",
    }
