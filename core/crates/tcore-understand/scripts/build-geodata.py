#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Builds data/geo.bin.z, the offline reverse-geocoder table (format TGEO v1, see src/geo.rs).

Sources (download into one empty directory, pass it as the only argument):
  https://download.geonames.org/export/dump/cities5000.zip     (unzip -> cities5000.txt)
  https://download.geonames.org/export/dump/admin1CodesASCII.txt
  https://download.geonames.org/export/dump/countryInfo.txt
  https://raw.githubusercontent.com/unicode-org/cldr-json/main/cldr-json/cldr-localenames-full/main/sk/territories.json
                                                               (saved as sk-territories.json)
GeoNames data: CC BY 4.0 (https://www.geonames.org). CLDR: Unicode License v3.
Attribution is recorded in data/ATTRIBUTION.md.

Run with `python3 -I build-geodata.py <dir>`; writes ../data/geo.bin.z next to this script.
"""
import json
import os
import struct
import sys
import zlib

src = sys.argv[1]
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "geo.bin.z")

pool = bytearray()
pool_index = {}


def s(text):
    raw = text.encode("utf-8")
    if len(raw) > 255:
        raw = raw[:255]
        while raw and (raw[-1] & 0xC0) == 0x80:
            raw = raw[:-1]
        if raw and raw[-1] >= 0xC0:
            raw = raw[:-1]
    if raw in pool_index:
        return pool_index[raw]
    off = len(pool)
    pool.append(len(raw))
    pool.extend(raw)
    pool_index[raw] = off
    return off


with open(os.path.join(src, "sk-territories.json"), encoding="utf-8") as f:
    sk = json.load(f)["main"]["sk"]["localeDisplayNames"]["territories"]

countries = []  # (code, en, sk)
cidx = {}
with open(os.path.join(src, "countryInfo.txt"), encoding="utf-8") as f:
    for line in f:
        if line.startswith("#"):
            continue
        p = line.rstrip("\n").split("\t")
        code, name = p[0], p[4]
        cidx[code] = len(countries)
        countries.append((code, name, sk.get(code, name)))

admins = []  # (country idx, name)
aidx = {}
with open(os.path.join(src, "admin1CodesASCII.txt"), encoding="utf-8") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        key, name = p[0], p[1]
        cc = key.split(".")[0]
        if cc not in cidx:
            continue
        aidx[key] = len(admins)
        admins.append((cidx[cc], name))

cities = []
with open(os.path.join(src, "cities5000.txt"), encoding="utf-8") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        name, lat, lon, cc, a1 = p[1], float(p[4]), float(p[5]), p[8], p[10]
        pop = int(p[14] or 0)
        if cc not in cidx:
            continue
        cities.append((round(lat * 1e5), round(lon * 1e5), cidx[cc], aidx.get(f"{cc}.{a1}", 0xFFFF), name, pop))
cities.sort(key=lambda c: (c[0], c[1]))

body = bytearray()
for code, en, skn in countries:
    body += code.encode("ascii")[:2].ljust(2, b"?")
    body += struct.pack("<II", s(en), s(skn))
for ci, name in admins:
    body += struct.pack("<HI", ci, s(name))
for lat, lon, ci, ai, name, pop in cities:
    body += struct.pack("<iiHHII", lat, lon, ci, ai, s(name), min(pop, 0xFFFFFFFF))

header = b"TGEO" + struct.pack("<HH", 1, 0) + struct.pack("<IIII", len(countries), len(admins), len(cities), len(pool))
blob = header + bytes(body) + bytes(pool)
with open(out, "wb") as f:
    f.write(zlib.compress(blob, 9))
print(f"countries={len(countries)} admins={len(admins)} cities={len(cities)} raw={len(blob)} compressed={os.path.getsize(out)}")
