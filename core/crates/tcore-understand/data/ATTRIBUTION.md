# Data in this directory

## geo.bin.z — offline reverse geocoder table

Built by `scripts/build-geodata.py` (format TGEO v1, `src/geo.rs`).

- **GeoNames** — `cities5000` (places with at least 5,000 inhabitants), `admin1CodesASCII`,
  `countryInfo`. © GeoNames, https://www.geonames.org, licensed under
  [Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/).
  Downloaded 2026-12-23. Changes: reduced to name, coordinates, country, first-level region
  and population; re-encoded as a binary table.
- **Unicode CLDR** — Slovak country names (`cldr-localenames-full/main/sk/territories.json`).
  © Unicode, Inc., licensed under the [Unicode License v3](https://www.unicode.org/license.txt).

Both licences allow redistribution in an Apache-2.0 project; the apps show the GeoNames
credit in their acknowledgements ("Place names: GeoNames, CC BY 4.0").
