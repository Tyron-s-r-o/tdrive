// SPDX-License-Identifier: Apache-2.0
//! Offline reverse geocoder: coordinates → city, region, country, from a table built into the
//! core (`data/geo.bin.z`, `GeoNames` `cities5000`, CC BY 4.0 — see `data/ATTRIBUTION.md`). No
//! request ever leaves the device; Apple's and Google's geocoders are never called.
//!
//! Table format TGEO v1 (zlib-compressed, little-endian):
//!
//! ```text
//! "TGEO" | version u16 = 1 | reserved u16
//! n_countries u32 | n_admins u32 | n_cities u32 | pool_len u32
//! countries: code [2] | name_en u32 | name_sk u32        (offsets into the pool)
//! admins:    country u16 | name u32
//! cities:    lat_e5 i32 | lon_e5 i32 | country u16 | admin u16 (0xFFFF none) | name u32 | population u32
//! pool:      (len u8 | UTF-8)*
//! ```

use std::collections::HashMap;
use std::sync::OnceLock;

static DATA: &[u8] = include_bytes!("../data/geo.bin.z");

/// A country.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Country {
    /// ISO 3166-1 alpha-2, upper case.
    pub code: String,
    /// English name.
    pub name_en: String,
    /// Slovak name (CLDR).
    pub name_sk: String,
}

#[derive(Debug, Clone, Copy)]
struct City {
    lat_e5: i32,
    lon_e5: i32,
    country: u16,
    admin: u16,
    name: u32,
    population: u32,
}

/// The loaded table.
#[derive(Debug)]
pub struct Geocoder {
    countries: Vec<Country>,
    admins: Vec<(u16, String)>,
    cities: Vec<City>,
    pool: Vec<u8>,
    /// 1°×1° cells → city indexes.
    grid: HashMap<(i16, i16), Vec<u32>>,
    by_code: HashMap<String, usize>,
}

/// What a lookup found.
#[derive(Debug, Clone, PartialEq)]
pub struct Resolved {
    /// The nearest town (within [`CITY_RADIUS_KM`]), or empty.
    pub city: String,
    /// Its first-level region, or empty.
    pub region: String,
    /// Country code, or empty (open sea).
    pub country: String,
    /// Distance to the town in km.
    pub distance_km: f64,
}

/// A town farther than this is not named (the region and country still are).
pub const CITY_RADIUS_KM: f64 = 25.0;
/// Farther than this from any town = no place (open sea, wilderness).
pub const COUNTRY_RADIUS_KM: f64 = 150.0;

fn cell(lat_e5: i32, lon_e5: i32) -> (i16, i16) {
    #[allow(clippy::cast_possible_truncation)]
    ((lat_e5.div_euclid(100_000)) as i16, (lon_e5.div_euclid(100_000)) as i16)
}

/// Great-circle distance in km.
#[must_use]
pub fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let (p1, p2) = (lat1.to_radians(), lat2.to_radians());
    let dp = (lat2 - lat1).to_radians();
    let dl = (lon2 - lon1).to_radians();
    let a = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * 6371.0 * a.sqrt().asin()
}

struct Cur<'a>(&'a [u8]);
impl Cur<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        if self.0.len() < N {
            return None;
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&self.0[..N]);
        self.0 = &self.0[N..];
        Some(out)
    }
    fn u16(&mut self) -> Option<u16> {
        self.take().map(u16::from_le_bytes)
    }
    fn u32(&mut self) -> Option<u32> {
        self.take().map(u32::from_le_bytes)
    }
    fn i32(&mut self) -> Option<i32> {
        self.take().map(i32::from_le_bytes)
    }
}

impl Geocoder {
    /// The built-in table, loaded once (about 20 ms, 4 MB of memory).
    ///
    /// # Panics
    ///
    /// Never for the built-in table (a test decodes it).
    pub fn shared() -> &'static Self {
        static G: OnceLock<Geocoder> = OnceLock::new();
        G.get_or_init(|| Self::parse(DATA).expect("built-in geocoder table"))
    }

    fn parse(z: &[u8]) -> Option<Self> {
        let raw = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(z, 32 << 20).ok()?;
        let mut c = Cur(&raw);
        if &c.take::<4>()? != b"TGEO" || c.u16()? != 1 {
            return None;
        }
        c.u16()?;
        let (nc, na, ny, np) =
            (c.u32()? as usize, c.u32()? as usize, c.u32()? as usize, c.u32()? as usize);
        let mut countries_raw = Vec::with_capacity(nc);
        for _ in 0..nc {
            countries_raw.push((c.take::<2>()?, c.u32()?, c.u32()?));
        }
        let mut admins_raw = Vec::with_capacity(na);
        for _ in 0..na {
            admins_raw.push((c.u16()?, c.u32()?));
        }
        let mut cities = Vec::with_capacity(ny);
        for _ in 0..ny {
            cities.push(City {
                lat_e5: c.i32()?,
                lon_e5: c.i32()?,
                country: c.u16()?,
                admin: c.u16()?,
                name: c.u32()?,
                population: c.u32()?,
            });
        }
        if c.0.len() != np {
            return None;
        }
        let pool = c.0.to_vec();
        let mut g = Self {
            countries: Vec::new(),
            admins: Vec::new(),
            cities,
            pool,
            grid: HashMap::new(),
            by_code: HashMap::new(),
        };
        for (code, en, sk) in countries_raw {
            let code = String::from_utf8(code.to_vec()).ok()?;
            g.by_code.insert(code.clone(), g.countries.len());
            let (name_en, name_sk) = (g.str(en)?.to_string(), g.str(sk)?.to_string());
            g.countries.push(Country { code, name_en, name_sk });
        }
        for (ci, name) in admins_raw {
            let name = g.str(name)?.to_string();
            g.admins.push((ci, name));
        }
        for (i, city) in g.cities.iter().enumerate() {
            if usize::from(city.country) >= g.countries.len() {
                return None;
            }
            g.grid.entry(cell(city.lat_e5, city.lon_e5)).or_default().push(u32::try_from(i).ok()?);
        }
        Some(g)
    }

    fn str(&self, off: u32) -> Option<&str> {
        let off = off as usize;
        let len = usize::from(*self.pool.get(off)?);
        std::str::from_utf8(self.pool.get(off + 1..off + 1 + len)?).ok()
    }

    /// Towns in the table.
    #[must_use]
    pub fn city_count(&self) -> usize {
        self.cities.len()
    }

    /// Every country.
    #[must_use]
    pub fn countries(&self) -> &[Country] {
        &self.countries
    }

    /// A country by code.
    #[must_use]
    pub fn country(&self, code: &str) -> Option<&Country> {
        self.by_code.get(code).map(|i| &self.countries[*i])
    }

    /// The place at `lat`, `lon`, or `None` far from any town (or for invalid coordinates).
    #[must_use]
    pub fn lookup(&self, lat: f64, lon: f64) -> Option<Resolved> {
        if !lat.is_finite() || !lon.is_finite() || lat.abs() > 90.0 || lon.abs() > 180.0 {
            return None;
        }
        if lat == 0.0 && lon == 0.0 {
            // "Null island": a missing location written as zeros.
            return None;
        }
        #[allow(clippy::cast_possible_truncation)]
        let (la, lo) = ((lat * 1e5).round() as i32, (lon * 1e5).round() as i32);
        let (cy, cx) = cell(la, lo);
        let mut best: Option<(f64, &City)> = None;
        // Rings of 1° cells; a degree of latitude is ~111 km, so two rings cover the radius.
        for ring in 0i16..=2 {
            for dy in -ring..=ring {
                for dx in -ring..=ring {
                    if dy.abs() != ring && dx.abs() != ring {
                        continue;
                    }
                    let mut x = cx + dx;
                    if x < -180 {
                        x += 360;
                    } else if x >= 180 {
                        x -= 360;
                    }
                    let Some(ids) = self.grid.get(&(cy + dy, x)) else { continue };
                    for i in ids {
                        let c = &self.cities[*i as usize];
                        let d = haversine_km(
                            lat,
                            lon,
                            f64::from(c.lat_e5) / 1e5,
                            f64::from(c.lon_e5) / 1e5,
                        );
                        // A bigger town wins over a slightly nearer hamlet in the same area.
                        let bias =
                            d - (f64::from(c.population.max(1)).log10() - 3.7).max(0.0) * 0.6;
                        if best.is_none_or(|(b, _)| bias < b) {
                            best = Some((bias, c));
                        }
                    }
                }
            }
            if best.is_some_and(|(b, _)| b < 60.0) {
                break;
            }
        }
        let (_, c) = best?;
        let distance_km =
            haversine_km(lat, lon, f64::from(c.lat_e5) / 1e5, f64::from(c.lon_e5) / 1e5);
        if distance_km > COUNTRY_RADIUS_KM {
            return None;
        }
        let city = if distance_km <= CITY_RADIUS_KM {
            self.str(c.name).unwrap_or_default().to_string()
        } else {
            String::new()
        };
        let region =
            self.admins.get(usize::from(c.admin)).map(|(_, n)| n.clone()).unwrap_or_default();
        Some(Resolved {
            city,
            region,
            country: self.countries[usize::from(c.country)].code.clone(),
            distance_km,
        })
    }

    /// Every name a place can be searched by (folded later by the caller): city, region,
    /// country code's English and Slovak names.
    #[must_use]
    pub fn names_for(&self, city: &str, region: &str, country: &str) -> Vec<String> {
        let mut out = Vec::with_capacity(4);
        if !city.is_empty() {
            out.push(city.to_string());
        }
        if !region.is_empty() && region != city {
            out.push(region.to_string());
        }
        if let Some(c) = self.country(country) {
            out.push(c.name_en.clone());
            if c.name_sk != c.name_en {
                out.push(c.name_sk.clone());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(lat: f64, lon: f64) -> Resolved {
        Geocoder::shared().lookup(lat, lon).unwrap()
    }

    #[test]
    fn known_coordinates_resolve() {
        let g = Geocoder::shared();
        assert!(g.city_count() > 50_000);
        let ba = at(48.1486, 17.1077);
        assert_eq!((ba.city.as_str(), ba.country.as_str()), ("Bratislava", "SK"));
        assert!(ba.region.contains("Bratislav"), "{}", ba.region);
        let ph = at(7.8804, 98.3923);
        assert_eq!(ph.country, "TH");
        assert!(ph.region.contains("Phuket"), "{}", ph.region);
        let ny = at(40.7580, -73.9855);
        assert_eq!(ny.country, "US");
        assert!(ny.region.contains("New York"), "{}", ny.region);
        let sy = at(-33.8568, 151.2153);
        assert_eq!((sy.city.as_str(), sy.country.as_str()), ("Sydney", "AU"));
        // Across the antimeridian: Fiji.
        assert_eq!(at(-16.5, 179.9).country, "FJ");
        assert_eq!(g.country("SK").unwrap().name_sk, "Slovensko");
        assert_eq!(g.country("TH").unwrap().name_sk, "Thajsko");
    }

    #[test]
    fn open_sea_and_invalid_input_resolve_to_nothing() {
        let g = Geocoder::shared();
        assert!(g.lookup(0.0, 0.0).is_none());
        assert!(g.lookup(-45.0, -130.0).is_none(), "south Pacific");
        assert!(g.lookup(f64::NAN, 1.0).is_none());
        assert!(g.lookup(91.0, 1.0).is_none());
    }

    #[test]
    fn lookups_are_fast() {
        let g = Geocoder::shared();
        let t = std::time::Instant::now();
        for i in 0..10_000 {
            let f = f64::from(i);
            let _ = g.lookup(35.0 + (f * 0.001), 10.0 + (f * 0.002));
        }
        assert!(t.elapsed().as_millis() < 2_000, "{:?}", t.elapsed());
    }
}
