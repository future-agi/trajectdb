//! Real 4D Spatio-Temporal Morton Z-Order Index & WGS-84 / 3D Perception Geometry Engine.
//!
//! Engineered for Autonomous Vehicles (Tesla FSD), Fleet Telemetry, and 3D Robotics Perception:
//! - **WGS-84 Geospatial Math**: exact Haversine distance (`st_distance_meters`), radius predicate
//!   (`st_dwithin_meters`), and full ellipsoidal WGS-84 ↔ ECEF `(X, Y, Z)` transforms with strict
//!   `NaN`/`Inf`/range validation (`lat ∈ [-90, 90]`, `lon ∈ [-180, 180]`).
//! - **3D AABB & Oriented Bounding Box Geometry**: `BBox3D`, `OrientedBBox3D` (yaw-rotated 3D
//!   perception boxes with exact Sutherland-Hodgman XY polygon clipping × Z overlap),
//!   `st_within_bbox`, `st_bbox_intersects`, and exact `st_iou_3d`.
//! - **64-bit 4D Spatio-Temporal Morton (Z-Order) Key**: 16 bits per dimension `(x, y, z, t)`
//!   bit-interleaved into `u64` (`encode_morton_4d` / `decode_morton_4d`) with exact Tropf-Herzog
//!   `bigmin_4d` multidimensional Z-order range jumping over `BTreeMap<(u64, u64), Spatial4DEntry>`.
//! - **Exact Pruning & Telemetry**: `query_radius_time` (with antimeridian/pole wraparound safety),
//!   `query_bbox_4d`, and `query_bbox_intersects_4d` with 100% recall vs brute-force linear scan
//!   and exact pruned-vs-scanned telemetry.
//! - **Persistent Binary Format (`S4DX01`)**: compact binary codec with CRC32C checksum and DoS caps.

use std::collections::BTreeMap;

use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};

/// Binary serialization magic for [`Spatial4DIndex`].
pub const S4DX_MAGIC: &[u8; 6] = b"S4DX01";
/// Wire format version for `S4DX01`.
pub const S4DX_VERSION: u8 = 1;
/// Strict DoS safety ceiling on entries during binary decode.
pub const MAX_S4DX_ENTRIES: usize = 10_000_000;

/// IUGG mean Earth radius in meters for WGS-84 Haversine great-circle distance.
pub const WGS84_MEAN_EARTH_RADIUS_M: f64 = 6_371_008.8;
/// WGS-84 semi-major (equatorial) axis `a` in meters.
pub const WGS84_A: f64 = 6_378_137.0;
/// WGS-84 flattening `f = 1 / 298.257223563`.
pub const WGS84_F: f64 = 1.0 / 298.257_223_563;
/// WGS-84 first eccentricity squared `e² = f * (2 - f)`.
pub const WGS84_E2: f64 = WGS84_F * (2.0 - WGS84_F);

// ============================================================================
// 1. WGS-84 Geospatial Math (Haversine, DWithin, Ellipsoidal ECEF)
// ============================================================================

/// Validate WGS-84 latitude (`[-90, 90]`) and longitude (`[-180, 180]`), rejecting `NaN`/`Inf`.
#[inline]
pub fn validate_lat_lon(lat: f64, lon: f64) -> Result<()> {
    if !lat.is_finite() || !lon.is_finite() {
        return Err(DbError::InvalidArgument(format!(
            "non-finite WGS-84 coordinate: lat={lat}, lon={lon}"
        )));
    }
    if !(-90.0..=90.0).contains(&lat) {
        return Err(DbError::InvalidArgument(format!(
            "latitude {lat} out of valid WGS-84 range [-90, 90]"
        )));
    }
    if !(-180.0..=180.0).contains(&lon) {
        return Err(DbError::InvalidArgument(format!(
            "longitude {lon} out of valid WGS-84 range [-180, 180]"
        )));
    }
    Ok(())
}

/// Exact WGS-84 Haversine great-circle distance in meters between `(lat1, lon1)` and `(lat2, lon2)`.
pub fn st_distance_meters(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> Result<f64> {
    validate_lat_lon(lat1, lon1)?;
    validate_lat_lon(lat2, lon2)?;

    let phi1 = lat1.to_radians();
    let phi2 = lat2.to_radians();
    let dphi = (lat2 - lat1).to_radians();
    let dlam = (lon2 - lon1).to_radians();

    let sin_dphi = (dphi * 0.5).sin();
    let sin_dlam = (dlam * 0.5).sin();
    let a = (sin_dphi * sin_dphi + phi1.cos() * phi2.cos() * sin_dlam * sin_dlam).clamp(0.0, 1.0);
    let c = 2.0 * a.sqrt().atan2((1.0 - a).sqrt());
    Ok(WGS84_MEAN_EARTH_RADIUS_M * c)
}

/// Returns `true` iff `(lat1, lon1)` and `(lat2, lon2)` are within `radius_m` meters (inclusive).
pub fn st_dwithin_meters(
    lat1: f64,
    lon1: f64,
    lat2: f64,
    lon2: f64,
    radius_m: f64,
) -> Result<bool> {
    if !radius_m.is_finite() || radius_m < 0.0 {
        return Err(DbError::InvalidArgument(format!(
            "radius_m must be finite and >= 0, got {radius_m}"
        )));
    }
    Ok(st_distance_meters(lat1, lon1, lat2, lon2)? <= radius_m)
}

/// Convert WGS-84 geodetic `(lat_deg, lon_deg, alt_m)` to Earth-Centered Earth-Fixed `[X, Y, Z]`
/// meters on the exact WGS-84 reference ellipsoid.
pub fn wgs84_to_ecef(lat_deg: f64, lon_deg: f64, alt_m: f64) -> Result<[f64; 3]> {
    validate_lat_lon(lat_deg, lon_deg)?;
    if !alt_m.is_finite() {
        return Err(DbError::InvalidArgument(format!(
            "non-finite altitude_m: {alt_m}"
        )));
    }
    let phi = lat_deg.to_radians();
    let lam = lon_deg.to_radians();
    let sin_phi = phi.sin();
    let cos_phi = phi.cos();
    let n = WGS84_A / (1.0 - WGS84_E2 * sin_phi * sin_phi).sqrt();
    let x = (n + alt_m) * cos_phi * lam.cos();
    let y = (n + alt_m) * cos_phi * lam.sin();
    let z = (n * (1.0 - WGS84_E2) + alt_m) * sin_phi;
    Ok([x, y, z])
}

/// Convert ECEF `[x, y, z]` meters back to WGS-84 `(lat_deg, lon_deg, alt_m)` using iterative
/// Bowring refinement (sub-millimeter accuracy everywhere above Earth center).
pub fn ecef_to_wgs84(x: f64, y: f64, z: f64) -> Result<(f64, f64, f64)> {
    if !x.is_finite() || !y.is_finite() || !z.is_finite() {
        return Err(DbError::InvalidArgument(
            "non-finite ECEF coordinate".into(),
        ));
    }
    let p = x.hypot(y);
    if !p.is_finite() {
        return Err(DbError::InvalidArgument(
            "ECEF horizontal radius norm overflow".into(),
        ));
    }
    if p == 0.0 && z == 0.0 {
        return Err(DbError::InvalidArgument(
            "ECEF origin (0, 0, 0) has undefined geodetic coordinates".into(),
        ));
    }
    let lon = y.atan2(x);
    let mut phi = z.atan2(p * (1.0 - WGS84_E2));
    for _ in 0..8 {
        let sin_phi = phi.sin();
        let n = WGS84_A / (1.0 - WGS84_E2 * sin_phi * sin_phi).sqrt();
        let next_phi = (z + WGS84_E2 * n * sin_phi).atan2(p);
        if (next_phi - phi).abs() < 1e-13 {
            phi = next_phi;
            break;
        }
        phi = next_phi;
    }
    let sin_phi = phi.sin();
    let cos_phi = phi.cos();
    let n = WGS84_A / (1.0 - WGS84_E2 * sin_phi * sin_phi).sqrt();
    let alt = if cos_phi.abs() > 1e-6 {
        p / cos_phi - n
    } else {
        z.abs() / sin_phi.abs() - n * (1.0 - WGS84_E2)
    };
    if !alt.is_finite() {
        return Err(DbError::InvalidArgument(
            "ECEF altitude overflow".into(),
        ));
    }
    Ok((phi.to_degrees(), lon.to_degrees(), alt))
}

// ============================================================================
// 2. 3D Axis-Aligned & Oriented Bounding Boxes (`BBox3D`, `OrientedBBox3D`)
// ============================================================================

/// 3D Axis-Aligned Bounding Box (`min[i] <= max[i]`, finite IEEE-754 `f64`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BBox3D {
    pub min: [f64; 3],
    pub max: [f64; 3],
}

impl BBox3D {
    /// Construct and validate a 3D AABB (`min[i] <= max[i]` and all coordinates finite).
    pub fn new(min: [f64; 3], max: [f64; 3]) -> Result<Self> {
        let b = Self { min, max };
        b.validate()?;
        Ok(b)
    }

    pub fn validate(&self) -> Result<()> {
        for i in 0..3 {
            if !self.min[i].is_finite() || !self.max[i].is_finite() {
                return Err(DbError::InvalidArgument(
                    "BBox3D contains non-finite coordinate".into(),
                ));
            }
            if self.min[i] > self.max[i] {
                return Err(DbError::InvalidArgument(format!(
                    "BBox3D axis {i} inverted: min ({}) > max ({})",
                    self.min[i], self.max[i]
                )));
            }
        }
        Ok(())
    }

    #[inline]
    pub fn extents(&self) -> [f64; 3] {
        [
            self.max[0] - self.min[0],
            self.max[1] - self.min[1],
            self.max[2] - self.min[2],
        ]
    }

    #[inline]
    pub fn center(&self) -> [f64; 3] {
        [
            0.5 * (self.min[0] + self.max[0]),
            0.5 * (self.min[1] + self.max[1]),
            0.5 * (self.min[2] + self.max[2]),
        ]
    }

    #[inline]
    pub fn volume(&self) -> f64 {
        let e = self.extents();
        e[0] * e[1] * e[2]
    }

    #[inline]
    pub fn contains_point_unchecked(&self, x: f64, y: f64, z: f64) -> bool {
        x >= self.min[0]
            && x <= self.max[0]
            && y >= self.min[1]
            && y <= self.max[1]
            && z >= self.min[2]
            && z <= self.max[2]
    }

    #[inline]
    pub fn intersects_unchecked(&self, other: &Self) -> bool {
        self.min[0] <= other.max[0]
            && self.max[0] >= other.min[0]
            && self.min[1] <= other.max[1]
            && self.max[1] >= other.min[1]
            && self.min[2] <= other.max[2]
            && self.max[2] >= other.min[2]
    }

    pub fn intersection(&self, other: &Self) -> Option<Self> {
        let min = [
            self.min[0].max(other.min[0]),
            self.min[1].max(other.min[1]),
            self.min[2].max(other.min[2]),
        ];
        let max = [
            self.max[0].min(other.max[0]),
            self.max[1].min(other.max[1]),
            self.max[2].min(other.max[2]),
        ];
        if min[0] <= max[0] && min[1] <= max[1] && min[2] <= max[2] {
            Some(Self { min, max })
        } else {
            None
        }
    }
}

/// SQL-ready `ST_WITHIN_BBOX(x, y, z, bbox)` predicate with finite & bounds validation.
pub fn st_within_bbox(x: f64, y: f64, z: f64, bbox: &BBox3D) -> Result<bool> {
    if !x.is_finite() || !y.is_finite() || !z.is_finite() {
        return Err(DbError::InvalidArgument(
            "st_within_bbox received non-finite point coordinate".into(),
        ));
    }
    bbox.validate()?;
    Ok(bbox.contains_point_unchecked(x, y, z))
}

/// SQL-ready `ST_BBOX_INTERSECTS(a, b)` predicate with validation.
pub fn st_bbox_intersects(a: &BBox3D, b: &BBox3D) -> Result<bool> {
    a.validate()?;
    b.validate()?;
    Ok(a.intersects_unchecked(b))
}

/// SQL-ready exact 3D Axis-Aligned Intersection-over-Union `ST_IOU_3D(a, b) -> f64 ∈ [0.0, 1.0]`.
pub fn st_iou_3d(a: &BBox3D, b: &BBox3D) -> Result<f64> {
    a.validate()?;
    b.validate()?;
    if !a.intersects_unchecked(b) {
        return Ok(0.0);
    }

    let mut ea = [0.0f64; 3];
    let mut eb = [0.0f64; 3];
    let mut ei = [0.0f64; 3];
    let mut max_extent = 0.0f64;
    let mut min_nonzero = f64::INFINITY;

    for i in 0..3 {
        let lo_inter = a.min[i].max(b.min[i]);
        let hi_inter = a.max[i].min(b.max[i]);
        let da = a.max[i] - a.min[i];
        let db = b.max[i] - b.min[i];
        let di = (hi_inter - lo_inter).max(0.0);
        if da.is_finite() && db.is_finite() && di.is_finite() {
            ea[i] = da;
            eb[i] = db;
            ei[i] = di;
        } else {
            // Half-scale differences are always finite for finite IEEE-754 bounds.
            ea[i] = (0.5 * a.max[i] - 0.5 * a.min[i]).max(0.0);
            eb[i] = (0.5 * b.max[i] - 0.5 * b.min[i]).max(0.0);
            ei[i] = (0.5 * hi_inter - 0.5 * lo_inter).max(0.0);
        }
        if ei[i] <= 0.0 {
            return Ok(0.0);
        }
        let axis_max = ea[i].max(eb[i]).max(ei[i]);
        max_extent = max_extent.max(axis_max);
        for v in [ea[i], eb[i], ei[i]] {
            if v > 0.0 {
                min_nonzero = min_nonzero.min(v);
            }
        }
    }

    if max_extent > 1e90 || max_extent < 1e-90 || min_nonzero < 1e-90 {
        // IoU is invariant under positive per-axis rescaling; normalize each axis to [0, 1].
        for i in 0..3 {
            let s = ea[i].max(eb[i]);
            if !s.is_finite() || s <= 0.0 {
                return Ok(0.0);
            }
            ea[i] /= s;
            eb[i] /= s;
            ei[i] /= s;
        }
    }

    let inter = ei[0] * ei[1] * ei[2];
    if !inter.is_finite() || inter <= 0.0 {
        return Ok(0.0);
    }
    let vol_a = ea[0] * ea[1] * ea[2];
    let vol_b = eb[0] * eb[1] * eb[2];
    let union = vol_a + vol_b - inter;
    if !union.is_finite() || union <= 0.0 {
        return Ok(0.0);
    }
    let iou = inter / union;
    if !iou.is_finite() {
        return Ok(0.0);
    }
    Ok(iou.clamp(0.0, 1.0))
}

/// Yaw-oriented 3D bounding box (standard Autonomous Driving / LiDAR perception representation:
/// center `[x, y, z]`, dimensions `[length, width, height]`, heading `yaw_rad` around +Z).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OrientedBBox3D {
    pub center: [f64; 3],
    pub size: [f64; 3],
    pub yaw_rad: f64,
}

impl OrientedBBox3D {
    pub fn new(center: [f64; 3], size: [f64; 3], yaw_rad: f64) -> Result<Self> {
        let obb = Self {
            center,
            size,
            yaw_rad,
        };
        obb.validate()?;
        Ok(obb)
    }

    pub fn validate(&self) -> Result<()> {
        if !self.yaw_rad.is_finite() {
            return Err(DbError::InvalidArgument(
                "OrientedBBox3D yaw_rad is non-finite".into(),
            ));
        }
        for i in 0..3 {
            if !self.center[i].is_finite() || !self.size[i].is_finite() || self.size[i] < 0.0 {
                return Err(DbError::InvalidArgument(
                    "OrientedBBox3D center/size invalid or negative".into(),
                ));
            }
        }
        Ok(())
    }

    /// Four counter-clockwise XY footprint corners in world coordinates.
    pub fn xy_corners(&self) -> [[f64; 2]; 4] {
        let hl = 0.5 * self.size[0];
        let hw = 0.5 * self.size[1];
        let c = self.yaw_rad.cos();
        let s = self.yaw_rad.sin();
        let local = [[-hl, -hw], [hl, -hw], [hl, hw], [-hl, hw]];
        let mut out = [[0.0; 2]; 4];
        for (i, [lx, ly]) in local.iter().enumerate() {
            out[i] = [
                self.center[0] + lx * c - ly * s,
                self.center[1] + lx * s + ly * c,
            ];
        }
        out
    }

    /// Tight axis-aligned bounding box enclosing this oriented 3D box.
    pub fn to_aabb(&self) -> BBox3D {
        let corners = self.xy_corners();
        let mut min_x = f64::INFINITY;
        let mut max_x = f64::NEG_INFINITY;
        let mut min_y = f64::INFINITY;
        let mut max_y = f64::NEG_INFINITY;
        for [x, y] in corners {
            min_x = min_x.min(x);
            max_x = max_x.max(x);
            min_y = min_y.min(y);
            max_y = max_y.max(y);
        }
        let hz = 0.5 * self.size[2];
        BBox3D {
            min: [min_x, min_y, self.center[2] - hz],
            max: [max_x, max_y, self.center[2] + hz],
        }
    }

    /// Exact point containment check via inverse yaw transform into local frame.
    pub fn contains_point(&self, p: [f64; 3]) -> Result<bool> {
        self.validate()?;
        if !p[0].is_finite() || !p[1].is_finite() || !p[2].is_finite() {
            return Err(DbError::InvalidArgument(
                "OrientedBBox3D::contains_point non-finite point".into(),
            ));
        }
        let dx = p[0] - self.center[0];
        let dy = p[1] - self.center[1];
        let dz = (p[2] - self.center[2]).abs();
        let c = self.yaw_rad.cos();
        let s = self.yaw_rad.sin();
        let lx = (dx * c + dy * s).abs();
        let ly = (-dx * s + dy * c).abs();
        Ok(lx <= 0.5 * self.size[0] && ly <= 0.5 * self.size[1] && dz <= 0.5 * self.size[2])
    }

    /// Exact analytical 3D IoU between two yaw-oriented 3D bounding boxes via 2D Sutherland-Hodgman
    /// convex footprint clipping multiplied by Z-axis overlap height.
    ///
    /// Translates both boxes into `self`'s local center frame and scale-normalizes XY and Z extents
    /// prior to polygon clipping and shoelace area calculation so huge coordinates (e.g., UTM/ECEF)
    /// and extreme extents (`> 1e90` or `< 1e-90`) remain finite and accurate in `[0.0, 1.0]`.
    pub fn iou_3d(&self, other: &Self) -> Result<f64> {
        self.validate()?;
        other.validate()?;
        if self.size[0] <= 0.0
            || self.size[1] <= 0.0
            || self.size[2] <= 0.0
            || other.size[0] <= 0.0
            || other.size[1] <= 0.0
            || other.size[2] <= 0.0
        {
            return Ok(0.0);
        }

        // Normalize Z relative to `self.center[2]` and `sz = max(self.size[2], other.size[2])`.
        let sz = self.size[2].max(other.size[2]);
        let dz_raw = other.center[2] - self.center[2];
        let dz_s = if dz_raw.is_finite() {
            dz_raw / sz
        } else {
            (0.5 * other.center[2] - 0.5 * self.center[2]) / (0.5 * sz)
        };
        if !dz_s.is_finite() || dz_s.abs() > 1.0 {
            return Ok(0.0);
        }
        let hz_a_s = 0.5 * (self.size[2] / sz);
        let hz_b_s = 0.5 * (other.size[2] / sz);
        let iz_s = (hz_a_s.min(dz_s + hz_b_s) - (-hz_a_s).max(dz_s - hz_b_s)).max(0.0);
        if !iz_s.is_finite() || iz_s <= 0.0 {
            return Ok(0.0);
        }

        // Translate XY by `-self.center[0..2]` and scale-normalize by max XY extent.
        let s_xy = self.size[0]
            .max(self.size[1])
            .max(other.size[0])
            .max(other.size[1]);
        if !s_xy.is_finite() || s_xy <= 0.0 {
            return Ok(0.0);
        }
        let dx_raw = other.center[0] - self.center[0];
        let dy_raw = other.center[1] - self.center[1];
        let dx_s = if dx_raw.is_finite() {
            dx_raw / s_xy
        } else {
            (0.5 * other.center[0] - 0.5 * self.center[0]) / (0.5 * s_xy)
        };
        let dy_s = if dy_raw.is_finite() {
            dy_raw / s_xy
        } else {
            (0.5 * other.center[1] - 0.5 * self.center[1]) / (0.5 * s_xy)
        };
        // Each normalized box has half-diagonal <= sqrt(2)/2 < 0.71, so centers separated by > 2.0
        // along either axis cannot possibly overlap.
        if !dx_s.is_finite() || !dy_s.is_finite() || dx_s.abs() > 2.0 || dy_s.abs() > 2.0 {
            return Ok(0.0);
        }

        let poly_a = local_xy_corners_scaled(
            [0.0, 0.0],
            [self.size[0] / s_xy, self.size[1] / s_xy],
            self.yaw_rad,
        );
        let clip_b = local_xy_corners_scaled(
            [dx_s, dy_s],
            [other.size[0] / s_xy, other.size[1] / s_xy],
            other.yaw_rad,
        );
        let clipped = sutherland_hodgman_clip(&poly_a, &clip_b);
        let inter_area_s = convex_polygon_area(&clipped);
        let inter_vol_s = inter_area_s * iz_s;
        if !inter_vol_s.is_finite() || inter_vol_s <= 0.0 {
            return Ok(0.0);
        }

        let vol_a_s = (self.size[0] / s_xy) * (self.size[1] / s_xy) * (self.size[2] / sz);
        let vol_b_s = (other.size[0] / s_xy) * (other.size[1] / s_xy) * (other.size[2] / sz);
        let union_vol_s = vol_a_s + vol_b_s - inter_vol_s;
        if !union_vol_s.is_finite() || union_vol_s <= 0.0 {
            return Ok(0.0);
        }
        let iou = inter_vol_s / union_vol_s;
        if !iou.is_finite() {
            return Ok(0.0);
        }
        Ok(iou.clamp(0.0, 1.0))
    }
}

fn local_xy_corners_scaled(
    center_rel: [f64; 2],
    size_xy: [f64; 2],
    yaw_rad: f64,
) -> [[f64; 2]; 4] {
    let hl = 0.5 * size_xy[0];
    let hw = 0.5 * size_xy[1];
    let c = yaw_rad.cos();
    let s = yaw_rad.sin();
    let local = [[-hl, -hw], [hl, -hw], [hl, hw], [-hl, hw]];
    let mut out = [[0.0; 2]; 4];
    for (i, [lx, ly]) in local.iter().enumerate() {
        out[i] = [
            center_rel[0] + lx * c - ly * s,
            center_rel[1] + lx * s + ly * c,
        ];
    }
    out
}

fn cross_2d(o: [f64; 2], a: [f64; 2], b: [f64; 2]) -> f64 {
    (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])
}

fn sutherland_hodgman_clip(subject: &[[f64; 2]], clip_ccw: &[[f64; 2]; 4]) -> Vec<[f64; 2]> {
    let mut output = subject.to_vec();
    for i in 0..4 {
        if output.is_empty() {
            break;
        }
        let cp1 = clip_ccw[i];
        let cp2 = clip_ccw[(i + 1) % 4];
        let input = std::mem::take(&mut output);
        let mut s = *input.last().unwrap();
        for &e in &input {
            let e_in = cross_2d(cp1, cp2, e) >= 0.0;
            let s_in = cross_2d(cp1, cp2, s) >= 0.0;
            if e_in {
                if !s_in
                    && let Some(pt) = line_intersection_2d(s, e, cp1, cp2)
                {
                    output.push(pt);
                }
                output.push(e);
            } else if s_in && let Some(pt) = line_intersection_2d(s, e, cp1, cp2) {
                output.push(pt);
            }
            s = e;
        }
    }
    output
}

fn line_intersection_2d(
    p1: [f64; 2],
    p2: [f64; 2],
    p3: [f64; 2],
    p4: [f64; 2],
) -> Option<[f64; 2]> {
    let dx1 = p2[0] - p1[0];
    let dy1 = p2[1] - p1[1];
    let dx2 = p4[0] - p3[0];
    let dy2 = p4[1] - p3[1];
    let denom = dx1 * dy2 - dy1 * dx2;
    let scale = dx1.hypot(dy1) * dx2.hypot(dy2);
    if !denom.is_finite() || !scale.is_finite() || scale == 0.0 || denom.abs() <= 1e-15 * scale {
        return None;
    }
    let t = ((p3[0] - p1[0]) * dy2 - (p3[1] - p1[1]) * dx2) / denom;
    if !t.is_finite() {
        return None;
    }
    Some([p1[0] + t * dx1, p1[1] + t * dy1])
}

fn convex_polygon_area(poly: &[[f64; 2]]) -> f64 {
    if poly.len() < 3 {
        return 0.0;
    }
    let mut area2 = 0.0;
    for i in 0..poly.len() {
        let a = poly[i];
        let b = poly[(i + 1) % poly.len()];
        area2 += a[0] * b[1] - b[0] * a[1];
    }
    0.5 * area2.abs()
}

// ============================================================================
// 3. 64-bit 4D Morton (Z-Order) Key & Exact Tropf-Herzog `bigmin_4d`
// ============================================================================

/// Spread 16 bits of `v` into every 4th bit of a `u64` (`bit k -> bit 4*k`).
#[inline]
pub const fn spread_bits_16_to_64(v: u16) -> u64 {
    let mut x = v as u64;
    x = (x | (x << 24)) & 0x0000_00FF_0000_00FF;
    x = (x | (x << 12)) & 0x000F_000F_000F_000F;
    x = (x | (x << 6)) & 0x0303_0303_0303_0303;
    x = (x | (x << 3)) & 0x1111_1111_1111_1111;
    x
}

/// Compact every 4th bit of `x` (`bit 4*k -> bit k`) back into a `u16`.
#[inline]
pub const fn compact_bits_64_to_16(mut x: u64) -> u16 {
    x &= 0x1111_1111_1111_1111;
    x = (x | (x >> 3)) & 0x0303_0303_0303_0303;
    x = (x | (x >> 6)) & 0x000F_000F_000F_000F;
    x = (x | (x >> 12)) & 0x0000_00FF_0000_00FF;
    x = (x | (x >> 24)) & 0x0000_0000_0000_FFFF;
    x as u16
}

/// Interleave four 16-bit quantized coordinates `(x_q, y_q, z_q, t_q)` bit-for-bit into a 64-bit
/// 4D Morton Z-order key (`x` at `4k+0`, `y` at `4k+1`, `z` at `4k+2`, `t` at `4k+3`).
#[inline]
pub const fn encode_morton_4d(x_q: u16, y_q: u16, z_q: u16, t_q: u16) -> u64 {
    spread_bits_16_to_64(x_q)
        | (spread_bits_16_to_64(y_q) << 1)
        | (spread_bits_16_to_64(z_q) << 2)
        | (spread_bits_16_to_64(t_q) << 3)
}

/// De-interleave a 64-bit 4D Morton Z-order key back into `(x_q, y_q, z_q, t_q)`.
#[inline]
pub const fn decode_morton_4d(code: u64) -> (u16, u16, u16, u16) {
    (
        compact_bits_64_to_16(code),
        compact_bits_64_to_16(code >> 1),
        compact_bits_64_to_16(code >> 2),
        compact_bits_64_to_16(code >> 3),
    )
}

const DIM_MASKS_4D: [u64; 4] = [
    0x1111_1111_1111_1111, // dim 0: x
    0x2222_2222_2222_2222, // dim 1: y
    0x4444_4444_4444_4444, // dim 2: z
    0x8888_8888_8888_8888, // dim 3: t
];

/// Exact Tropf-Herzog `BIGMIN` algorithm for 64-bit 4D Morton Z-order keys.
///
/// Given a current Morton key `z` satisfying `morton_min <= z <= morton_max` where `z` lies
/// OUTSIDE the 4D hyperbox bounded by `(morton_min, morton_max)`, returns the exact smallest
/// Morton key `> z` that lies INSIDE that 4D hyperbox.
#[inline]
pub fn bigmin_4d(z: u64, mut min_code: u64, mut max_code: u64) -> u64 {
    let mut bigmin = max_code;
    for bit in (0..64u32).rev() {
        let z_b = (z >> bit) & 1;
        let min_b = (min_code >> bit) & 1;
        let max_b = (max_code >> bit) & 1;
        let dim = (bit & 3) as usize;
        let bit_mask = 1u64 << bit;
        let lower_dim_mask = DIM_MASKS_4D[dim] & (bit_mask - 1);

        match (z_b, min_b, max_b) {
            (0, 0, 0) | (1, 1, 1) => {}
            (0, 0, 1) => {
                // Upper branch (bit=1) is strictly > z; save its minimum as candidate bigmin.
                bigmin = (min_code & !lower_dim_mask) | bit_mask;
                // Narrow current search to lower branch (bit=0).
                max_code = (max_code & !bit_mask) | lower_dim_mask;
            }
            (1, 0, 1) => {
                // Lower branch (bit=0) is strictly < z; narrow to upper branch (bit=1).
                min_code = (min_code & !lower_dim_mask) | bit_mask;
            }
            (0, 1, 1) => {
                // Entire remaining box is > z; its smallest key is min_code.
                return min_code;
            }
            (1, 0, 0) => {
                // Entire remaining box is < z; return the closest saved upper branch minimum.
                return bigmin;
            }
            _ => {
                // Unreachable when min_d <= max_d on all four axes.
                return bigmin;
            }
        }
    }
    bigmin
}

// ============================================================================
// 4. `Spatial4DIndex` — 4D Morton Z-Order Index with Hierarchical Pruning
// ============================================================================

/// Quantization domain for mapping continuous 4D `(x, y, z, t_ns)` coordinates into 16-bit Morton axes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Spatial4DDomain {
    /// Minimum `[x, y, z]` (`[lon_deg, lat_deg, alt_m]` in geospatial mode).
    pub min_xyz: [f64; 3],
    /// Maximum `[x, y, z]` (`[lon_deg, lat_deg, alt_m]` in geospatial mode).
    pub max_xyz: [f64; 3],
    pub min_t_ns: i64,
    pub max_t_ns: i64,
    /// When `true`, `x = lon_deg ∈ [-180, 180]`, `y = lat_deg ∈ [-90, 90]`, `z = alt_m`.
    pub is_geospatial: bool,
}

impl Spatial4DDomain {
    pub fn new(
        min_xyz: [f64; 3],
        max_xyz: [f64; 3],
        min_t_ns: i64,
        max_t_ns: i64,
        is_geospatial: bool,
    ) -> Result<Self> {
        for i in 0..3 {
            if !min_xyz[i].is_finite() || !max_xyz[i].is_finite() || min_xyz[i] > max_xyz[i] {
                return Err(DbError::InvalidArgument(format!(
                    "invalid Spatial4DDomain bounds on axis {i}: [{}, {}]",
                    min_xyz[i], max_xyz[i]
                )));
            }
        }
        if min_t_ns > max_t_ns {
            return Err(DbError::InvalidArgument(format!(
                "invalid Spatial4DDomain time range: [{min_t_ns}, {max_t_ns}]"
            )));
        }
        Ok(Self {
            min_xyz,
            max_xyz,
            min_t_ns,
            max_t_ns,
            is_geospatial,
        })
    }

    /// Global WGS-84 geospatial domain (`lon ∈ [-180, 180]`, `lat ∈ [-90, 90]`, `alt ∈ [-500, 10000]`).
    pub fn global_wgs84(min_t_ns: i64, max_t_ns: i64) -> Result<Self> {
        Self::new(
            [-180.0, -90.0, -500.0],
            [180.0, 90.0, 10_000.0],
            min_t_ns,
            max_t_ns,
            true,
        )
    }

    #[inline]
    pub fn quantize_point(&self, x: f64, y: f64, z: f64, t_ns: i64) -> (u16, u16, u16, u16) {
        (
            quantize_f64(x, self.min_xyz[0], self.max_xyz[0]),
            quantize_f64(y, self.min_xyz[1], self.max_xyz[1]),
            quantize_f64(z, self.min_xyz[2], self.max_xyz[2]),
            quantize_i64(t_ns, self.min_t_ns, self.max_t_ns),
        )
    }

    #[inline]
    pub fn encode_point(&self, x: f64, y: f64, z: f64, t_ns: i64) -> u64 {
        let (xq, yq, zq, tq) = self.quantize_point(x, y, z, t_ns);
        encode_morton_4d(xq, yq, zq, tq)
    }
}

#[inline]
fn quantize_f64(val: f64, min: f64, max: f64) -> u16 {
    if !val.is_finite() || val <= min || max <= min {
        return 0;
    }
    if val >= max {
        return u16::MAX;
    }
    let span = max - min;
    let norm = if span.is_finite() {
        ((val - min) / span).clamp(0.0, 1.0)
    } else {
        let half_span = 0.5 * max - 0.5 * min;
        let half_num = 0.5 * val - 0.5 * min;
        (half_num / half_span).clamp(0.0, 1.0)
    };
    (norm * (u16::MAX as f64)).floor().clamp(0.0, u16::MAX as f64) as u16
}

#[inline]
fn quantize_i64(val: i64, min: i64, max: i64) -> u16 {
    if val <= min || max <= min {
        return 0;
    }
    if val >= max {
        return u16::MAX;
    }
    let num = (val as i128 - min as i128) as u128;
    let den = (max as i128 - min as i128) as u128;
    ((num * (u16::MAX as u128)) / den).min(u16::MAX as u128) as u16
}

/// Single 4D spatio-temporal record (ego-pose, LiDAR sweep, or 3D perception detection).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Spatial4DEntry {
    pub record_id: u64,
    /// Longitude (degrees) in geospatial mode, or Cartesian X (meters).
    pub x: f64,
    /// Latitude (degrees) in geospatial mode, or Cartesian Y (meters).
    pub y: f64,
    /// Altitude (meters) in geospatial mode, or Cartesian Z (meters).
    pub z: f64,
    /// Event timestamp in nanoseconds.
    pub timestamp_ns: i64,
    /// Optional perception object class ID (e.g., vehicle=1, pedestrian=2, cyclist=3).
    pub class_id: u16,
    /// Optional 3D axis-aligned bounding box associated with this entry.
    pub bbox: Option<BBox3D>,
}

impl Spatial4DEntry {
    /// Create a WGS-84 geospatial ego-pose entry `(lat, lon, alt_m, timestamp_ns)`.
    pub fn geospatial(
        record_id: u64,
        lat: f64,
        lon: f64,
        alt_m: f64,
        timestamp_ns: i64,
        bbox: Option<BBox3D>,
    ) -> Result<Self> {
        validate_lat_lon(lat, lon)?;
        if !alt_m.is_finite() {
            return Err(DbError::InvalidArgument(
                "Spatial4DEntry altitude must be finite".into(),
            ));
        }
        if let Some(b) = &bbox {
            b.validate()?;
        }
        Ok(Self {
            record_id,
            x: lon,
            y: lat,
            z: alt_m,
            timestamp_ns,
            class_id: 0,
            bbox,
        })
    }

    /// Create a local Cartesian 3D entry `(x, y, z, timestamp_ns)`.
    pub fn cartesian(
        record_id: u64,
        x: f64,
        y: f64,
        z: f64,
        timestamp_ns: i64,
        bbox: Option<BBox3D>,
    ) -> Result<Self> {
        if !x.is_finite() || !y.is_finite() || !z.is_finite() {
            return Err(DbError::InvalidArgument(
                "Spatial4DEntry Cartesian coordinates must be finite".into(),
            ));
        }
        if let Some(b) = &bbox {
            b.validate()?;
        }
        Ok(Self {
            record_id,
            x,
            y,
            z,
            timestamp_ns,
            class_id: 0,
            bbox,
        })
    }

    #[inline]
    pub fn lat(&self) -> f64 {
        self.y
    }

    #[inline]
    pub fn lon(&self) -> f64 {
        self.x
    }

    #[inline]
    pub fn alt_m(&self) -> f64 {
        self.z
    }
}

/// Telemetry & exact hits returned by 4D spatio-temporal range/radius queries.
#[derive(Debug, Clone, PartialEq)]
pub struct Spatial4DQueryResult {
    pub hits: Vec<Spatial4DEntry>,
    pub total_entries: usize,
    /// Number of entries inside candidate Morton hyperbox cells whose exact predicate was evaluated.
    pub scanned_entries: usize,
    /// Number of entries pruned without predicate evaluation (`total_entries - scanned_entries`).
    pub pruned_entries: usize,
    /// Number of Tropf-Herzog `BIGMIN` Z-order range jumps performed.
    pub bigmin_jumps: usize,
}

impl Spatial4DQueryResult {
    /// Fraction of indexed entries pruned (`0.0..=1.0`).
    pub fn prune_ratio(&self) -> f64 {
        if self.total_entries == 0 {
            return 1.0;
        }
        (self.pruned_entries as f64) / (self.total_entries as f64)
    }
}

/// 4D Spatio-Temporal Morton Z-Order Index supporting exact WGS-84 radius+time queries and 4D
/// bounding-box queries with zero false negatives and hierarchical `BIGMIN` pruning.
#[derive(Debug, Clone)]
pub struct Spatial4DIndex {
    domain: Spatial4DDomain,
    entries: BTreeMap<(u64, u64), Spatial4DEntry>,
    next_seq: u64,
    /// Tight observed data bounds across all inserted entries (used to narrow unconstrained axes).
    data_min_xyz: [f64; 3],
    data_max_xyz: [f64; 3],
    data_min_t_ns: i64,
    data_max_t_ns: i64,
    /// Maximum distance from an entry's `(x, y, z)` to its optional `bbox` min/max corners.
    max_bbox_pad: [f64; 3],
}

impl Spatial4DIndex {
    pub fn new(domain: Spatial4DDomain) -> Self {
        Self {
            domain,
            entries: BTreeMap::new(),
            next_seq: 0,
            data_min_xyz: [f64::INFINITY; 3],
            data_max_xyz: [f64::NEG_INFINITY; 3],
            data_min_t_ns: i64::MAX,
            data_max_t_ns: i64::MIN,
            max_bbox_pad: [0.0; 3],
        }
    }

    pub fn new_geospatial(min_t_ns: i64, max_t_ns: i64) -> Result<Self> {
        Ok(Self::new(Spatial4DDomain::global_wgs84(
            min_t_ns, max_t_ns,
        )?))
    }

    pub fn new_cartesian(
        min_xyz: [f64; 3],
        max_xyz: [f64; 3],
        min_t_ns: i64,
        max_t_ns: i64,
    ) -> Result<Self> {
        Ok(Self::new(Spatial4DDomain::new(
            min_xyz, max_xyz, min_t_ns, max_t_ns, false,
        )?))
    }

    /// Build a [`Spatial4DIndex`] auto-fitting its 16-bit quantization domain tightly around the
    /// dataset's actual `(x, y, z, t)` extents for maximum spatial & temporal precision.
    pub fn build_auto_fit(entries: Vec<Spatial4DEntry>, is_geospatial: bool) -> Result<Self> {
        if entries.len() > MAX_S4DX_ENTRIES {
            return Err(DbError::PayloadTooLarge(format!(
                "Spatial4DIndex entries ({}) exceed MAX_S4DX_ENTRIES ({MAX_S4DX_ENTRIES})",
                entries.len()
            )));
        }
        if entries.is_empty() {
            let domain = if is_geospatial {
                Spatial4DDomain::global_wgs84(0, 1)?
            } else {
                Spatial4DDomain::new([0.0; 3], [1.0; 3], 0, 1, false)?
            };
            return Ok(Self::new(domain));
        }

        let mut min_xyz = [f64::INFINITY; 3];
        let mut max_xyz = [f64::NEG_INFINITY; 3];
        let mut min_t = i64::MAX;
        let mut max_t = i64::MIN;

        for e in &entries {
            if is_geospatial {
                validate_lat_lon(e.y, e.x)?;
            } else if !e.x.is_finite() || !e.y.is_finite() {
                return Err(DbError::InvalidArgument(
                    "non-finite x/y coordinate in build_auto_fit".into(),
                ));
            }
            if !e.z.is_finite() {
                return Err(DbError::InvalidArgument(
                    "non-finite z coordinate in build_auto_fit".into(),
                ));
            }
            if let Some(b) = &e.bbox {
                b.validate()?;
            }
            min_xyz[0] = min_xyz[0].min(e.x);
            min_xyz[1] = min_xyz[1].min(e.y);
            min_xyz[2] = min_xyz[2].min(e.z);
            max_xyz[0] = max_xyz[0].max(e.x);
            max_xyz[1] = max_xyz[1].max(e.y);
            max_xyz[2] = max_xyz[2].max(e.z);
            min_t = min_t.min(e.timestamp_ns);
            max_t = max_t.max(e.timestamp_ns);
        }

        let domain = Spatial4DDomain::new(min_xyz, max_xyz, min_t, max_t, is_geospatial)?;
        let mut idx = Self::new(domain);
        for e in entries {
            idx.insert(e)?;
        }
        Ok(idx)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn domain(&self) -> Spatial4DDomain {
        self.domain
    }

    /// Insert a single 4D entry and index it under its 64-bit Morton key.
    pub fn insert(&mut self, entry: Spatial4DEntry) -> Result<u64> {
        if self.entries.len() >= MAX_S4DX_ENTRIES {
            return Err(DbError::PayloadTooLarge(format!(
                "Spatial4DIndex reached MAX_S4DX_ENTRIES ({MAX_S4DX_ENTRIES})"
            )));
        }
        if self.domain.is_geospatial {
            validate_lat_lon(entry.y, entry.x)?;
        } else if !entry.x.is_finite() || !entry.y.is_finite() {
            return Err(DbError::InvalidArgument(
                "non-finite x/y coordinate in Spatial4DIndex::insert".into(),
            ));
        }
        if !entry.z.is_finite() {
            return Err(DbError::InvalidArgument(
                "non-finite z coordinate in Spatial4DIndex::insert".into(),
            ));
        }
        if let Some(b) = &entry.bbox {
            b.validate()?;
            let pts = [entry.x, entry.y, entry.z];
            for (i, &p) in pts.iter().enumerate() {
                // Round conservatively outward by 1 ULP to eliminate IEEE-754 false negatives.
                // If `|p - b.min/max|` overflows `f64::MAX`, keep `+Inf` so query expansion covers
                // the entire finite range `[-f64::MAX, +f64::MAX]` with zero false negatives.
                let raw_pad = (p - b.min[i]).abs().max((b.max[i] - p).abs());
                let pad = if !raw_pad.is_finite() {
                    f64::INFINITY
                } else if raw_pad == 0.0 {
                    0.0
                } else {
                    raw_pad.next_up()
                };
                if pad > self.max_bbox_pad[i] {
                    self.max_bbox_pad[i] = pad;
                }
            }
        }

        let code = self
            .domain
            .encode_point(entry.x, entry.y, entry.z, entry.timestamp_ns);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.insert((code, seq), entry);

        self.data_min_xyz[0] = self.data_min_xyz[0].min(entry.x);
        self.data_min_xyz[1] = self.data_min_xyz[1].min(entry.y);
        self.data_min_xyz[2] = self.data_min_xyz[2].min(entry.z);
        self.data_max_xyz[0] = self.data_max_xyz[0].max(entry.x);
        self.data_max_xyz[1] = self.data_max_xyz[1].max(entry.y);
        self.data_max_xyz[2] = self.data_max_xyz[2].max(entry.z);
        self.data_min_t_ns = self.data_min_t_ns.min(entry.timestamp_ns);
        self.data_max_t_ns = self.data_max_t_ns.max(entry.timestamp_ns);

        Ok(code)
    }

    /// Re-quantize all existing entries tightly to observed data bounds for optimal pruning resolution.
    pub fn rebalance_domain(&mut self) -> Result<()> {
        if self.entries.is_empty() {
            return Ok(());
        }
        let all: Vec<Spatial4DEntry> = self.entries.values().copied().collect();
        *self = Self::build_auto_fit(all, self.domain.is_geospatial)?;
        Ok(())
    }

    /// Core 4D Morton `BIGMIN` range scan over one quantized 4D hyperbox `(q_min, q_max)`.
    fn scan_morton_box<F>(
        &self,
        q_min: (u16, u16, u16, u16),
        q_max: (u16, u16, u16, u16),
        scanned_entries: &mut usize,
        bigmin_jumps: &mut usize,
        hits: &mut Vec<Spatial4DEntry>,
        mut predicate: F,
    ) where
        F: FnMut(&Spatial4DEntry) -> bool,
    {
        let morton_min = encode_morton_4d(q_min.0, q_min.1, q_min.2, q_min.3);
        let morton_max = encode_morton_4d(q_max.0, q_max.1, q_max.2, q_max.3);
        if morton_min > morton_max {
            return;
        }

        let mut cursor = morton_min;
        while cursor <= morton_max {
            let mut jumped = false;
            for (&(code, _seq), entry) in self.entries.range((cursor, 0)..=(morton_max, u64::MAX)) {
                let (xq, yq, zq, tq) = decode_morton_4d(code);
                if xq >= q_min.0
                    && xq <= q_max.0
                    && yq >= q_min.1
                    && yq <= q_max.1
                    && zq >= q_min.2
                    && zq <= q_max.2
                    && tq >= q_min.3
                    && tq <= q_max.3
                {
                    *scanned_entries += 1;
                    if predicate(entry) {
                        hits.push(*entry);
                    }
                } else {
                    *bigmin_jumps += 1;
                    let next = bigmin_4d(code, morton_min, morton_max);
                    if next <= code || next > morton_max {
                        return;
                    }
                    cursor = next;
                    jumped = true;
                    break;
                }
            }
            if !jumped {
                break;
            }
        }
    }

    /// Query all geospatial records within `radius_m` meters of `(lat, lon)` and `timestamp_ns ∈ [t_start_ns, t_end_ns]`.
    ///
    /// Handles antimeridian (`±180°`) and polar wraparound cleanly with 100% exact recall and
    /// `BIGMIN` 4D Morton pruning.
    pub fn query_radius_time(
        &self,
        lat: f64,
        lon: f64,
        radius_m: f64,
        t_start_ns: i64,
        t_end_ns: i64,
    ) -> Result<Spatial4DQueryResult> {
        if !self.domain.is_geospatial {
            return Err(DbError::InvalidArgument(
                "query_radius_time requires a geospatial (WGS-84) Spatial4DIndex".into(),
            ));
        }
        validate_lat_lon(lat, lon)?;
        if !radius_m.is_finite() || radius_m < 0.0 {
            return Err(DbError::InvalidArgument(format!(
                "radius_m must be finite and >= 0, got {radius_m}"
            )));
        }
        if t_start_ns > t_end_ns {
            return Err(DbError::InvalidArgument(format!(
                "t_start_ns ({t_start_ns}) > t_end_ns ({t_end_ns})"
            )));
        }
        let total = self.entries.len();
        if total == 0 || t_end_ns < self.data_min_t_ns || t_start_ns > self.data_max_t_ns {
            return Ok(Spatial4DQueryResult {
                hits: Vec::new(),
                total_entries: total,
                scanned_entries: 0,
                pruned_entries: total,
                bigmin_jumps: 0,
            });
        }

        // Conservative geographic bounding box around (lat, lon) with 0.5% + 1e-6° safety padding.
        let delta_lat = (radius_m / WGS84_MEAN_EARTH_RADIUS_M).to_degrees() * 1.005 + 1e-6;
        let min_lat = (lat - delta_lat).max(-90.0);
        let max_lat = (lat + delta_lat).min(90.0);

        if max_lat < self.data_min_xyz[1] || min_lat > self.data_max_xyz[1] {
            return Ok(Spatial4DQueryResult {
                hits: Vec::new(),
                total_entries: total,
                scanned_entries: 0,
                pruned_entries: total,
                bigmin_jumps: 0,
            });
        }

        let lon_ranges: Vec<(f64, f64)> = if min_lat <= -89.9 || max_lat >= 89.9 {
            vec![(-180.0, 180.0)]
        } else {
            let max_abs_lat_rad = min_lat.abs().max(max_lat.abs()).to_radians();
            let cos_lat = max_abs_lat_rad.cos().max(1e-9);
            let delta_lon =
                (radius_m / (WGS84_MEAN_EARTH_RADIUS_M * cos_lat)).to_degrees() * 1.005 + 1e-6;
            if delta_lon >= 180.0 {
                vec![(-180.0, 180.0)]
            } else if lon - delta_lon < -180.0 {
                vec![
                    (lon - delta_lon + 360.0, 180.0),
                    (-180.0, (lon + delta_lon).min(180.0)),
                ]
            } else if lon + delta_lon > 180.0 {
                vec![
                    ((lon - delta_lon).max(-180.0), 180.0),
                    (-180.0, lon + delta_lon - 360.0),
                ]
            } else {
                vec![(lon - delta_lon, lon + delta_lon)]
            }
        };

        let clamp_min_lat = min_lat.max(self.data_min_xyz[1]);
        let clamp_max_lat = max_lat.min(self.data_max_xyz[1]);
        let clamp_min_z = self.data_min_xyz[2];
        let clamp_max_z = self.data_max_xyz[2];
        let clamp_min_t = t_start_ns.max(self.data_min_t_ns);
        let clamp_max_t = t_end_ns.min(self.data_max_t_ns);

        let (_, q_lat_min, q_z_min, q_t_min) = self.domain.quantize_point(
            self.data_min_xyz[0],
            clamp_min_lat,
            clamp_min_z,
            clamp_min_t,
        );
        let (_, q_lat_max, q_z_max, q_t_max) = self.domain.quantize_point(
            self.data_max_xyz[0],
            clamp_max_lat,
            clamp_max_z,
            clamp_max_t,
        );

        // Quantize all longitude ranges into (u16, u16) intervals, sort and merge overlapping or
        // adjacent quantized cells so antimeridian splits never scan any cell twice.
        let mut q_lon_intervals: Vec<(u16, u16)> = Vec::with_capacity(lon_ranges.len());
        for (lon_lo, lon_hi) in lon_ranges {
            if lon_hi < self.data_min_xyz[0] || lon_lo > self.data_max_xyz[0] {
                continue;
            }
            let c_lon_lo = lon_lo.max(self.data_min_xyz[0]);
            let c_lon_hi = lon_hi.min(self.data_max_xyz[0]);
            let q_lo = quantize_f64(c_lon_lo, self.domain.min_xyz[0], self.domain.max_xyz[0]);
            let q_hi = quantize_f64(c_lon_hi, self.domain.min_xyz[0], self.domain.max_xyz[0]);
            if q_lo <= q_hi {
                q_lon_intervals.push((q_lo, q_hi));
            }
        }
        q_lon_intervals.sort_unstable();
        let mut merged_lon_intervals: Vec<(u16, u16)> = Vec::with_capacity(q_lon_intervals.len());
        for (lo, hi) in q_lon_intervals {
            if let Some(last) = merged_lon_intervals.last_mut()
                && lo <= last.1.saturating_add(1)
            {
                if hi > last.1 {
                    last.1 = hi;
                }
            } else {
                merged_lon_intervals.push((lo, hi));
            }
        }

        let mut hits = Vec::new();
        let mut scanned_entries = 0usize;
        let mut bigmin_jumps = 0usize;

        for (q_lon_lo, q_lon_hi) in merged_lon_intervals {
            let q_min = (q_lon_lo, q_lat_min, q_z_min, q_t_min);
            let q_max = (q_lon_hi, q_lat_max, q_z_max, q_t_max);

            self.scan_morton_box(
                q_min,
                q_max,
                &mut scanned_entries,
                &mut bigmin_jumps,
                &mut hits,
                |entry| {
                    if entry.timestamp_ns < t_start_ns || entry.timestamp_ns > t_end_ns {
                        return false;
                    }
                    st_distance_meters(lat, lon, entry.y, entry.x)
                        .map(|d| d <= radius_m)
                        .unwrap_or(false)
                },
            );
        }

        let pruned_entries = total.saturating_sub(scanned_entries);
        Ok(Spatial4DQueryResult {
            hits,
            total_entries: total,
            scanned_entries,
            pruned_entries,
            bigmin_jumps,
        })
    }

    /// Query all records whose `(x, y, z)` point lies inside `[min_xyz, max_xyz]` and
    /// `timestamp_ns ∈ [t_start_ns, t_end_ns]`.
    pub fn query_bbox_4d(
        &self,
        min_xyz: [f64; 3],
        max_xyz: [f64; 3],
        t_start_ns: i64,
        t_end_ns: i64,
    ) -> Result<Spatial4DQueryResult> {
        let qbox = BBox3D::new(min_xyz, max_xyz)?;
        if t_start_ns > t_end_ns {
            return Err(DbError::InvalidArgument(format!(
                "t_start_ns ({t_start_ns}) > t_end_ns ({t_end_ns})"
            )));
        }
        let total = self.entries.len();
        if total == 0
            || t_end_ns < self.data_min_t_ns
            || t_start_ns > self.data_max_t_ns
            || max_xyz[0] < self.data_min_xyz[0]
            || min_xyz[0] > self.data_max_xyz[0]
            || max_xyz[1] < self.data_min_xyz[1]
            || min_xyz[1] > self.data_max_xyz[1]
            || max_xyz[2] < self.data_min_xyz[2]
            || min_xyz[2] > self.data_max_xyz[2]
        {
            return Ok(Spatial4DQueryResult {
                hits: Vec::new(),
                total_entries: total,
                scanned_entries: 0,
                pruned_entries: total,
                bigmin_jumps: 0,
            });
        }

        let q_min = self.domain.quantize_point(
            min_xyz[0].max(self.data_min_xyz[0]),
            min_xyz[1].max(self.data_min_xyz[1]),
            min_xyz[2].max(self.data_min_xyz[2]),
            t_start_ns.max(self.data_min_t_ns),
        );
        let q_max = self.domain.quantize_point(
            max_xyz[0].min(self.data_max_xyz[0]),
            max_xyz[1].min(self.data_max_xyz[1]),
            max_xyz[2].min(self.data_max_xyz[2]),
            t_end_ns.min(self.data_max_t_ns),
        );

        let mut hits = Vec::new();
        let mut scanned_entries = 0usize;
        let mut bigmin_jumps = 0usize;

        self.scan_morton_box(
            q_min,
            q_max,
            &mut scanned_entries,
            &mut bigmin_jumps,
            &mut hits,
            |entry| {
                entry.timestamp_ns >= t_start_ns
                    && entry.timestamp_ns <= t_end_ns
                    && qbox.contains_point_unchecked(entry.x, entry.y, entry.z)
            },
        );

        let pruned_entries = total.saturating_sub(scanned_entries);
        Ok(Spatial4DQueryResult {
            hits,
            total_entries: total,
            scanned_entries,
            pruned_entries,
            bigmin_jumps,
        })
    }

    /// Query all records whose optional `bbox` intersects `query_bbox` (or whose point lies inside
    /// `query_bbox` if `bbox` is `None`) within `timestamp_ns ∈ [t_start_ns, t_end_ns]`.
    pub fn query_bbox_intersects_4d(
        &self,
        query_bbox: &BBox3D,
        t_start_ns: i64,
        t_end_ns: i64,
    ) -> Result<Spatial4DQueryResult> {
        query_bbox.validate()?;
        if t_start_ns > t_end_ns {
            return Err(DbError::InvalidArgument(format!(
                "t_start_ns ({t_start_ns}) > t_end_ns ({t_end_ns})"
            )));
        }
        let total = self.entries.len();
        if total == 0 || t_end_ns < self.data_min_t_ns || t_start_ns > self.data_max_t_ns {
            return Ok(Spatial4DQueryResult {
                hits: Vec::new(),
                total_entries: total,
                scanned_entries: 0,
                pruned_entries: total,
                bigmin_jumps: 0,
            });
        }

        let mut exp_min = [0.0f64; 3];
        let mut exp_max = [0.0f64; 3];
        for i in 0..3 {
            let pad = self.max_bbox_pad[i];
            if pad == 0.0 {
                exp_min[i] = query_bbox.min[i];
                exp_max[i] = query_bbox.max[i];
            } else {
                // Round conservatively outward by 1 ULP (clamped finite) to prevent IEEE-754 false negatives.
                let lo = query_bbox.min[i] - pad;
                exp_min[i] = if lo.is_finite() {
                    let down = lo.next_down();
                    if down.is_finite() { down } else { -f64::MAX }
                } else {
                    -f64::MAX
                };
                let hi = query_bbox.max[i] + pad;
                exp_max[i] = if hi.is_finite() {
                    let up = hi.next_up();
                    if up.is_finite() { up } else { f64::MAX }
                } else {
                    f64::MAX
                };
            }
        }
        if exp_max[0] < self.data_min_xyz[0]
            || exp_min[0] > self.data_max_xyz[0]
            || exp_max[1] < self.data_min_xyz[1]
            || exp_min[1] > self.data_max_xyz[1]
            || exp_max[2] < self.data_min_xyz[2]
            || exp_min[2] > self.data_max_xyz[2]
        {
            return Ok(Spatial4DQueryResult {
                hits: Vec::new(),
                total_entries: total,
                scanned_entries: 0,
                pruned_entries: total,
                bigmin_jumps: 0,
            });
        }

        let q_min = self.domain.quantize_point(
            exp_min[0].max(self.data_min_xyz[0]),
            exp_min[1].max(self.data_min_xyz[1]),
            exp_min[2].max(self.data_min_xyz[2]),
            t_start_ns.max(self.data_min_t_ns),
        );
        let q_max = self.domain.quantize_point(
            exp_max[0].min(self.data_max_xyz[0]),
            exp_max[1].min(self.data_max_xyz[1]),
            exp_max[2].min(self.data_max_xyz[2]),
            t_end_ns.min(self.data_max_t_ns),
        );

        let mut hits = Vec::new();
        let mut scanned_entries = 0usize;
        let mut bigmin_jumps = 0usize;

        self.scan_morton_box(
            q_min,
            q_max,
            &mut scanned_entries,
            &mut bigmin_jumps,
            &mut hits,
            |entry| {
                if entry.timestamp_ns < t_start_ns || entry.timestamp_ns > t_end_ns {
                    return false;
                }
                match &entry.bbox {
                    Some(b) => b.intersects_unchecked(query_bbox),
                    None => query_bbox.contains_point_unchecked(entry.x, entry.y, entry.z),
                }
            },
        );

        let pruned_entries = total.saturating_sub(scanned_entries);
        Ok(Spatial4DQueryResult {
            hits,
            total_entries: total,
            scanned_entries,
            pruned_entries,
            bigmin_jumps,
        })
    }

    /// Iterate over all indexed entries in Morton Z-order.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &Spatial4DEntry)> {
        self.entries.iter().map(|(&(code, _), e)| (code, e))
    }

    // ========================================================================
    // 5. Persistent Binary Codec (`S4DX01` + CRC32C)
    // ========================================================================

    /// Encode this 4D index into compact `S4DX01` binary format with trailing CRC32C checksum.
    pub fn encode_bin(&self) -> Result<Vec<u8>> {
        if self.entries.len() > MAX_S4DX_ENTRIES {
            return Err(DbError::PayloadTooLarge(
                "Spatial4DIndex exceeds MAX_S4DX_ENTRIES".into(),
            ));
        }
        let mut buf = Vec::with_capacity(88 + self.entries.len() * 43);
        buf.extend_from_slice(S4DX_MAGIC);
        buf.push(S4DX_VERSION);
        buf.push(u8::from(self.domain.is_geospatial));
        for v in self.domain.min_xyz {
            buf.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        for v in self.domain.max_xyz {
            buf.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        buf.extend_from_slice(&self.domain.min_t_ns.to_le_bytes());
        buf.extend_from_slice(&self.domain.max_t_ns.to_le_bytes());
        buf.extend_from_slice(&(self.entries.len() as u64).to_le_bytes());

        for entry in self.entries.values() {
            buf.extend_from_slice(&entry.record_id.to_le_bytes());
            buf.extend_from_slice(&entry.x.to_bits().to_le_bytes());
            buf.extend_from_slice(&entry.y.to_bits().to_le_bytes());
            buf.extend_from_slice(&entry.z.to_bits().to_le_bytes());
            buf.extend_from_slice(&entry.timestamp_ns.to_le_bytes());
            buf.extend_from_slice(&entry.class_id.to_le_bytes());
            match &entry.bbox {
                Some(b) => {
                    buf.push(1);
                    for v in b.min {
                        buf.extend_from_slice(&v.to_bits().to_le_bytes());
                    }
                    for v in b.max {
                        buf.extend_from_slice(&v.to_bits().to_le_bytes());
                    }
                }
                None => buf.push(0),
            }
        }

        let checksum = crc32c(&buf);
        buf.extend_from_slice(&checksum.to_le_bytes());
        Ok(buf)
    }

    /// Decode and validate a persisted `S4DX01` binary buffer (magic, version, CRC32C, DoS caps).
    pub fn decode_bin(bytes: &[u8]) -> Result<Self> {
        // Header: 6 magic + 1 ver + 1 flags + 64 domain + 8 count + 4 crc = 84 bytes minimum
        if bytes.len() < 84 {
            return Err(DbError::Corruption("S4DX01 buffer too short".into()));
        }
        if &bytes[0..6] != S4DX_MAGIC {
            return Err(DbError::Corruption("invalid S4DX01 magic header".into()));
        }
        let payload_len = bytes.len() - 4;
        let expected_crc = u32::from_le_bytes(bytes[payload_len..].try_into().unwrap());
        let actual_crc = crc32c(&bytes[..payload_len]);
        if expected_crc != actual_crc {
            return Err(DbError::Corruption(format!(
                "S4DX01 CRC32C mismatch: expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
            )));
        }

        let mut pos = 6usize;
        let read_slice = |p: &mut usize, n: usize| -> Result<&[u8]> {
            let end = p
                .checked_add(n)
                .ok_or_else(|| DbError::Corruption("S4DX01 offset overflow".into()))?;
            if end > payload_len {
                return Err(DbError::Corruption("unexpected EOF decoding S4DX01".into()));
            }
            let s = &bytes[*p..end];
            *p = end;
            Ok(s)
        };

        let version = read_slice(&mut pos, 1)?[0];
        if version != S4DX_VERSION {
            return Err(DbError::Corruption(format!(
                "unsupported S4DX01 version {version}"
            )));
        }
        let flags = read_slice(&mut pos, 1)?[0];
        let is_geospatial = (flags & 1) != 0;

        let mut min_xyz = [0.0f64; 3];
        let mut max_xyz = [0.0f64; 3];
        for slot in &mut min_xyz {
            *slot = f64::from_bits(u64::from_le_bytes(
                read_slice(&mut pos, 8)?.try_into().unwrap(),
            ));
        }
        for slot in &mut max_xyz {
            *slot = f64::from_bits(u64::from_le_bytes(
                read_slice(&mut pos, 8)?.try_into().unwrap(),
            ));
        }
        let min_t_ns = i64::from_le_bytes(read_slice(&mut pos, 8)?.try_into().unwrap());
        let max_t_ns = i64::from_le_bytes(read_slice(&mut pos, 8)?.try_into().unwrap());
        let domain = Spatial4DDomain::new(min_xyz, max_xyz, min_t_ns, max_t_ns, is_geospatial)?;

        let entry_count_u64 = u64::from_le_bytes(read_slice(&mut pos, 8)?.try_into().unwrap());
        let entry_count = usize::try_from(entry_count_u64).map_err(|_| {
            DbError::PayloadTooLarge(format!(
                "S4DX01 entry_count {entry_count_u64} overflows usize"
            ))
        })?;
        if entry_count > MAX_S4DX_ENTRIES {
            return Err(DbError::PayloadTooLarge(format!(
                "S4DX01 entry_count {entry_count} exceeds MAX_S4DX_ENTRIES"
            )));
        }

        let mut index = Self::new(domain);
        for _ in 0..entry_count {
            let record_id = u64::from_le_bytes(read_slice(&mut pos, 8)?.try_into().unwrap());
            let x = f64::from_bits(u64::from_le_bytes(
                read_slice(&mut pos, 8)?.try_into().unwrap(),
            ));
            let y = f64::from_bits(u64::from_le_bytes(
                read_slice(&mut pos, 8)?.try_into().unwrap(),
            ));
            let z = f64::from_bits(u64::from_le_bytes(
                read_slice(&mut pos, 8)?.try_into().unwrap(),
            ));
            let timestamp_ns = i64::from_le_bytes(read_slice(&mut pos, 8)?.try_into().unwrap());
            let class_id = u16::from_le_bytes(read_slice(&mut pos, 2)?.try_into().unwrap());
            let has_bbox = read_slice(&mut pos, 1)?[0];
            let bbox = match has_bbox {
                0 => None,
                1 => {
                    let mut bmin = [0.0f64; 3];
                    let mut bmax = [0.0f64; 3];
                    for s in &mut bmin {
                        *s = f64::from_bits(u64::from_le_bytes(
                            read_slice(&mut pos, 8)?.try_into().unwrap(),
                        ));
                    }
                    for s in &mut bmax {
                        *s = f64::from_bits(u64::from_le_bytes(
                            read_slice(&mut pos, 8)?.try_into().unwrap(),
                        ));
                    }
                    Some(BBox3D::new(bmin, bmax)?)
                }
                other => {
                    return Err(DbError::Corruption(format!(
                        "S4DX01 invalid has_bbox tag {other}"
                    )));
                }
            };
            index.insert(Spatial4DEntry {
                record_id,
                x,
                y,
                z,
                timestamp_ns,
                class_id,
                bbox,
            })?;
        }

        if pos != payload_len {
            return Err(DbError::Corruption(format!(
                "S4DX01 has {} unexpected trailing bytes",
                payload_len - pos
            )));
        }

        Ok(index)
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn morton_4d_bijective_roundtrip() {
        let samples = [
            (0u16, 0, 0, 0),
            (u16::MAX, u16::MAX, u16::MAX, u16::MAX),
            (1, 0, 0, 0),
            (0, 1, 0, 0),
            (0, 0, 1, 0),
            (0, 0, 0, 1),
            (0xAAAA, 0x5555, 0xF0F0, 0x0F0F),
            (12345, 54321, 9876, 65432),
        ];
        for (x, y, z, t) in samples {
            let code = encode_morton_4d(x, y, z, t);
            assert_eq!(decode_morton_4d(code), (x, y, z, t));
        }
        // Check exact bit positions for unit vectors
        assert_eq!(encode_morton_4d(1, 0, 0, 0), 1u64 << 0);
        assert_eq!(encode_morton_4d(0, 1, 0, 0), 1u64 << 1);
        assert_eq!(encode_morton_4d(0, 0, 1, 0), 1u64 << 2);
        assert_eq!(encode_morton_4d(0, 0, 0, 1), 1u64 << 3);
        assert_eq!(encode_morton_4d(0, 0, 0, 0x8000), 1u64 << 63);
    }

    #[test]
    fn bigmin_4d_matches_exhaustive_brute_force_on_small_boxes() {
        // Test across multiple 4D hyperboxes in [0..4]^4 (256 points total, exhaustive check)
        let boxes = [
            ((1u16, 1, 0, 1), (2u16, 3, 2, 2)),
            ((0u16, 2, 1, 0), (3u16, 2, 3, 1)),
            ((1u16, 0, 1, 1), (3u16, 3, 1, 3)),
        ];
        for (bmin, bmax) in boxes {
            let mmin = encode_morton_4d(bmin.0, bmin.1, bmin.2, bmin.3);
            let mmax = encode_morton_4d(bmax.0, bmax.1, bmax.2, bmax.3);
            let mut in_box: Vec<u64> = Vec::new();
            for x in bmin.0..=bmax.0 {
                for y in bmin.1..=bmax.1 {
                    for z in bmin.2..=bmax.2 {
                        for t in bmin.3..=bmax.3 {
                            in_box.push(encode_morton_4d(x, y, z, t));
                        }
                    }
                }
            }
            in_box.sort_unstable();

            for code in mmin..=mmax {
                if in_box.binary_search(&code).is_err() {
                    let expected = *in_box.iter().find(|&&c| c > code).unwrap();
                    let actual = bigmin_4d(code, mmin, mmax);
                    assert_eq!(
                        actual, expected,
                        "bigmin_4d mismatch for code={code:#x}, box={bmin:?}..{bmax:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn wgs84_haversine_and_ecef_accuracy() {
        // San Francisco (37.7749, -122.4194) to Palo Alto (37.4419, -122.1430) ≈ 44.4 km
        let d_sf_pa = st_distance_meters(37.7749, -122.4194, 37.4419, -122.1430).unwrap();
        assert!((d_sf_pa - 44_370.0).abs() < 300.0, "SF-PA distance was {d_sf_pa} m");
        assert!(st_dwithin_meters(37.7749, -122.4194, 37.4419, -122.1430, 45_000.0).unwrap());
        assert!(!st_dwithin_meters(37.7749, -122.4194, 37.4419, -122.1430, 40_000.0).unwrap());

        // ECEF roundtrip sub-millimeter accuracy
        let ecef = wgs84_to_ecef(37.4419, -122.1430, 42.5).unwrap();
        let (lat, lon, alt) = ecef_to_wgs84(ecef[0], ecef[1], ecef[2]).unwrap();
        assert!((lat - 37.4419).abs() < 1e-9);
        assert!((lon - (-122.1430)).abs() < 1e-9);
        assert!((alt - 42.5).abs() < 1e-4);

        // Validation rejects NaN / Inf / out-of-range
        assert!(st_distance_meters(f64::NAN, 0.0, 0.0, 0.0).is_err());
        assert!(st_distance_meters(91.0, 0.0, 0.0, 0.0).is_err());
        assert!(st_distance_meters(0.0, -181.0, 0.0, 0.0).is_err());
        assert!(st_dwithin_meters(0.0, 0.0, 0.0, 0.0, -1.0).is_err());
    }

    #[test]
    fn bbox_3d_and_oriented_box_iou_exact() {
        let a = BBox3D::new([0.0, 0.0, 0.0], [2.0, 2.0, 2.0]).unwrap();
        let b = BBox3D::new([1.0, 0.0, 0.0], [3.0, 2.0, 2.0]).unwrap();
        // Overlap volume = 1*2*2 = 4; union = 8 + 8 - 4 = 12; IoU = 1/3
        let iou = st_iou_3d(&a, &b).unwrap();
        assert!((iou - 1.0 / 3.0).abs() < 1e-12);
        assert!(st_bbox_intersects(&a, &b).unwrap());
        assert!(st_within_bbox(1.5, 1.0, 1.0, &a).unwrap());
        assert!(!st_within_bbox(2.5, 1.0, 1.0, &a).unwrap());

        // Oriented 3D box rotated 45° vs 0° (2x2x2 cube):
        // Octagon overlap area of two unit-halfwidth squares rotated 45° is 8*(sqrt(2)-1) ≈ 3.3137085
        let obb1 = OrientedBBox3D::new([0.0, 0.0, 0.0], [2.0, 2.0, 2.0], 0.0).unwrap();
        let obb2 =
            OrientedBBox3D::new([0.0, 0.0, 0.0], [2.0, 2.0, 2.0], std::f64::consts::FRAC_PI_4)
                .unwrap();
        let expected_area = 8.0 * (2.0_f64.sqrt() - 1.0);
        let expected_iou = expected_area / (8.0 - expected_area);
        let actual_iou = obb1.iou_3d(&obb2).unwrap();
        assert!(
            (actual_iou - expected_iou).abs() < 1e-9,
            "oriented IoU {actual_iou} != expected {expected_iou}"
        );
    }

    #[test]
    fn s4dx_binary_roundtrip_and_crc_tamper_detection() {
        let mut idx = Spatial4DIndex::new_geospatial(0, 1_000_000_000).unwrap();
        let bbox = BBox3D::new([-122.42, 37.77, 0.0], [-122.41, 37.78, 5.0]).unwrap();
        idx.insert(
            Spatial4DEntry::geospatial(42, 37.7749, -122.4194, 15.0, 500_000_000, Some(bbox))
                .unwrap(),
        )
        .unwrap();
        let encoded = idx.encode_bin().unwrap();
        let decoded = Spatial4DIndex::decode_bin(&encoded).unwrap();
        assert_eq!(decoded.len(), 1);
        let res = decoded
            .query_radius_time(37.7749, -122.4194, 100.0, 0, 1_000_000_000)
            .unwrap();
        assert_eq!(res.hits.len(), 1);
        assert_eq!(res.hits[0].record_id, 42);
        assert_eq!(res.hits[0].bbox, Some(bbox));

        let mut tampered = encoded.clone();
        tampered[20] ^= 0xFF;
        assert!(Spatial4DIndex::decode_bin(&tampered).is_err());
    }

    #[test]
    fn geospatial_antimeridian_wraparound_exact_recall() {
        let mut idx = Spatial4DIndex::new_geospatial(0, 10_000).unwrap();
        idx.insert(Spatial4DEntry::geospatial(1, 0.0, 179.99, 0.0, 5_000, None).unwrap())
            .unwrap();
        idx.insert(Spatial4DEntry::geospatial(2, 0.0, -179.99, 0.0, 5_000, None).unwrap())
            .unwrap();
        idx.insert(Spatial4DEntry::geospatial(3, 0.0, 0.0, 0.0, 5_000, None).unwrap())
            .unwrap();

        // Distance between (0, 179.99) and (0, -179.99) is ~2.22 km across the ±180° dateline
        let res = idx
            .query_radius_time(0.0, 179.99, 3_000.0, 0, 10_000)
            .unwrap();
        let mut ids: Vec<u64> = res.hits.iter().map(|e| e.record_id).collect();
        ids.sort_unstable();
        assert_eq!(ids, vec![1, 2]);
    }
}
