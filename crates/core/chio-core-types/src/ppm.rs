//! Parts per million: the integer form of a fraction in `[0, 1]`.

use serde::{Deserialize, Serialize};

/// A fraction in `[0, 1]` as integer parts per million: `0..=1_000_000`.
///
/// Signed and hashed bodies carry scores, rates, ratios and thresholds in
/// this form so no float enters canonical bytes. It serializes as a bare
/// integer, and decoding a value above [`Ppm::MAX`] (or any non-integer) is
/// refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct Ppm(u32);

/// A parts-per-million value above [`Ppm::MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PpmOutOfRange(pub u32);

impl core::fmt::Display for PpmOutOfRange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "parts-per-million value {} exceeds 1000000", self.0)
    }
}

impl core::error::Error for PpmOutOfRange {}

impl Ppm {
    /// The largest value, one whole.
    pub const MAX: u32 = 1_000_000;
    /// Zero.
    pub const ZERO: Self = Self(0);
    /// One whole.
    pub const ONE: Self = Self(Self::MAX);

    /// `value` parts per million; refused above [`Ppm::MAX`].
    pub const fn new(value: u32) -> Result<Self, PpmOutOfRange> {
        if value > Self::MAX {
            Err(PpmOutOfRange(value))
        } else {
            Ok(Self(value))
        }
    }

    /// A literal value for a `const` item, so an out-of-range literal fails
    /// the build rather than a run. Use [`Ppm::new`] for any runtime value.
    #[must_use]
    pub const fn from_const(value: u32) -> Self {
        assert!(
            value <= Self::MAX,
            "parts-per-million literal exceeds 1000000"
        );
        Self(value)
    }

    /// The integer parts per million.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The nearest value to a locally computed fraction, clamped to
    /// `[0, 1]`. `None` for NaN or an infinity, so a broken computation
    /// never becomes a score. Needs `std` for rounding.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn from_fraction(value: f64) -> Option<Self> {
        if !value.is_finite() {
            return None;
        }
        let scaled = (value.clamp(0.0, 1.0) * f64::from(Self::MAX)).round();
        // `scaled` is finite and within `0..=MAX` after the clamp.
        #[allow(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let value = scaled as u32;
        Some(Self(value.min(Self::MAX)))
    }

    /// The value as a fraction, for local weighting only. The result never
    /// enters a signed or hashed body.
    #[must_use]
    pub fn fraction(self) -> f64 {
        f64::from(self.0) / f64::from(Self::MAX)
    }

    /// `self * other`, rounded half up.
    #[must_use]
    pub fn scale(self, other: Self) -> Self {
        let product = u64::from(self.0) * u64::from(other.0);
        let max = u64::from(Self::MAX);
        let rounded = (product + max / 2) / max;
        // Both factors are at most MAX, so `rounded <= MAX`.
        Self(u32::try_from(rounded).unwrap_or(Self::MAX))
    }

    /// `self - other`, floored at zero.
    #[must_use]
    pub const fn saturating_sub(self, other: Self) -> Self {
        Self(self.0.saturating_sub(other.0))
    }
}

impl TryFrom<u32> for Ppm {
    type Error = PpmOutOfRange;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Ppm> for u32 {
    fn from(value: Ppm) -> Self {
        value.0
    }
}

impl core::fmt::Display for Ppm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}ppm", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ppm_above_one_million_is_refused() {
        assert_eq!(Ppm::new(1_000_000), Ok(Ppm::ONE));
        assert_eq!(Ppm::new(1_000_001), Err(PpmOutOfRange(1_000_001)));
        assert!(serde_json::from_str::<Ppm>("1000001").is_err());
        assert!(serde_json::from_str::<Ppm>("0.5").is_err());
        assert!(serde_json::from_str::<Ppm>("-1").is_err());
        assert_eq!(
            serde_json::from_str::<Ppm>("500000").ok(),
            Ppm::new(500_000).ok()
        );
    }

    #[test]
    fn ppm_arithmetic_rounds_half_up_and_stays_in_range() {
        assert_eq!(Ppm::ONE.scale(Ppm(250_000)), Ppm(250_000));
        assert_eq!(Ppm(1).scale(Ppm(500_000)), Ppm(1));
        assert_eq!(Ppm(1).scale(Ppm(499_999)), Ppm(0));
        assert_eq!(Ppm(100).saturating_sub(Ppm(200)), Ppm::ZERO);
        assert_eq!(Ppm::from_fraction(0.333_333_5), Some(Ppm(333_334)));
        assert_eq!(Ppm::from_fraction(-1.0), Some(Ppm::ZERO));
        assert_eq!(Ppm::from_fraction(2.0), Some(Ppm::ONE));
        assert_eq!(Ppm::from_fraction(f64::NAN), None);
    }
}
