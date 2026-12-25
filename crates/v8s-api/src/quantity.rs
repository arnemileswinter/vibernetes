//! `resource.Quantity`: a fixed-point number with an SI or binary suffix.
//!
//! A value is an `i64` with a decimal scale while it fits and an arbitrary-precision decimal
//! once it does not, and the two forms round, compare and print exactly as upstream's do. A
//! parsed quantity that was already in an accepted spelling prints back as it was written.

mod big;
#[cfg(test)]
mod tests;

use core::cmp::Ordering;
use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use big::Big;

/// How a quantity prints its suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// `12e6`
    DecimalExponent,
    /// `12Mi`
    BinarySI,
    /// `12M`
    DecimalSI,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QuantityError {
    #[error(
        "quantities must match the regular expression '^([+-]?[0-9.]+)([eEinumkKMGTP]*[-+]?[0-9]*)$'"
    )]
    FormatWrong,
    #[error("unable to parse numeric part of quantity")]
    Numeric,
    #[error("unable to parse quantity's suffix")]
    Suffix,
}

pub const NANO: i32 = -9;
pub const MICRO: i32 = -6;
pub const MILLI: i32 = -3;
pub const KILO: i32 = 3;
pub const MEGA: i32 = 6;
pub const GIGA: i32 = 9;
pub const TERA: i32 = 12;
pub const PETA: i32 = 15;
pub const EXA: i32 = 18;

#[derive(Debug, Clone)]
pub struct Quantity {
    amount: Amount,
    format: Format,
    /// The text this was parsed from, kept only where it is not the canonical form.
    text: Option<Box<str>>,
}

impl Default for Quantity {
    fn default() -> Self {
        Self::new(0, Format::DecimalSI)
    }
}

impl Quantity {
    #[must_use]
    pub const fn new(value: i64, format: Format) -> Self {
        Self {
            amount: Amount::Int(Int { value, scale: 0 }),
            format,
            text: None,
        }
    }

    #[must_use]
    pub const fn new_milli(value: i64, format: Format) -> Self {
        Self {
            amount: Amount::Int(Int {
                value,
                scale: MILLI,
            }),
            format,
            text: None,
        }
    }

    /// `value · 10^scale` in decimal SI format.
    #[must_use]
    pub const fn new_scaled(value: i64, scale: i32) -> Self {
        Self {
            amount: Amount::Int(Int { value, scale }),
            format: Format::DecimalSI,
            text: None,
        }
    }

    #[must_use]
    pub const fn format(&self) -> Format {
        self.format
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.sign() == 0
    }

    /// -1, 0 or 1.
    #[must_use]
    pub fn sign(&self) -> i32 {
        match &self.amount {
            Amount::Int(i) => i.value.signum() as i32,
            Amount::Dec(d) => d.unscaled.sign(),
        }
    }

    /// The value rounded away from zero to an integer, saturating at the `i64` range.
    #[must_use]
    pub fn value(&self) -> i64 {
        self.scaled_value(0)
    }

    /// The value in thousandths, rounded away from zero, saturating at the `i64` range.
    #[must_use]
    pub fn milli_value(&self) -> i64 {
        self.scaled_value(MILLI)
    }

    /// The value in units of `10^scale`, rounded away from zero, saturating at the `i64` range.
    #[must_use]
    pub fn scaled_value(&self, scale: i32) -> i64 {
        match &self.amount {
            Amount::Int(i) => i.as_scaled_i64(scale).0,
            Amount::Dec(d) => d.scaled_value(scale).0,
        }
    }

    /// Bytes the digits of the value take: more than a few only after arithmetic on values
    /// of very different scale.
    #[must_use]
    pub fn digit_bytes(&self) -> usize {
        match &self.amount {
            Amount::Int(_) => size_of::<i64>(),
            Amount::Dec(d) => usize::try_from(d.unscaled.bit_len() / 8).unwrap_or(usize::MAX),
        }
    }

    #[must_use]
    pub fn as_approximate_f64(&self) -> f64 {
        let (base, exponent) = match &self.amount {
            #[expect(clippy::cast_precision_loss, reason = "approximate by contract")]
            Amount::Int(i) => (i.value as f64, i64::from(i.scale)),
            Amount::Dec(d) => (d.unscaled.to_f64(), d.exp),
        };
        if base == 0.0 || exponent == 0 {
            return base;
        }
        // Parsing yields the correctly rounded power of ten, which `powi` does not promise.
        base * format!("1e{exponent}").parse::<f64>().unwrap_or(f64::NAN)
    }

    /// Rounds away from zero to a multiple of `10^scale`. Returns false if that changed the
    /// value.
    pub fn round_up(&mut self, scale: i32) -> bool {
        if self.widened_scale() >= i64::from(scale) {
            return true;
        }
        self.text = None;
        let (amount, exact) = self.as_scale(scale);
        self.amount = amount;
        exact
    }

    /// Adds `y`. A zero receiver takes `y`'s format.
    pub fn add(&mut self, y: &Self) {
        self.text = None;
        if self.is_zero() {
            self.format = y.format;
        }
        if let (Amount::Int(a), Amount::Int(b)) = (&mut self.amount, &y.amount)
            && a.add(*b)
        {
            return;
        }
        self.amount = Amount::Dec(Box::new(add_dec(&self.dec(), &y.dec(), false)));
    }

    /// Subtracts `y`. A zero receiver takes `y`'s format.
    pub fn sub(&mut self, y: &Self) {
        self.text = None;
        if self.is_zero() {
            self.format = y.format;
        }
        if let (Amount::Int(a), Amount::Int(b)) = (&mut self.amount, &y.amount) {
            if a.value == 0 && b.value == i64::MIN {
                *a = *b;
                self.neg();
                return;
            }
            if a.sub(*b) {
                return;
            }
        }
        self.amount = Amount::Dec(Box::new(add_dec(&self.dec(), &y.dec(), true)));
    }

    /// Multiplies by `y`, exactly. The format stays.
    pub fn mul(&mut self, y: &Self) {
        self.text = None;
        let (a, b) = (self.dec(), y.dec());
        self.amount = Amount::Dec(Box::new(Dec {
            unscaled: a.unscaled.mul(&b.unscaled),
            exp: a.exp + b.exp,
        }));
    }

    pub fn neg(&mut self) {
        self.text = None;
        match &mut self.amount {
            Amount::Int(i) if i.value != i64::MIN || i.scale == i32::MIN => {
                i.value = i.value.wrapping_neg();
            }
            Amount::Int(i) => {
                let mut d = i.as_dec();
                d.unscaled.negate();
                self.amount = Amount::Dec(Box::new(d));
            }
            Amount::Dec(d) => d.unscaled.negate(),
        }
    }

    #[must_use]
    pub fn cmp_i64(&self, y: i64) -> Ordering {
        match &self.amount {
            Amount::Int(i) => i.cmp(Int { value: y, scale: 0 }),
            Amount::Dec(d) => cmp_dec(d, &Dec::from_i64(y)),
        }
    }

    fn dec(&self) -> Dec {
        match &self.amount {
            Amount::Int(i) => i.as_dec(),
            Amount::Dec(d) => (**d).clone(),
        }
    }

    fn widened_scale(&self) -> i64 {
        match &self.amount {
            Amount::Int(i) => i64::from(i.scale),
            Amount::Dec(d) => d.exp,
        }
    }

    fn as_scale(&self, scale: i32) -> (Amount, bool) {
        match &self.amount {
            Amount::Int(i) => {
                let (i, exact) = i.as_scale(scale);
                (Amount::Int(i), exact)
            }
            Amount::Dec(d) => {
                let (d, exact) = d.as_scale(scale);
                (Amount::Dec(Box::new(d)), exact)
            }
        }
    }

    fn canonical(&self) -> String {
        if self.is_zero() {
            return "0".into();
        }
        let mut format = self.format;
        let mut rounded = None;
        if format == Format::BinarySI {
            if self.cmp_i64(-1024) == Ordering::Greater && self.cmp_i64(1024) == Ordering::Less {
                format = Format::DecimalSI;
            } else if self.widened_scale() >= BINARY_EXPONENT_NOTATION_SCALE {
                format = Format::DecimalExponent;
            } else {
                let (amount, exact) = self.as_scale(0);
                if exact {
                    rounded = Some(amount);
                } else {
                    format = Format::DecimalSI;
                }
            }
        }
        let decimal = |amount: &Amount, format: Format| {
            let (mut number, exponent) = match amount {
                Amount::Int(i) => i.canonical(),
                Amount::Dec(d) => d.canonical(),
            };
            match decimal_si_suffix(exponent).filter(|_| format == Format::DecimalSI) {
                Some(suffix) => number.push_str(suffix),
                None if exponent != 0 => {
                    number.push('e');
                    number.push_str(&exponent.to_string());
                }
                None => {}
            }
            number
        };
        let Some(rounded) = rounded else {
            return decimal(&self.amount, format);
        };
        let (mut number, exponent) = match &rounded {
            Amount::Int(i) => i.canonical_base1024(),
            Amount::Dec(d) => d.canonical_base1024(),
        };
        match exponent {
            0 => number,
            1..=6 => {
                number.push_str(["Ki", "Mi", "Gi", "Ti", "Pi", "Ei"][exponent as usize - 1]);
                number
            }
            _ => decimal(&rounded, Format::DecimalExponent),
        }
    }
}

impl FromStr for Quantity {
    type Err = QuantityError;

    fn from_str(s: &str) -> Result<Self, QuantityError> {
        if s.is_empty() {
            return Err(QuantityError::FormatWrong);
        }
        let Split {
            positive,
            num,
            denom,
            suffix,
            defaulted_num,
        } = split(s)?;
        let (base, parsed_exponent, mut format) =
            interpret_suffix(suffix).ok_or(QuantityError::Suffix)?;
        // Upstream reads the exponent once truncated to 32 bits and once clamped; the
        // truncated one decides whether a decimal of that scale exists and scales a zero.
        #[expect(clippy::cast_possible_truncation, reason = "upstream truncates here")]
        let truncated_exponent = parsed_exponent as i32;
        let is_zero = num == "0" && denom.bytes().all(|b| b == b'0');
        let exponent = if is_zero {
            i64::from(truncated_exponent)
        } else {
            parsed_exponent.clamp(i64::from(i32::MIN), 2 * i64::from(i32::MAX))
        };
        let digits = i64::try_from(num.len() + denom.len()).unwrap_or(i64::MAX);
        let denom_len = i64::try_from(denom.len()).unwrap_or(i64::MAX);

        let (precision, scale, mantissa) = if base == 2 {
            if exponent >= 0 && denom.is_empty() {
                (15 - digits - exponent * 3 / 10 - 1, 0, 1i64 << exponent)
            } else {
                (-1, 0, 1)
            }
        } else {
            (
                i64::from(INT64_DIGITS) - digits,
                narrow(exponent.saturating_sub(denom_len)).0,
                1,
            )
        };
        let must_recanonicalize = base == 10 && precision <= 0;

        if precision >= 0 && scale >= NANO {
            if truncated_exponent == i32::MIN && denom.is_empty() {
                return Err(QuantityError::Suffix);
            }
            let shifted = [num, denom].concat();
            let magnitude = shifted.parse::<u64>().ok();
            // i64::MIN has no positive counterpart to negate, so it is matched as a whole.
            let value = magnitude.and_then(|m| match i64::try_from(m) {
                Ok(v) => Some((v, positive)),
                Err(_) => (!positive && m == i64::MIN.unsigned_abs()).then_some((i64::MIN, true)),
            });
            if let Some((value, positive_or_signed)) = value
                && let Some(product) = value
                    .checked_mul(mantissa)
                    .filter(|_| value != i64::MIN || mantissa == 1)
            {
                let result = if positive_or_signed {
                    product
                } else {
                    -product
                };
                let spelled_canonically = !must_recanonicalize
                    && if base == 2 {
                        exponent % 10 == 0 && value & 0x07 != 0
                    } else {
                        scale % 3 == 0 && !shifted.ends_with("000") && !shifted.starts_with('0')
                    };
                let mut q = Self {
                    amount: Amount::Int(Int {
                        value: result,
                        scale,
                    }),
                    format,
                    text: None,
                };
                if spelled_canonically && q.canonical() != s {
                    q.text = Some(s.into());
                }
                return Ok(q);
            }
        }

        if denom.is_empty() && defaulted_num {
            return Err(QuantityError::Numeric);
        }
        let max_digits = if base == 2 {
            MAX_BINARY_DIGITS
        } else {
            MAX_DECIMAL_DIGITS
        };
        let mut amount =
            dec_from_digits(positive, num, denom, max_digits).ok_or(QuantityError::Numeric)?;

        if base == 10 {
            if truncated_exponent == i32::MIN
                && !is_zero
                && (denom.is_empty() || precision < 0 || amount.unscaled.to_i64().is_none())
            {
                return Err(QuantityError::Suffix);
            }
            let (effective, _) = narrow(amount.exp.saturating_add(exponent));
            if effective == i32::MIN {
                // Below every representable scale: round at nano as seen before the exponent
                // applies, then call the result nano.
                let (before_exponent, _) = narrow(i64::from(NANO).saturating_sub(exponent));
                amount = amount.as_scale(before_exponent).0;
                amount.exp = i64::from(NANO);
            } else {
                amount.exp = i64::from(effective);
            }
        } else {
            amount.unscaled.shl(exponent.unsigned_abs() as u32);
        }

        let negative = amount.unscaled.sign() < 0;
        if negative {
            amount.unscaled.negate();
        }
        if !amount.unscaled.is_zero() {
            amount = amount.as_scale(NANO).0;
        }
        if format == Format::BinarySI {
            if cmp_dec(&amount, &Dec::from_i64(i64::MAX)) == Ordering::Greater {
                amount = Dec::from_i64(i64::MAX);
            }
            if !amount.unscaled.is_zero() && cmp_dec(&amount, &Dec::from_i64(1)) == Ordering::Less {
                format = Format::DecimalSI;
            }
        }
        if negative {
            amount.unscaled.negate();
        }
        Ok(Self {
            amount: Amount::Dec(Box::new(amount)),
            format,
            text: None,
        })
    }
}

impl fmt::Display for Quantity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.text {
            Some(text) => f.write_str(text),
            None => f.write_str(&self.canonical()),
        }
    }
}

impl Ord for Quantity {
    fn cmp(&self, other: &Self) -> Ordering {
        match (&self.amount, &other.amount) {
            (Amount::Int(a), Amount::Int(b)) => a.cmp(*b),
            _ => cmp_dec(&self.dec(), &other.dec()),
        }
    }
}

impl PartialOrd for Quantity {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Numeric equality: `1` equals `1000m` whatever the formats.
impl PartialEq for Quantity {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Quantity {}

impl Serialize for Quantity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Quantity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl de::Visitor<'_> for Visitor {
            type Value = Quantity;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a quantity as a string or number")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Quantity, E> {
                v.trim().parse().map_err(E::custom)
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Quantity, E> {
                self.visit_str(&v.to_string())
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Quantity, E> {
                self.visit_str(&v.to_string())
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Quantity, E> {
                self.visit_str(&v.to_string())
            }

            fn visit_unit<E: de::Error>(self) -> Result<Quantity, E> {
                Ok(Quantity::default())
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// Decimal digits an `i64` is sure to hold, and the power of ten that overflows it.
const INT64_DIGITS: i32 = 19;
/// Two decimals further apart than this are added after rounding the smaller one.
const MAX_SCALE_GAP: i64 = 29;
const MAX_DECIMAL_DIGITS: usize = 29;
const MAX_BINARY_DIGITS: usize = 70;
/// A binary quantity at or above this scale prints in exponent notation.
const BINARY_EXPONENT_NOTATION_SCALE: i64 = 70;

fn narrow(scale: i64) -> (i32, bool) {
    match i32::try_from(scale) {
        Ok(s) => (s, true),
        Err(_) if scale < 0 => (i32::MIN, false),
        Err(_) => (i32::MAX, false),
    }
}

fn saturated(negative: bool) -> i64 {
    if negative { i64::MIN } else { i64::MAX }
}

/// `base · 10^scale`, saturating; the flag is false on overflow.
fn scale_up(base: i64, scale: i32) -> (i64, bool) {
    let mut result = base;
    if base != 0 {
        for _ in 0..scale {
            match result.checked_mul(10) {
                Some(r) => result = r,
                None => return (saturated(base < 0), false),
            }
        }
    }
    (result, true)
}

/// `base / 10^scale` rounded away from zero; the flag is false if anything was rounded.
fn scale_down(base: i64, scale: i32) -> (i64, bool) {
    let mut value = base;
    let mut fraction = false;
    for _ in 0..scale {
        fraction |= value % 10 != 0;
        value /= 10;
        if value == 0 {
            return if fraction {
                (base.signum(), false)
            } else {
                (0, true)
            };
        }
    }
    if fraction {
        value += base.signum();
    }
    (value, !fraction)
}

fn remove_factors(value: i64, base: i64) -> (i64, i32) {
    let negative = value < 0;
    let mut result = if negative {
        value.wrapping_neg()
    } else {
        value
    };
    let mut times = 0;
    while result >= base && result % base == 0 {
        times += 1;
        result /= base;
    }
    (
        if negative {
            result.wrapping_neg()
        } else {
            result
        },
        times,
    )
}

/// The largest multiple of three not above `e`.
fn floor_to_si_exponent(e: i64) -> (i32, bool) {
    narrow(e - e.rem_euclid(3))
}

/// Bounds `lo <= log10(|v|) < hi` for a non-zero value of `bit_len` bits at `scale`.
fn decimal_exponent_bounds(bit_len: i64, scale: i64) -> (i64, i64) {
    (bit_len / 4 + scale, bit_len / 3 + 1 + scale)
}

#[derive(Debug, Clone, Copy)]
struct Int {
    value: i64,
    scale: i32,
}

impl Int {
    fn as_dec(self) -> Dec {
        // The most negative scale has no decimal counterpart; upstream pins it one above.
        let exp = if self.scale == i32::MIN {
            -i64::from(i32::MAX)
        } else {
            i64::from(self.scale)
        };
        Dec {
            unscaled: Big::from_i64(self.value),
            exp,
        }
    }

    fn as_scaled_i64(self, scale: i32) -> (i64, bool) {
        if self.value == 0 {
            return (0, true);
        }
        let delta = i64::from(self.scale) - i64::from(scale);
        if delta < 0 {
            let (down, fits) = narrow(-delta);
            if !fits || down >= INT64_DIGITS {
                return (self.value.signum(), true);
            }
            return (scale_down(self.value, down).0, true);
        }
        let (up, fits) = narrow(delta);
        if !fits || up >= INT64_DIGITS {
            return (saturated(self.value < 0), false);
        }
        scale_up(self.value, up)
    }

    fn cmp(mut self, mut other: Self) -> Ordering {
        if self.scale != other.scale {
            let (hi, lo, flip) = if self.scale > other.scale {
                (&mut self, &mut other, false)
            } else {
                (&mut other, &mut self, true)
            };
            let diff = i64::from(hi.scale) - i64::from(lo.scale);
            if diff >= 18 {
                return cmp_dec(&self.as_dec(), &other.as_dec());
            }
            let divisor = 10i64.pow(diff as u32);
            let (quotient, remainder) = (lo.value / divisor, lo.value % divisor);
            if quotient == hi.value {
                // hi equals lo with its fraction cut off, so the fraction's sign decides.
                let ord = 0.cmp(&remainder);
                return if flip { ord.reverse() } else { ord };
            }
            lo.value = quotient;
        }
        self.value.cmp(&other.value)
    }

    /// False, leaving `self` untouched, if the sum does not fit.
    fn add(&mut self, b: Self) -> bool {
        if b.value == 0 {
            return true;
        }
        if self.value == 0 {
            *self = b;
            return true;
        }
        let (a_value, b_value, scale) = match self.scale.cmp(&b.scale) {
            Ordering::Equal => (self.value, b.value, self.scale),
            Ordering::Greater => {
                let (up, fits) = narrow(i64::from(self.scale) - i64::from(b.scale));
                let (scaled, ok) = scale_up(self.value, up);
                if !fits || !ok {
                    return false;
                }
                (scaled, b.value, b.scale)
            }
            Ordering::Less => {
                let (up, fits) = narrow(i64::from(b.scale) - i64::from(self.scale));
                let (scaled, ok) = scale_up(b.value, up);
                if !fits || !ok {
                    return false;
                }
                (self.value, scaled, self.scale)
            }
        };
        let Some(sum) = a_value.checked_add(b_value) else {
            return false;
        };
        *self = Self { value: sum, scale };
        true
    }

    fn sub(&mut self, b: Self) -> bool {
        if b.value == i64::MIN && self.scale != i32::MIN && b.scale != i32::MIN {
            return false;
        }
        self.add(Self {
            value: b.value.wrapping_neg(),
            scale: b.scale,
        })
    }

    fn as_scale(self, scale: i32) -> (Self, bool) {
        if self.scale >= scale {
            return (self, true);
        }
        let (down, _) = narrow(i64::from(scale) - i64::from(self.scale));
        let (value, exact) = scale_down(self.value, down);
        (Self { value, scale }, exact)
    }

    /// Digits and a decimal exponent that is a multiple of three where one fits.
    fn canonical(self) -> (String, i32) {
        let (mut amount, times) = remove_factors(self.value, 10);
        let e = i64::from(self.scale) + i64::from(times);
        let (mut c, fits) = floor_to_si_exponent(e);
        if fits {
            let widened = match e.rem_euclid(3) {
                0 => Some(amount),
                1 => amount.checked_mul(10),
                _ => amount.checked_mul(100),
            };
            match widened {
                Some(w) => amount = w,
                None => return self.as_dec().canonical(),
            }
        } else if e > 0 {
            return self.as_dec().canonical();
        } else {
            c = narrow(e).0;
        }
        (amount.to_string(), c)
    }

    /// Digits and a power of 1024.
    fn canonical_base1024(self) -> (String, i32) {
        let (value, ok) = self.as_scaled_i64(0);
        if !ok {
            return self.as_dec().canonical_base1024();
        }
        let (amount, times) = remove_factors(value, 1024);
        (amount.to_string(), times)
    }
}

/// `unscaled · 10^exp`.
#[derive(Debug, Clone)]
struct Dec {
    unscaled: Big,
    exp: i64,
}

impl Dec {
    fn from_i64(value: i64) -> Self {
        Self {
            unscaled: Big::from_i64(value),
            exp: 0,
        }
    }

    /// Rounds away from zero to `scale` if that is coarser; the flag is false if it rounded.
    fn as_scale(&self, scale: i32) -> (Self, bool) {
        let new = i64::from(scale);
        if scale == i32::MIN || self.exp >= new {
            return (self.clone(), true);
        }
        let sign = self.unscaled.sign();
        if sign == 0 {
            return (
                Self {
                    unscaled: Big::from_i64(0),
                    exp: new,
                },
                true,
            );
        }
        let (_, hi) = decimal_exponent_bounds(self.unscaled.bit_len(), self.exp);
        if hi <= new {
            return (
                Self {
                    unscaled: Big::from_i64(i64::from(sign)),
                    exp: new,
                },
                false,
            );
        }
        let mut unscaled = self.unscaled.clone();
        let exact = unscaled.div_pow10_away((new - self.exp).unsigned_abs());
        (Self { unscaled, exp: new }, exact)
    }

    fn scaled_value(&self, scale: i32) -> (i64, bool) {
        let saturate = |v: &Big| {
            v.to_i64()
                .map_or((saturated(v.sign() < 0), false), |v| (v, true))
        };
        let dif = i64::from(scale) - self.exp;
        if dif == 0 {
            return saturate(&self.unscaled);
        }
        let sign = self.unscaled.sign();
        if dif < 0 {
            if sign == 0 {
                return (0, true);
            }
            let (up, fits) = narrow(-dif);
            return match self.unscaled.to_i64() {
                Some(v) if fits && up < INT64_DIGITS => scale_up(v, up),
                _ => (saturated(sign < 0), false),
            };
        }
        if let Some(v) = self.unscaled.to_i64()
            && dif < i64::from(INT64_DIGITS)
        {
            let divisor = 10i64.pow(dif as u32);
            let round = if v % divisor == 0 { 0 } else { v.signum() };
            return (v / divisor + round, true);
        }
        if dif >= self.unscaled.bit_len() {
            return (i64::from(sign), true);
        }
        let mut quotient = self.unscaled.clone();
        quotient.div_pow10_away(dif.unsigned_abs());
        saturate(&quotient)
    }

    fn canonical(&self) -> (String, i32) {
        let mut amount = self.unscaled.clone();
        let times = amount.remove_factors(10);
        let e = self.exp + i64::from(times);
        let (mut c, fits) = floor_to_si_exponent(e);
        if !fits {
            // The largest multiple of three an i32 holds, or the exponent itself.
            c = if e > 0 { i32::MAX - 1 } else { narrow(e).0 };
        }
        if e > i64::from(c) {
            amount.mul_pow10((e - i64::from(c)).unsigned_abs());
        }
        (amount.to_string(), c)
    }

    /// The caller keeps `exp` below [`BINARY_EXPONENT_NOTATION_SCALE`].
    fn canonical_base1024(&self) -> (String, i32) {
        let mut amount = self.unscaled.clone();
        if self.exp >= 0 {
            amount.mul_pow10(self.exp.unsigned_abs());
        } else {
            amount.div_pow10_away(self.exp.unsigned_abs());
        }
        let times = amount.remove_factors(1024);
        (amount.to_string(), times)
    }
}

fn cmp_dec(x: &Dec, y: &Dec) -> Ordering {
    let (x_sign, y_sign) = (x.unscaled.sign(), y.unscaled.sign());
    if x_sign != y_sign || x_sign == 0 {
        return x_sign.cmp(&y_sign);
    }
    // Magnitudes far apart are decided without rescaling, which would need 10^gap.
    let (x_lo, x_hi) = decimal_exponent_bounds(x.unscaled.bit_len(), x.exp);
    let (y_lo, y_hi) = decimal_exponent_bounds(y.unscaled.bit_len(), y.exp);
    if x_lo > y_hi {
        return x_sign.cmp(&0);
    }
    if x_hi < y_lo {
        return 0.cmp(&x_sign);
    }
    let (a, b) = aligned(x, y);
    a.cmp(&b)
}

/// Both mantissas at the smaller of the two exponents.
fn aligned(x: &Dec, y: &Dec) -> (Big, Big) {
    let (mut a, mut b) = (x.unscaled.clone(), y.unscaled.clone());
    if x.exp > y.exp {
        a.mul_pow10((x.exp - y.exp).unsigned_abs());
    } else {
        b.mul_pow10((y.exp - x.exp).unsigned_abs());
    }
    (a, b)
}

fn add_dec(x: &Dec, y: &Dec, subtract: bool) -> Dec {
    let negated = |d: &Dec| {
        let mut d = d.clone();
        if subtract {
            d.unscaled.negate();
        }
        d
    };
    if y.unscaled.is_zero() {
        return x.clone();
    }
    if x.unscaled.is_zero() {
        return negated(y);
    }
    let (x, y) = if x.exp - y.exp > MAX_SCALE_GAP {
        (x.clone(), y.as_scale(narrow(x.exp - MAX_SCALE_GAP).0).0)
    } else if y.exp - x.exp > MAX_SCALE_GAP {
        (x.as_scale(narrow(y.exp - MAX_SCALE_GAP).0).0, y.clone())
    } else {
        (x.clone(), y.clone())
    };
    let (a, b) = aligned(&x, &y);
    Dec {
        unscaled: if subtract { a.sub(&b) } else { a.add(&b) },
        exp: x.exp.min(y.exp),
    }
}

#[derive(Debug, Clone)]
enum Amount {
    Int(Int),
    Dec(Box<Dec>),
}

fn decimal_si_suffix(exponent: i32) -> Option<&'static str> {
    Some(match exponent {
        -9 => "n",
        -6 => "u",
        -3 => "m",
        0 => "",
        3 => "k",
        6 => "M",
        9 => "G",
        12 => "T",
        15 => "P",
        18 => "E",
        _ => return None,
    })
}

/// Base, exponent and format a suffix stands for.
fn interpret_suffix(suffix: &str) -> Option<(u8, i64, Format)> {
    let decimal = |e| Some((10, e, Format::DecimalSI));
    let binary = |e| Some((2, e, Format::BinarySI));
    match suffix {
        "" => decimal(0),
        "n" => decimal(-9),
        "u" => decimal(-6),
        "m" => decimal(-3),
        "k" => decimal(3),
        "M" => decimal(6),
        "G" => decimal(9),
        "T" => decimal(12),
        "P" => decimal(15),
        "E" => decimal(18),
        "Ki" => binary(10),
        "Mi" => binary(20),
        "Gi" => binary(30),
        "Ti" => binary(40),
        "Pi" => binary(50),
        "Ei" => binary(60),
        _ => {
            let digits = suffix.strip_prefix(['e', 'E']).filter(|d| !d.is_empty())?;
            Some((10, digits.parse().ok()?, Format::DecimalExponent))
        }
    }
}

struct Split<'a> {
    positive: bool,
    num: &'a str,
    denom: &'a str,
    suffix: &'a str,
    /// No digit stood before the decimal point or suffix.
    defaulted_num: bool,
}

fn split(s: &str) -> Result<Split<'_>, QuantityError> {
    let bytes = s.as_bytes();
    let run = |from: usize, pred: fn(&u8) -> bool| {
        from + bytes[from..].iter().take_while(|b| pred(b)).count()
    };
    let (positive, start) = match bytes.first() {
        Some(b'-') => (false, 1),
        Some(b'+') => (true, 1),
        _ => (true, 0),
    };
    let int_start = run(start, |b| *b == b'0');
    let saw_zeros = int_start > start;
    let int_end = run(int_start, u8::is_ascii_digit);
    let mut out = Split {
        positive,
        num: &s[int_start..int_end],
        denom: "",
        suffix: "",
        defaulted_num: false,
    };
    if out.num.is_empty() {
        out.num = "0";
        out.defaulted_num = !saw_zeros;
    }
    let mut pos = int_end;
    if bytes.get(pos) == Some(&b'.') {
        let end = run(pos + 1, u8::is_ascii_digit);
        out.denom = &s[pos + 1..end];
        pos = end;
    }
    let suffix_start = pos;
    pos = run(pos, |b| b"eEinumkKMGTP".contains(b));
    if pos < bytes.len() {
        if matches!(bytes[pos], b'-' | b'+') {
            pos += 1;
        }
        pos = run(pos, u8::is_ascii_digit);
        if pos < bytes.len() {
            return Err(QuantityError::FormatWrong);
        }
    }
    out.suffix = &s[suffix_start..];
    Ok(out)
}

/// The decimal `±num.denom`, cut to `max_digits` significant digits rounding away from zero.
fn dec_from_digits(positive: bool, num: &str, denom: &str, max_digits: usize) -> Option<Dec> {
    let all = [num, denom].concat();
    let significant = all.trim_start_matches('0');
    let mut exp = -i64::try_from(denom.len()).ok()?;
    let (kept, dropped) = significant.split_at(significant.len().min(max_digits));
    exp += i64::try_from(dropped.len()).ok()?;
    let mut unscaled = Big::from_digits(kept);
    if !dropped.trim_start_matches('0').is_empty() {
        unscaled.add_small(1);
    }
    if !positive {
        unscaled.negate();
    }
    let (scale, fits) = narrow(exp);
    (fits && scale != i32::MIN).then_some(Dec { unscaled, exp })
}
