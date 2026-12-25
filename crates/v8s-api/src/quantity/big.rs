//! The few arbitrary-precision integer operations quantities need once a value leaves `i64`.

use core::cmp::Ordering;
use core::fmt;

/// Sign and magnitude; limbs are little-endian without high zero limbs, zero is never negative.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Big {
    neg: bool,
    mag: Vec<u32>,
}

const CHUNK: u32 = 1_000_000_000;
const CHUNK_DIGITS: u64 = 9;

impl Big {
    pub(super) fn from_i64(v: i64) -> Self {
        let abs = v.unsigned_abs();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "splitting into 32-bit limbs"
        )]
        let mut out = Self {
            neg: v < 0,
            mag: vec![abs as u32, (abs >> 32) as u32],
        };
        out.normalize();
        out
    }

    /// `digits` must be ASCII decimal digits; the result is not negative.
    pub(super) fn from_digits(digits: &str) -> Self {
        let mut out = Self {
            neg: false,
            mag: Vec::new(),
        };
        for chunk in digits.as_bytes().chunks(CHUNK_DIGITS as usize) {
            let mut value = 0;
            let mut scale = 1;
            for b in chunk {
                value = value * 10 + u32::from(b - b'0');
                scale *= 10;
            }
            out.mul_small(scale);
            out.add_small(value);
        }
        out
    }

    fn normalize(&mut self) {
        while self.mag.last() == Some(&0) {
            self.mag.pop();
        }
        if self.mag.is_empty() {
            self.neg = false;
        }
    }

    pub(super) fn is_zero(&self) -> bool {
        self.mag.is_empty()
    }

    pub(super) fn sign(&self) -> i32 {
        match (self.is_zero(), self.neg) {
            (true, _) => 0,
            (false, true) => -1,
            (false, false) => 1,
        }
    }

    pub(super) fn bit_len(&self) -> i64 {
        self.mag.last().map_or(0, |top| {
            self.mag.len() as i64 * 32 - i64::from(top.leading_zeros())
        })
    }

    pub(super) fn negate(&mut self) {
        self.neg = !self.neg && !self.is_zero();
    }

    pub(super) fn mul_small(&mut self, m: u32) {
        let mut carry = 0u64;
        for limb in &mut self.mag {
            let v = u64::from(*limb) * u64::from(m) + carry;
            #[expect(clippy::cast_possible_truncation, reason = "low limb of the product")]
            {
                *limb = v as u32;
            }
            carry = v >> 32;
        }
        if carry > 0 {
            #[expect(clippy::cast_possible_truncation, reason = "carry is below 2^32")]
            self.mag.push(carry as u32);
        }
        self.normalize();
    }

    /// Adds to the magnitude.
    pub(super) fn add_small(&mut self, a: u32) {
        let mut carry = a;
        for limb in &mut self.mag {
            let (v, overflow) = limb.overflowing_add(carry);
            *limb = v;
            carry = u32::from(overflow);
            if carry == 0 {
                return;
            }
        }
        if carry > 0 {
            self.mag.push(carry);
        }
    }

    pub(super) fn mul_pow10(&mut self, mut n: u64) {
        while n >= CHUNK_DIGITS && !self.is_zero() {
            self.mul_small(CHUNK);
            n -= CHUNK_DIGITS;
        }
        if !self.is_zero() {
            self.mul_small(10u32.pow(n as u32));
        }
    }

    pub(super) fn shl(&mut self, mut bits: u32) {
        while bits > 0 {
            let step = bits.min(31);
            self.mul_small(1 << step);
            bits -= step;
        }
    }

    /// Divides the magnitude, truncating; returns the remainder.
    pub(super) fn div_small(&mut self, d: u32) -> u32 {
        let mut rem = 0u64;
        for limb in self.mag.iter_mut().rev() {
            let v = (rem << 32) | u64::from(*limb);
            #[expect(
                clippy::cast_possible_truncation,
                reason = "quotient of a value below d·2^32"
            )]
            {
                *limb = (v / u64::from(d)) as u32;
            }
            rem = v % u64::from(d);
        }
        self.normalize();
        #[expect(clippy::cast_possible_truncation, reason = "remainder is below d")]
        {
            rem as u32
        }
    }

    /// Divides by 10^n truncating toward zero; returns whether the division was exact.
    pub(super) fn div_pow10(&mut self, mut n: u64) -> bool {
        let mut exact = true;
        while n > 0 && !self.is_zero() {
            let step = n.min(CHUNK_DIGITS);
            exact &= self.div_small(10u32.pow(step as u32)) == 0;
            n -= step;
        }
        exact
    }

    /// Divides by 10^n rounding away from zero; returns whether the division was exact.
    pub(super) fn div_pow10_away(&mut self, n: u64) -> bool {
        let neg = self.neg;
        let exact = self.div_pow10(n);
        if !exact {
            self.add_small(1);
            self.neg = neg;
        }
        exact
    }

    /// Divides out `factor` as often as it divides exactly; returns how often.
    pub(super) fn remove_factors(&mut self, factor: u32) -> i32 {
        let mut times = 0;
        while !self.is_zero() {
            let mut quotient = self.clone();
            if quotient.div_small(factor) != 0 {
                break;
            }
            *self = quotient;
            times += 1;
        }
        times
    }

    pub(super) fn to_i64(&self) -> Option<i64> {
        if self.mag.len() > 2 {
            return None;
        }
        let abs = self
            .mag
            .iter()
            .rev()
            .fold(0u64, |acc, limb| (acc << 32) | u64::from(*limb));
        if self.neg {
            0i64.checked_sub_unsigned(abs)
        } else {
            i64::try_from(abs).ok()
        }
    }

    pub(super) fn to_f64(&self) -> f64 {
        let abs = self
            .mag
            .iter()
            .rev()
            .fold(0.0, |acc, limb| acc * 4_294_967_296.0 + f64::from(*limb));
        if self.neg { -abs } else { abs }
    }

    fn cmp_mag(&self, other: &Self) -> Ordering {
        self.mag
            .len()
            .cmp(&other.mag.len())
            .then_with(|| self.mag.iter().rev().cmp(other.mag.iter().rev()))
    }

    fn add_mag(&mut self, other: &Self) {
        if self.mag.len() < other.mag.len() {
            self.mag.resize(other.mag.len(), 0);
        }
        let mut carry = false;
        for (i, limb) in self.mag.iter_mut().enumerate() {
            let (v, o1) = limb.overflowing_add(other.mag.get(i).copied().unwrap_or(0));
            let (v, o2) = v.overflowing_add(u32::from(carry));
            *limb = v;
            carry = o1 || o2;
        }
        if carry {
            self.mag.push(1);
        }
    }

    /// Requires `|self| >= |other|`.
    fn sub_mag(&mut self, other: &Self) {
        let mut borrow = false;
        for (i, limb) in self.mag.iter_mut().enumerate() {
            let (v, o1) = limb.overflowing_sub(other.mag.get(i).copied().unwrap_or(0));
            let (v, o2) = v.overflowing_sub(u32::from(borrow));
            *limb = v;
            borrow = o1 || o2;
        }
        self.normalize();
    }

    pub(super) fn add(&self, other: &Self) -> Self {
        if self.neg == other.neg {
            let mut out = self.clone();
            out.add_mag(other);
            return out;
        }
        let (mut big, small) = if self.cmp_mag(other) == Ordering::Less {
            (other.clone(), self)
        } else {
            (self.clone(), other)
        };
        big.sub_mag(small);
        big
    }

    pub(super) fn mul(&self, other: &Self) -> Self {
        let mut mag = vec![0u32; self.mag.len() + other.mag.len()];
        for (i, a) in self.mag.iter().enumerate() {
            let mut carry = 0u64;
            for (j, b) in other.mag.iter().enumerate() {
                let v = u64::from(*a) * u64::from(*b) + u64::from(mag[i + j]) + carry;
                #[expect(clippy::cast_possible_truncation, reason = "low limb of the product")]
                {
                    mag[i + j] = v as u32;
                }
                carry = v >> 32;
            }
            #[expect(clippy::cast_possible_truncation, reason = "carry is below 2^32")]
            {
                mag[i + other.mag.len()] = carry as u32;
            }
        }
        let mut out = Self {
            neg: self.neg != other.neg,
            mag,
        };
        out.normalize();
        out
    }

    pub(super) fn sub(&self, other: &Self) -> Self {
        let mut negated = other.clone();
        negated.negate();
        self.add(&negated)
    }
}

impl Ord for Big {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.neg, other.neg) {
            (false, true) => Ordering::Greater,
            (true, false) => Ordering::Less,
            (false, false) => self.cmp_mag(other),
            (true, true) => other.cmp_mag(self),
        }
    }
}

impl PartialOrd for Big {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Big {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_zero() {
            return f.write_str("0");
        }
        let mut rest = self.clone();
        let mut chunks = Vec::new();
        while !rest.is_zero() {
            chunks.push(rest.div_small(CHUNK));
        }
        if self.neg {
            f.write_str("-")?;
        }
        let mut chunks = chunks.iter().rev();
        if let Some(first) = chunks.next() {
            write!(f, "{first}")?;
        }
        chunks.try_for_each(|chunk| write!(f, "{chunk:09}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn big(s: &str) -> Big {
        match s.strip_prefix('-') {
            Some(digits) => {
                let mut b = Big::from_digits(digits);
                b.negate();
                b
            }
            None => Big::from_digits(s),
        }
    }

    #[test]
    fn decimal_round_trip() {
        for s in [
            "0",
            "1",
            "999999999",
            "1000000000",
            "18446744073709551616",
            "-340282366920938463463374607431768211456",
            "1234567890123456789012345678901234567890123456789012345678901234567890",
        ] {
            assert_eq!(big(s).to_string(), s);
        }
        assert_eq!(big("-0").sign(), 0);
        assert_eq!(big("000123").to_string(), "123");
    }

    #[test]
    fn i64_conversions() {
        for v in [0, 1, -1, i64::MAX, i64::MIN, 1 << 32, -(1 << 32)] {
            assert_eq!(Big::from_i64(v).to_i64(), Some(v));
            assert_eq!(Big::from_i64(v).to_string(), v.to_string());
        }
        assert_eq!(big("9223372036854775808").to_i64(), None);
        assert_eq!(big("-9223372036854775808").to_i64(), Some(i64::MIN));
        assert_eq!(big("-9223372036854775809").to_i64(), None);
        assert_eq!(big("18446744073709551616").to_i64(), None);
    }

    #[test]
    fn arithmetic() {
        let a = big("340282366920938463463374607431768211456");
        let b = big("-18446744073709551616");
        assert_eq!(
            a.add(&b).to_string(),
            "340282366920938463444927863358058659840"
        );
        assert_eq!(b.add(&a), a.add(&b));
        assert_eq!(
            a.sub(&b).to_string(),
            "340282366920938463481821351505477763072"
        );
        assert_eq!(
            b.sub(&a).to_string(),
            "-340282366920938463481821351505477763072"
        );
        assert_eq!(a.sub(&a).sign(), 0);
        assert_eq!(
            a.mul(&b).to_string(),
            "-6277101735386680763835789423207666416102355444464034512896"
        );
        assert_eq!(
            big("4294967295").mul(&big("4294967295")).to_string(),
            "18446744065119617025"
        );
        assert_eq!(a.mul(&big("0")).sign(), 0);
        assert_eq!(big("4294967295").add(&big("1")).to_string(), "4294967296");
        assert_eq!(big("4294967296").sub(&big("1")).to_string(), "4294967295");
        assert!(b < a && b < big("0") && big("-2") < big("-1") && big("2") > big("1"));
        assert_eq!(a.bit_len(), 129);
        assert_eq!(big("0").bit_len(), 0);
        assert_eq!(big("255").bit_len(), 8);
    }

    #[test]
    fn scaling() {
        let mut v = big("-123");
        v.mul_pow10(30);
        assert_eq!(v.to_string(), "-123000000000000000000000000000000");
        assert!(v.div_pow10(29));
        assert_eq!(v.to_string(), "-1230");
        assert!(!v.div_pow10(2));
        assert_eq!(v.to_string(), "-12");
        assert!(!v.div_pow10(40));
        assert_eq!(v.sign(), 0);

        let mut v = big("-1201");
        assert!(!v.div_pow10_away(2));
        assert_eq!(v.to_string(), "-13");
        assert!(!v.div_pow10_away(5));
        assert_eq!(v.to_string(), "-1");
        let mut v = big("1200");
        assert!(v.div_pow10_away(2));
        assert_eq!(v.to_string(), "12");

        let mut v = big("3");
        v.shl(70);
        assert_eq!(v.to_string(), "3541774862152233910272");
        assert_eq!(v.remove_factors(1024), 7);
        assert_eq!(v.to_string(), "3");

        let mut v = big("-1200");
        assert_eq!(v.remove_factors(10), 2);
        assert_eq!(v.to_string(), "-12");
        assert_eq!(big("0").remove_factors(10), 0);
        assert!((big("-18446744073709551616").to_f64() + 18_446_744_073_709_551_616.0).abs() < 1.0);
    }
}
