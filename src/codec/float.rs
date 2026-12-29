//! Decimal text to `f64`, correctly rounded and with the grammar of `str::parse::<f64>`.
//!
//! The browser build uses its own parser. The one in the standard library carries a table of about
//! 10 KiB that does not compress, which is a large part of the size limit of that build. Other
//! builds use the standard library, and the tests compare the two.

/// Maximum bytes of one decimal token in builds without the server. The server has no such limit:
/// each replica parses a replicated write again, so all of them must accept the same numbers.
#[cfg(not(feature = "full"))]
pub(crate) const MAX_JSON_NUMBER_BYTES: usize = 16 * 1024;

pub(crate) fn parse_f64(text: &str) -> Option<f64> {
    #[cfg(not(feature = "full"))]
    if text.len() > MAX_JSON_NUMBER_BYTES {
        return None;
    }
    #[cfg(not(target_arch = "wasm32"))]
    return text.parse().ok();
    #[cfg(target_arch = "wasm32")]
    return exact::parse(text);
}

#[cfg(any(target_arch = "wasm32", test))]
mod exact {
    /// More digits than any midpoint between two `f64` values has (767).
    const MAX_DIGITS: usize = 800;

    pub(super) fn parse(text: &str) -> Option<f64> {
        let (negative, body) = match text.as_bytes() {
            [b'-', rest @ ..] => (true, rest),
            [b'+', rest @ ..] => (false, rest),
            rest => (false, rest),
        };
        let magnitude = if body.eq_ignore_ascii_case(b"inf") || body.eq_ignore_ascii_case(b"infinity")
        {
            f64::INFINITY
        } else if body.eq_ignore_ascii_case(b"nan") {
            f64::NAN
        } else {
            parse_magnitude(body)?
        };
        Some(if negative { -magnitude } else { magnitude })
    }

    fn parse_magnitude(body: &[u8]) -> Option<f64> {
        // The value is `digits * 10^exp10`, where `digits` holds the significant digits.
        let mut digits: Vec<u32> = Vec::new();
        let mut significant = 0usize;
        let mut exp10 = 0i64;
        let mut any_digit = false;
        let mut dropped = false;
        let mut after_point = false;
        let mut i = 0;
        while let Some(&b) = body.get(i) {
            match b {
                b'0'..=b'9' => {
                    any_digit = true;
                    if significant == MAX_DIGITS {
                        dropped |= b != b'0';
                        exp10 += i64::from(!after_point);
                    } else {
                        if significant > 0 || b != b'0' {
                            significant += 1;
                            mul_add(&mut digits, 10, u32::from(b - b'0'));
                        }
                        exp10 -= i64::from(after_point);
                    }
                }
                b'.' if !after_point => after_point = true,
                _ => break,
            }
            i += 1;
        }
        if !any_digit {
            return None;
        }
        if let Some((b'e' | b'E', exp)) = body[i..].split_first() {
            exp10 = exp10.saturating_add(parse_exponent(exp)?);
        } else if i < body.len() {
            return None;
        }
        if significant == 0 {
            return Some(0.0);
        }
        if dropped {
            // Enough to place the value on the right side of a midpoint.
            mul_add(&mut digits, 10, 1);
            significant += 1;
            exp10 = exp10.saturating_sub(1);
        }
        // The value is at least 10^(magnitude - 1) and below 10^magnitude.
        let magnitude = exp10.saturating_add(significant as i64);
        if magnitude > 309 {
            return Some(f64::INFINITY);
        }
        if magnitude < -323 {
            return Some(0.0);
        }
        Some(scale(digits, exp10 as i32))
    }

    fn parse_exponent(text: &[u8]) -> Option<i64> {
        let (negative, digits) = match text {
            [b'-', rest @ ..] => (true, rest),
            [b'+', rest @ ..] => (false, rest),
            rest => (false, rest),
        };
        if digits.is_empty() {
            return None;
        }
        let mut value = 0i64;
        for b in digits {
            if !b.is_ascii_digit() {
                return None;
            }
            value = value.saturating_mul(10).saturating_add(i64::from(b - b'0'));
        }
        Some(if negative { -value } else { value })
    }

    /// Nearest `f64` to `limbs * 10^exp10`, ties to even. `limbs` is not zero.
    fn scale(mut limbs: Vec<u32>, exp10: i32) -> f64 {
        let mut exp2 = 0i32;
        let mut inexact = false;
        let mut left = exp10.unsigned_abs();
        if exp10 < 0 {
            // Append zero limbs, so that the quotient keeps at least 64 bits: 10^3 < 2^10.
            let zeros = left as usize / 9 + 4;
            exp2 = -32 * zeros as i32;
            limbs.splice(0..0, std::iter::repeat_n(0, zeros));
        }
        while left > 0 {
            let step = left.min(9);
            let power = 10u32.pow(step);
            if exp10 < 0 {
                let mut rem = 0u64;
                for limb in limbs.iter_mut().rev() {
                    let cur = (rem << 32) | u64::from(*limb);
                    *limb = (cur / u64::from(power)) as u32;
                    rem = cur % u64::from(power);
                }
                inexact |= rem != 0;
            } else {
                mul_add(&mut limbs, power, 0);
            }
            left -= step;
        }
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        let bit = |i: i32| {
            i >= 0 && limbs.get(i as usize / 32).is_some_and(|limb| limb >> (i % 32) & 1 == 1)
        };
        let bits = limbs.len() as i32 * 32
            - limbs.last().map_or(0, |limb| limb.leading_zeros() as i32);

        // Weight of the last bit of the result: 53 bits, or fewer for a subnormal value.
        let last = (bits - 53).max(-1074 - exp2);
        let mut mantissa = 0u64;
        for i in (last..bits).rev() {
            mantissa = mantissa << 1 | u64::from(bit(i));
        }
        if bit(last - 1) && (inexact || mantissa & 1 == 1 || (0..last - 1).any(bit)) {
            mantissa += 1;
        }
        // The exponent field of a value with the hidden bit is one higher than this sum gives, and
        // adding the mantissa with that bit makes up for it, also when rounding carried over.
        let biased = (last + exp2 + 1074) as u64;
        if biased >= 2046 {
            // At least 2^1024.
            return f64::INFINITY;
        }
        f64::from_bits((biased << 52) + mantissa)
    }

    fn mul_add(limbs: &mut Vec<u32>, factor: u32, add: u32) {
        let mut carry = u64::from(add);
        for limb in limbs.iter_mut() {
            carry += u64::from(*limb) * u64::from(factor);
            *limb = carry as u32;
            carry >>= 32;
        }
        if carry > 0 {
            limbs.push(carry as u32);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::exact;

    fn check(text: &str) {
        let want = text.parse::<f64>().ok().map(f64::to_bits);
        let got = exact::parse(text).map(f64::to_bits);
        assert_eq!(got, want, "{text}");
    }

    #[test]
    fn exact_parser_matches_the_standard_library() {
        for text in [
            "", "-", "+", ".", "-.", "e5", ".e5", "1e", "1e+", "1e-", "1.2.3", "1e5.0", "1x", " 1",
            "1 ", "0x10", "1_000", "inf", "-INF", "Infinity", "infinit", "nan", "-NaN", "0", "-0",
            "0.0", "-0e9", "0e999999999999999999999", "5.", ".5", "+1.5", "1E5", "007.50",
            "1e999", "-1e999", "1e-999", "1e99999999999999999999", "1e-99999999999999999999",
            "1.7976931348623157e308", "1.7976931348623158e308", "1.7976931348623159e308", "1e309",
            "1.8e308", "9.99e308", "179769313486231580793728971405303415079934132710037826936173e249",
            "2.2250738585072014e-308", "2.2250738585072011e-308", "4.9406564584124654e-324",
            "2.4703282292062327e-324", "2.4703282292062328e-324", "9007199254740993",
            "9007199254740992.5", "9007199254740993.0000000000000000000000000000001",
            "0.000000000000000000000000000000000000000000001", "123456789012345678901234567890",
        ] {
            check(text);
        }
        // Midpoints between two neighbours, exact and with a digit far behind.
        for bits in [0u64, 1, 0xF_FFFF_FFFF_FFFF, 0x10_0000_0000_0000, 0x3FF0_0000_0000_0001] {
            let (low, high) = (f64::from_bits(bits), f64::from_bits(bits + 1));
            let (low, high) = (format!("{low:.1100}"), format!("{high:.1100}"));
            // Add the two decimal strings from the back, then halve the sum from the front.
            let mut carry = 0;
            let mut sum = Vec::new();
            for (a, b) in low.bytes().zip(high.bytes()).rev().filter(|(a, _)| *a != b'.') {
                carry += u32::from(a - b'0') + u32::from(b - b'0');
                sum.push(carry % 10);
                carry /= 10;
            }
            assert_eq!(carry, 0);
            let mut mid = String::new();
            for digit in sum.iter().rev() {
                carry = carry * 10 + digit;
                mid.push(char::from(b'0' + (carry / 2) as u8));
                carry %= 2;
            }
            mid.insert(low.find('.').unwrap(), '.');
            assert!(mid.parse::<f64>().is_ok(), "{mid}");
            check(&mid);
            check(&format!("{mid}1"));
            // The digit that decides stands behind the last one that is kept.
            let digits = mid.trim_end_matches('0');
            check(&format!("{digits}{}1", "0".repeat(900)));
            check(&format!("{mid}{}", "0".repeat(900)));
        }
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..20_000 {
            let value = f64::from_bits(next());
            if value.is_finite() {
                check(&format!("{value}"));
                check(&format!("{value:e}"));
                check(&format!("{value:.17e}"));
            }
            check(&format!("{}", value as f32));
            let (a, b) = (next(), next());
            check(&format!("{}.{:03}", a % 1000, b % 1000));
            check(&format!("{}.{}e{}", a % 100_000, b, (a >> 32) as i64 % 340 - 170));
            check(&format!("{a}{b}{a}e-{}", b % 400));
            // Around the largest and the smallest values.
            check(&format!("{}.{b}e{}", a % 10, 300 + (a >> 32) % 12));
            check(&format!("{}.{b}e-{}", a % 10, 300 + (a >> 32) % 30));
        }
    }
}
