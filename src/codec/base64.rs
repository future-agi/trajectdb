//! Pure-Rust Base64 (standard & URL-safe) and Hex codecs.

use crate::error::{DbError, Result};

const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_CHARS[(b >> 4) as usize] as char);
        out.push(HEX_CHARS[(b & 0x0F) as usize] as char);
    }
    out
}

#[inline(never)]
fn codec_err(msg: &'static str) -> DbError {
    DbError::Codec(msg.into())
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(codec_err("odd-length hex string"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[inline]
fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => {
            #[cfg(target_arch = "wasm32")]
            {
                Err(codec_err("invalid hex byte"))
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                Err(DbError::Codec(format!("invalid hex byte: {}", b as char)))
            }
        }
    }
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
        out.push(B64_TABLE[((n >> 6) & 63) as usize] as char);
        out.push(B64_TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
        out.push(B64_TABLE[((n >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

#[inline(never)]
fn b64_too_large() -> DbError {
    DbError::PayloadTooLarge("base64 decoded payload exceeds maximum allowed bytes".into())
}

/// Streaming bounded Base64 decoder (standard & URL-safe) that decodes 4-char chunks directly
/// into `out` with zero intermediate `Vec` allocation and strict `max_out` DoS protection.
pub fn base64_decode_bounded(s: &str, max_out: usize) -> Result<Vec<u8>> {
    if max_out < usize::MAX / 4 {
        let max_b64_len = max_out
            .div_ceil(3)
            .saturating_mul(4)
            .saturating_add(max_out / 4)
            .saturating_add(64);
        if s.len() > max_b64_len {
            return Err(b64_too_large());
        }
    }
    let approx_out = (s.len() / 4).saturating_mul(3);
    let mut out = Vec::with_capacity(approx_out.min(max_out).min(65_536));
    let mut chunk = [0u8; 4];
    let mut n = 0usize;
    let mut saw_pad = false;
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => {
                saw_pad = true;
                continue;
            }
            b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return Err(codec_err("invalid base64 char")),
        };
        if saw_pad {
            return Err(codec_err("unexpected base64 data after padding"));
        }
        chunk[n] = v;
        n += 1;
        if n == 4 {
            if out.len().saturating_add(3) > max_out {
                return Err(b64_too_large());
            }
            let w = ((chunk[0] as u32) << 18)
                | ((chunk[1] as u32) << 12)
                | ((chunk[2] as u32) << 6)
                | (chunk[3] as u32);
            out.push((w >> 16) as u8);
            out.push((w >> 8) as u8);
            out.push(w as u8);
            n = 0;
        }
    }
    match n {
        0 => {}
        2 => {
            if out.len().saturating_add(1) > max_out {
                return Err(b64_too_large());
            }
            let w = ((chunk[0] as u32) << 18) | ((chunk[1] as u32) << 12);
            out.push((w >> 16) as u8);
        }
        3 => {
            if out.len().saturating_add(2) > max_out {
                return Err(b64_too_large());
            }
            let w = ((chunk[0] as u32) << 18)
                | ((chunk[1] as u32) << 12)
                | ((chunk[2] as u32) << 6);
            out.push((w >> 16) as u8);
            out.push((w >> 8) as u8);
        }
        _ => return Err(codec_err("invalid base64 length")),
    }
    Ok(out)
}

pub fn base64_decode(s: &str) -> Result<Vec<u8>> {
    base64_decode_bounded(s, usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_and_base64() {
        let data = b"Hello TrajectDB!\x00\xff\xab";
        assert_eq!(hex_decode(&hex_encode(data)).unwrap(), data);
        assert_eq!(base64_decode(&base64_encode(data)).unwrap(), data);
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_decode("Zm9vYg==").unwrap(), b"foob");
        assert_eq!(base64_decode_bounded("Zm9vYg==", 4).unwrap(), b"foob");
        assert!(base64_decode_bounded("Zm9vYg==", 3).is_err());
    }
}
