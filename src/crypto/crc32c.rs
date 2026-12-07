//! Hardware-Accelerated CRC32C (Castagnoli, polynomial 0x82F63B78).
//!
//! Automatically dispatches to native CPU instructions at runtime:
//! - **x86_64:** SSE4.2 `_mm_crc32_u64` / `_mm_crc32_u8` (~20 GB/s per core)
//! - **aarch64:** ARMv8.0-CRC `__crc32cd` / `__crc32cb` (~18 GB/s per core)
//! - **Fallback:** Pure-Rust slicing-by-4 lookup table (exact bit-for-bit parity)

use std::sync::OnceLock;

const POLY: u32 = 0x82F6_3B78;

static TABLES: OnceLock<[[u32; 256]; 4]> = OnceLock::new();

fn tables() -> &'static [[u32; 256]; 4] {
    TABLES.get_or_init(|| {
        let mut t = [[0u32; 256]; 4];
        for i in 0..256u32 {
            let mut crc = i;
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ POLY;
                } else {
                    crc >>= 1;
                }
            }
            t[0][i as usize] = crc;
        }
        for i in 0..256 {
            let mut crc = t[0][i];
            for k in 1..4 {
                crc = (crc >> 8) ^ t[0][(crc & 0xFF) as usize];
                t[k][i] = crc;
            }
        }
        t
    })
}

/// Returns `true` when hardware CRC32C instructions (SSE4.2 or ARMv8-CRC) are active on this CPU.
#[inline]
pub fn is_hardware_accelerated() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("sse4.2")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("crc")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Compute CRC32C checksum over a byte slice.
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_append(0, data)
}

/// Incrementally extend an existing CRC32C checksum using hardware acceleration when available.
#[inline]
pub fn crc32c_append(initial: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("sse4.2") {
            // SAFETY: SSE4.2 feature presence was just verified at runtime.
            return unsafe { crc32c_x86_sse42(initial, data) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("crc") {
            // SAFETY: ARMv8 CRC feature presence was just verified at runtime.
            return unsafe { crc32c_aarch64_hw(initial, data) };
        }
    }
    crc32c_software(initial, data)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn crc32c_x86_sse42(initial: u32, data: &[u8]) -> u32 {
    use std::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8};
    let mut crc = (!initial) as u64;
    let mut i = 0usize;
    let len = data.len();
    // Unrolled 32-byte loop (4x 64-bit hardware instructions per iteration)
    while i + 32 <= len {
        let w0 = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
        let w1 = u64::from_le_bytes(data[i + 8..i + 16].try_into().unwrap());
        let w2 = u64::from_le_bytes(data[i + 16..i + 24].try_into().unwrap());
        let w3 = u64::from_le_bytes(data[i + 24..i + 32].try_into().unwrap());
        crc = _mm_crc32_u64(crc, w0);
        crc = _mm_crc32_u64(crc, w1);
        crc = _mm_crc32_u64(crc, w2);
        crc = _mm_crc32_u64(crc, w3);
        i += 32;
    }
    while i + 8 <= len {
        let w = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
        crc = _mm_crc32_u64(crc, w);
        i += 8;
    }
    let mut crc32 = crc as u32;
    while i < len {
        crc32 = _mm_crc32_u8(crc32, data[i]);
        i += 1;
    }
    !crc32
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn crc32c_aarch64_hw(initial: u32, data: &[u8]) -> u32 {
    use std::arch::aarch64::{__crc32cb, __crc32cd};
    let mut crc = !initial;
    let mut i = 0usize;
    let len = data.len();
    while i + 32 <= len {
        let w0 = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
        let w1 = u64::from_le_bytes(data[i + 8..i + 16].try_into().unwrap());
        let w2 = u64::from_le_bytes(data[i + 16..i + 24].try_into().unwrap());
        let w3 = u64::from_le_bytes(data[i + 24..i + 32].try_into().unwrap());
        crc = __crc32cd(crc, w0);
        crc = __crc32cd(crc, w1);
        crc = __crc32cd(crc, w2);
        crc = __crc32cd(crc, w3);
        i += 32;
    }
    while i + 8 <= len {
        let w = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
        crc = __crc32cd(crc, w);
        i += 8;
    }
    while i < len {
        crc = __crc32cb(crc, data[i]);
        i += 1;
    }
    !crc
}

/// Pure-Rust slicing-by-4 software implementation (fallback & golden reference).
pub fn crc32c_software(initial: u32, data: &[u8]) -> u32 {
    let t = tables();
    let mut crc = !initial;
    let mut i = 0;
    let len = data.len();

    while i + 4 <= len {
        let word = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        crc ^= word;
        crc = t[3][(crc & 0xFF) as usize]
            ^ t[2][((crc >> 8) & 0xFF) as usize]
            ^ t[1][((crc >> 16) & 0xFF) as usize]
            ^ t[0][((crc >> 24) & 0xFF) as usize];
        i += 4;
    }

    while i < len {
        crc = (crc >> 8) ^ t[0][((crc ^ (data[i] as u32)) & 0xFF) as usize];
        i += 1;
    }

    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32c_standard_vector() {
        assert_eq!(crc32c(b""), 0x0000_0000);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        let zeros = [0u8; 32];
        assert_eq!(crc32c(&zeros), 0x8A91_36AA);
        let inc = crc32c_append(crc32c(b"12345"), b"6789");
        assert_eq!(inc, 0xE306_9283);

        // Verify hardware & software produce identical digests across misaligned lengths up to 4 KiB
        let mut buf = vec![0u8; 4103];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((i * 131 + 17) & 0xFF) as u8;
        }
        for len in [0, 1, 3, 7, 8, 15, 16, 31, 32, 33, 63, 64, 127, 257, 1024, 4096, 4103] {
            let hw = crc32c(&buf[..len]);
            let sw = crc32c_software(0, &buf[..len]);
            assert_eq!(hw, sw, "CRC32C mismatch at len={len}");
        }
    }
}
