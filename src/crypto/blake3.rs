//! Pure-Rust implementation of the BLAKE3 cryptographic hash function (spec-compliant).
//! Used for content-addressed Merkle-DAG deduplication, tamper-evident audit hashes,
//! and deterministic keyed hashing.

const OUT_LEN: usize = 32;
const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const MSG_PERMUTATION: [usize; 16] = [
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
];

#[inline(never)]
fn zeroize_u8_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an element within `buf`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_u32_slice(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid mutable reference to an element within `buf`.
        unsafe { core::ptr::write_volatile(w, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[cfg_attr(target_arch = "wasm32", inline(never))]
#[cfg_attr(not(target_arch = "wasm32"), inline(always))]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

// Share the round body across all 7 rounds on wasm32 while preserving native inlining.
#[cfg_attr(target_arch = "wasm32", inline(never))]
#[cfg_attr(not(target_arch = "wasm32"), inline(always))]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    // Columns
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    // Diagonals
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[cfg_attr(target_arch = "wasm32", inline(never))]
#[cfg_attr(not(target_arch = "wasm32"), inline(always))]
fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0u32; 16];
    for i in 0..16 {
        permuted[i] = m[MSG_PERMUTATION[i]];
    }
    *m = permuted;
}

fn compress(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut block = *block_words;

    #[cfg(target_arch = "wasm32")]
    {
        for r in 0..7 {
            round(&mut state, &block);
            if r < 6 {
                permute(&mut block);
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
    }

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= chaining_value[i];
    }
    state
}

#[inline(always)]
fn first_8_words(compression_output: [u32; 16]) -> [u32; 8] {
    [
        compression_output[0],
        compression_output[1],
        compression_output[2],
        compression_output[3],
        compression_output[4],
        compression_output[5],
        compression_output[6],
        compression_output[7],
    ]
}

fn words_from_le_bytes(bytes: &[u8], out: &mut [u32]) {
    for (chunk, word) in bytes.as_chunks::<4>().0.iter().zip(out.iter_mut()) {
        *word = u32::from_le_bytes(*chunk);
    }
}

struct Output {
    input_chaining_value: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Drop for Output {
    fn drop(&mut self) {
        zeroize_u32_slice(&mut self.input_chaining_value);
        zeroize_u32_slice(&mut self.block_words);
    }
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        first_8_words(compress(
            &self.input_chaining_value,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_output_bytes(&self, out_slice: &mut [u8]) {
        for (output_block_counter, out_block) in out_slice.chunks_mut(2 * OUT_LEN).enumerate() {
            let words = compress(
                &self.input_chaining_value,
                &self.block_words,
                output_block_counter as u64,
                self.block_len,
                self.flags | ROOT,
            );
            for (word, out_word) in words.iter().zip(out_block.chunks_mut(4)) {
                out_word.copy_from_slice(&word.to_le_bytes()[..out_word.len()]);
            }
        }
    }
}

struct ChunkState {
    chaining_value: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
    flags: u32,
}

impl Drop for ChunkState {
    fn drop(&mut self) {
        zeroize_u8_slice(&mut self.block);
        zeroize_u32_slice(&mut self.chaining_value);
        // SAFETY: fields are valid mutable references on `self`.
        unsafe {
            core::ptr::write_volatile(&mut self.chunk_counter, 0);
            core::ptr::write_volatile(&mut self.block_len, 0);
            core::ptr::write_volatile(&mut self.blocks_compressed, 0);
            core::ptr::write_volatile(&mut self.flags, 0);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl ChunkState {
    fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            chaining_value: key_words,
            chunk_counter,
            block: [0; BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    fn len(&self) -> usize {
        BLOCK_LEN * (self.blocks_compressed as usize) + (self.block_len as usize)
    }

    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.block_len as usize == BLOCK_LEN {
                let mut block_words = [0u32; 16];
                words_from_le_bytes(&self.block, &mut block_words);
                self.chaining_value = first_8_words(compress(
                    &self.chaining_value,
                    &block_words,
                    self.chunk_counter,
                    BLOCK_LEN as u32,
                    self.flags | self.start_flag(),
                ));
                self.blocks_compressed += 1;
                self.block = [0; BLOCK_LEN];
                self.block_len = 0;
            }

            let want = BLOCK_LEN - (self.block_len as usize);
            let take = want.min(input.len());
            self.block[self.block_len as usize..self.block_len as usize + take]
                .copy_from_slice(&input[..take]);
            self.block_len += take as u8;
            input = &input[take..];
        }
    }

    fn output(&self) -> Output {
        let mut block_words = [0u32; 16];
        words_from_le_bytes(&self.block, &mut block_words);
        Output {
            input_chaining_value: self.chaining_value,
            block_words,
            counter: self.chunk_counter,
            block_len: self.block_len as u32,
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

fn parent_output(
    left_child_cv: [u32; 8],
    right_child_cv: [u32; 8],
    key_words: [u32; 8],
    flags: u32,
) -> Output {
    let mut block_words = [0u32; 16];
    block_words[0..8].copy_from_slice(&left_child_cv);
    block_words[8..16].copy_from_slice(&right_child_cv);
    Output {
        input_chaining_value: key_words,
        block_words,
        counter: 0,
        block_len: BLOCK_LEN as u32,
        flags: PARENT | flags,
    }
}

fn parent_cv(
    left_child_cv: [u32; 8],
    right_child_cv: [u32; 8],
    key_words: [u32; 8],
    flags: u32,
) -> [u32; 8] {
    parent_output(left_child_cv, right_child_cv, key_words, flags).chaining_value()
}

/// Streaming BLAKE3 hasher.
pub struct Blake3Hasher {
    chunk_state: ChunkState,
    key_words: [u32; 8],
    cv_stack: [[u32; 8]; 54],
    cv_stack_len: u8,
    flags: u32,
}

impl Drop for Blake3Hasher {
    fn drop(&mut self) {
        zeroize_u8_slice(&mut self.chunk_state.block);
        zeroize_u32_slice(&mut self.chunk_state.chaining_value);
        zeroize_u32_slice(&mut self.key_words);
        for cv in &mut self.cv_stack {
            zeroize_u32_slice(cv);
        }
        // SAFETY: fields are valid mutable references on `self`.
        unsafe {
            core::ptr::write_volatile(&mut self.cv_stack_len, 0);
            core::ptr::write_volatile(&mut self.flags, 0);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl Default for Blake3Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake3Hasher {
    pub fn new() -> Self {
        Self {
            chunk_state: ChunkState::new(IV, 0, 0),
            key_words: IV,
            cv_stack: [[0; 8]; 54],
            cv_stack_len: 0,
            flags: 0,
        }
    }

    fn push_stack(&mut self, cv: [u32; 8]) {
        self.cv_stack[self.cv_stack_len as usize] = cv;
        self.cv_stack_len += 1;
    }

    fn pop_stack(&mut self) -> [u32; 8] {
        self.cv_stack_len -= 1;
        self.cv_stack[self.cv_stack_len as usize]
    }

    fn add_chunk_chaining_value(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
        while total_chunks & 1 == 0 {
            let left = self.pop_stack();
            new_cv = parent_cv(left, new_cv, self.key_words, self.flags);
            total_chunks >>= 1;
        }
        self.push_stack(new_cv);
    }

    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk_state.len() == CHUNK_LEN {
                let chunk_cv = self.chunk_state.output().chaining_value();
                let total_chunks = self.chunk_state.chunk_counter + 1;
                self.add_chunk_chaining_value(chunk_cv, total_chunks);
                self.chunk_state = ChunkState::new(self.key_words, total_chunks, self.flags);
            }

            let want = CHUNK_LEN - self.chunk_state.len();
            let take = want.min(input.len());
            self.chunk_state.update(&input[..take]);
            input = &input[take..];
        }
    }

    pub fn finalize(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.finalize_xof(&mut out);
        out
    }

    pub fn finalize_xof(&self, out_slice: &mut [u8]) {
        let mut output = self.chunk_state.output();
        let mut parent_nodes_remaining = self.cv_stack_len as usize;
        while parent_nodes_remaining > 0 {
            parent_nodes_remaining -= 1;
            output = parent_output(
                self.cv_stack[parent_nodes_remaining],
                output.chaining_value(),
                self.key_words,
                self.flags,
            );
        }
        output.root_output_bytes(out_slice);
    }
}

/// Compute 256-bit BLAKE3 hash of input bytes.
pub fn hash(data: &[u8]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(data);
    h.finalize()
}

/// OWASP minimum iteration count for RFC 2898 PBKDF2-HMAC-SHA256 password KDF.
pub const PBKDF2_SHA256_MIN_ITERATIONS: u32 = 600_000;
/// Canonical KDF identifier stored in persisted key metadata.
pub const PASSWORD_KDF_ID_PBKDF2_SHA256: &str = "pbkdf2-hmac-sha256";
/// Minimum random salt length in bytes for password-derived keys.
pub const PASSWORD_KDF_MIN_SALT_LEN: usize = 16;

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[cfg_attr(target_arch = "wasm32", inline(never))]
#[cfg_attr(not(target_arch = "wasm32"), inline(always))]
fn sha256_compress(h: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, slot) in w.iter_mut().take(16).enumerate() {
        let j = i * 4;
        *slot = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

fn sha256_finalize_state(mut h: [u32; 8], prefix_bytes: u64, data: &[u8]) -> [u8; 32] {
    let bit_len = prefix_bytes.wrapping_add(data.len() as u64).wrapping_mul(8);
    let (chunks, rem) = data.as_chunks::<64>();
    for block in chunks {
        sha256_compress(&mut h, block);
    }
    let mut blk = [0u8; 64];
    blk[..rem.len()].copy_from_slice(rem);
    blk[rem.len()] = 0x80;
    if rem.len() >= 56 {
        sha256_compress(&mut h, &blk);
        blk.fill(0);
    }
    blk[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut h, &blk);

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    zeroize_u8_slice(&mut blk);
    zeroize_u32_slice(&mut h);
    out
}

/// Compute SHA-256 (needed for AWS SigV4 signing, SCRAM-SHA-256, and PBKDF2-HMAC-SHA256).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256_finalize_state(SHA256_IV, 0, data)
}

/// HMAC-SHA256 for AWS SigV4 signing, SCRAM-SHA-256, and PBKDF2-HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k[..32].copy_from_slice(&hashed);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let mut inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&inner_hash);
    let out = sha256(&outer);
    zeroize_u8_slice(&mut k);
    zeroize_u8_slice(&mut ipad);
    zeroize_u8_slice(&mut opad);
    zeroize_u8_slice(&mut inner);
    zeroize_u8_slice(&mut inner_hash);
    zeroize_u8_slice(&mut outer);
    out
}

/// RFC 8018 (RFC 2898) PBKDF2-HMAC-SHA256 deriving a 256-bit (32-byte) key (`dkLen = 32`).
///
/// Full builds derive with `ring::pbkdf2`, the `ring` crate that the rustls TLS stack already
/// links. Edge builds (`--no-default-features --features edge`), which have no external
/// dependencies, use [`pbkdf2_hmac_sha256_portable`]. Both return the same bytes for the same
/// inputs; a differential test in the full build checks this. An iteration count of 0 is
/// treated as 1 by both.
#[cfg(feature = "full")]
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let rounds = std::num::NonZeroU32::new(iterations).unwrap_or(std::num::NonZeroU32::MIN);
    let mut out = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        rounds,
        salt,
        password,
        &mut out,
    );
    out
}

/// RFC 8018 (RFC 2898) PBKDF2-HMAC-SHA256 deriving a 256-bit (32-byte) key (`dkLen = 32`).
///
/// Edge builds have no external dependencies, so this uses [`pbkdf2_hmac_sha256_portable`].
/// Full builds derive the same bytes with `ring::pbkdf2`.
#[cfg(not(feature = "full"))]
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    pbkdf2_hmac_sha256_portable(password, salt, iterations)
}

/// Dependency-free RFC 8018 (RFC 2898) PBKDF2-HMAC-SHA256 deriving a 32-byte key.
///
/// This is the implementation the edge build uses. Full builds keep it compiled so a
/// differential test can compare it with `ring::pbkdf2` on every CI run.
///
/// Precomputes the HMAC `ipad`/`opad` SHA-256 states once before the iteration loop for zero
/// per-iteration heap allocation and volatile-zeroizes all secret state before returning.
pub fn pbkdf2_hmac_sha256_portable(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let iters = iterations.max(1);
    let mut k = [0u8; 64];
    if password.len() > 64 {
        let hashed = sha256(password);
        k[..32].copy_from_slice(&hashed);
    } else {
        k[..password.len()].copy_from_slice(password);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut ipad_state = SHA256_IV;
    sha256_compress(&mut ipad_state, &ipad);
    let mut opad_state = SHA256_IV;
    sha256_compress(&mut opad_state, &opad);

    // U_1 = HMAC(password, salt || INT_32_BE(1)) using precomputed ipad/opad states.
    let mut msg = Vec::with_capacity(salt.len() + 4);
    msg.extend_from_slice(salt);
    msg.extend_from_slice(&1u32.to_be_bytes());
    let mut u1_inner = sha256_finalize_state(ipad_state, 64, &msg);

    // Pre-formatted 64-byte final blocks for fixed 96-byte (768-bit) inner & outer HMAC inputs.
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(&u1_inner);
    block[32] = 0x80;
    block[56..64].copy_from_slice(&(96u64 * 8).to_be_bytes());
    zeroize_u8_slice(&mut u1_inner);

    let mut st_u1 = opad_state;
    sha256_compress(&mut st_u1, &block);
    let mut u = [0u8; 32];
    for (i, word) in st_u1.iter().enumerate() {
        u[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    zeroize_u32_slice(&mut st_u1);
    let mut out = u;

    for _ in 1..iters {
        block[..32].copy_from_slice(&u);
        let mut st_in = ipad_state;
        sha256_compress(&mut st_in, &block);
        for (i, word) in st_in.iter().enumerate() {
            block[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        let mut st_out = opad_state;
        sha256_compress(&mut st_out, &block);
        for (i, word) in st_out.iter().enumerate() {
            u[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }

    zeroize_u8_slice(&mut k);
    zeroize_u8_slice(&mut ipad);
    zeroize_u8_slice(&mut opad);
    zeroize_u32_slice(&mut ipad_state);
    zeroize_u32_slice(&mut opad_state);
    zeroize_u8_slice(&mut block);
    zeroize_u8_slice(&mut u);
    zeroize_u8_slice(&mut msg);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    #[test]
    fn test_blake3_official_vectors() {
        // Official BLAKE3-team/BLAKE3 test_vectors.json (input[i] = i % 251)
        let vectors: &[(usize, &str)] = &[
            (0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
            (1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"),
            (3, "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f"),
            (64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"),
            (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"),
            (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"),
            (2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"),
            (3072, "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2"),
            (4096, "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"),
        ];
        for &(len, expected) in vectors {
            let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            assert_eq!(to_hex(&hash(&input)), expected, "failed at len={len}");
            // Streaming in odd chunk sizes matches one-shot
            let mut h = Blake3Hasher::new();
            for chunk in input.chunks(73) {
                h.update(chunk);
            }
            assert_eq!(to_hex(&h.finalize()), expected, "streaming failed at len={len}");
        }
    }

    #[test]
    fn test_sha256_standard_vectors() {
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_pbkdf2_hmac_sha256_kat_vectors() {
        // RFC 6070 / OpenSSL / Python hashlib PBKDF2-HMAC-SHA256 standard KAT vectors (dkLen = 32).
        assert_eq!(
            to_hex(&pbkdf2_hmac_sha256(b"password", b"salt", 1)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert_eq!(
            to_hex(&pbkdf2_hmac_sha256(b"password", b"salt", 2)),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        assert_eq!(
            to_hex(&pbkdf2_hmac_sha256(b"password", b"salt", 4096)),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
        assert_eq!(
            to_hex(&pbkdf2_hmac_sha256(
                b"passwordPASSWORDpassword",
                b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
                4096
            )),
            "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1"
        );
        // RFC 7914 section 11 PBKDF2-HMAC-SHA256 vectors (dkLen = 64); the first 32 bytes are
        // the first output block, which is what a 32-byte derivation returns.
        assert_eq!(
            to_hex(&pbkdf2_hmac_sha256(b"passwd", b"salt", 1)),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
        );
        assert_eq!(
            to_hex(&pbkdf2_hmac_sha256(b"Password", b"NaCl", 80_000)),
            "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
        );
        // Password > 64 bytes (exercises SHA-256 key pre-hash branch).
        let long_pw = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let got = pbkdf2_hmac_sha256(long_pw, b"salt-16-byte-val", 2);
        let u1 = hmac_sha256(long_pw, b"salt-16-byte-val\x00\x00\x00\x01");
        let u2 = hmac_sha256(long_pw, &u1);
        let mut expected = [0u8; 32];
        for i in 0..32 {
            expected[i] = u1[i] ^ u2[i];
        }
        assert_eq!(got, expected);
    }

    /// The dependency-free implementation used by the edge build matches the same published
    /// PBKDF2-HMAC-SHA256 vectors in every build.
    #[test]
    fn test_pbkdf2_hmac_sha256_portable_kat_vectors() {
        let vectors: &[(&[u8], &[u8], u32, &str)] = &[
            (
                b"password",
                b"salt",
                1,
                "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
            ),
            (
                b"password",
                b"salt",
                2,
                "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
            ),
            (
                b"password",
                b"salt",
                4096,
                "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
            ),
            (
                b"passwordPASSWORDpassword",
                b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
                4096,
                "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1",
            ),
            // RFC 7914 section 11, first 32 bytes of the dkLen = 64 output.
            (
                b"passwd",
                b"salt",
                1,
                "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc",
            ),
            (
                b"Password",
                b"NaCl",
                80_000,
                "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56",
            ),
        ];
        for &(password, salt, rounds, expected) in vectors {
            assert_eq!(
                to_hex(&pbkdf2_hmac_sha256_portable(password, salt, rounds)),
                expected,
                "portable PBKDF2 vector failed at rounds={rounds}"
            );
        }
        // Zero rounds are treated as one round by both implementations.
        assert_eq!(
            pbkdf2_hmac_sha256_portable(b"password", b"salt", 0),
            pbkdf2_hmac_sha256_portable(b"password", b"salt", 1)
        );
        assert_eq!(
            pbkdf2_hmac_sha256(b"password", b"salt", 0),
            pbkdf2_hmac_sha256(b"password", b"salt", 1)
        );
    }

    /// Differential check of the full build's `ring::pbkdf2` derivation against the
    /// dependency-free implementation the edge build ships. The inputs come from a fixed-seed
    /// generator, so a failure reproduces exactly. Lengths cross the 64-byte HMAC block size
    /// (keys longer than a block are pre-hashed) and include empty passwords and salts.
    #[cfg(feature = "full")]
    #[test]
    fn test_pbkdf2_hmac_sha256_ring_matches_portable_differential() {
        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            }
            fn below(&mut self, bound: u64) -> u64 {
                self.next_u64() % bound
            }
            fn bytes(&mut self, len: usize) -> Vec<u8> {
                (0..len).map(|_| self.next_u64() as u8).collect()
            }
        }

        let mut rng = SplitMix64(0x7472_616a_6563_7464);
        let mut cases = 0usize;
        // Many short-round cases over a wide range of password and salt lengths.
        for _ in 0..10_000 {
            let password_len = rng.below(200) as usize;
            let password = rng.bytes(password_len);
            let salt_len = rng.below(100) as usize;
            let salt = rng.bytes(salt_len);
            let rounds = rng.below(65) as u32;
            assert_eq!(
                pbkdf2_hmac_sha256(&password, &salt, rounds),
                pbkdf2_hmac_sha256_portable(&password, &salt, rounds),
                "ring and portable PBKDF2 differ: password_len={} salt_len={} rounds={rounds}",
                password.len(),
                salt.len()
            );
            cases += 1;
        }
        // Fewer cases with round counts up to 4,096.
        for _ in 0..24 {
            let password_len = rng.below(130) as usize;
            let password = rng.bytes(password_len);
            let salt_len = 16 + rng.below(17) as usize;
            let salt = rng.bytes(salt_len);
            let rounds = 1 + rng.below(4_096) as u32;
            assert_eq!(
                pbkdf2_hmac_sha256(&password, &salt, rounds),
                pbkdf2_hmac_sha256_portable(&password, &salt, rounds),
                "ring and portable PBKDF2 differ: password_len={} salt_len={} rounds={rounds}",
                password.len(),
                salt.len()
            );
            cases += 1;
        }
        // Block-boundary password lengths, exactly.
        for len in [0usize, 1, 31, 32, 33, 63, 64, 65, 127, 128, 129] {
            let password = rng.bytes(len);
            assert_eq!(
                pbkdf2_hmac_sha256(&password, b"0123456789abcdef", 3),
                pbkdf2_hmac_sha256_portable(&password, b"0123456789abcdef", 3),
                "ring and portable PBKDF2 differ at password_len={len}"
            );
            cases += 1;
        }
        assert_eq!(cases, 10_035);
    }
}
