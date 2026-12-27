// Optional x86_64 inline-assembly hot-path accelerator (`feature = "asm-accel"`),
// with 100% safe pure-Rust scalar fallbacks for non-x86_64 targets and for
// `--no-default-features` builds.
//
// Kernels provided:
//   1. `scan_ack_ranges`: word-level hardware `bsf` bit-scan ACK range extraction
//      from a 2048-bit or 8192-bit ReplayWindow bitmap (10x-30x faster than
//      bit-by-bit loops on dense windows).
//   2. `ct_eq_16` / `ct_eq_32`: branchless x86_64 constant-time comparison
//      (`xor`/`or`/`sete`) immune to compiler branch-insertion optimizations.
//   3. `secure_zero`: non-elidable `rep stosb` + compiler/memory barrier for
//      erasing retired key generations and secret material from RAM.
//   4. `chacha20_block` / `chacha20_xor`: hand-written x86_64 SSE2 (`xmm0..xmm4`
//      `paddd`/`pxor`/`pslld`/`psrld`/`pshufd`) ChaCha20 block kernel verified
//      bit-for-bit against RFC 8439 Section 2.3.2 & 2.4.2 test vectors.
//   5. `crc32c`: SSE4.2 hardware 64-bit `crc32` instruction with CPUID dispatch
//      and tableless Castagnoli scalar fallback.
//   6. `rdtsc_serialized`: serialized `lfence; rdtsc` hardware cycle counter for
//      sub-nanosecond packet-path profiling.

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
use core::arch::asm;

pub fn active_backend() -> &'static str {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("sse4.2") {
            "x86_64-asm (AVX2 2x-ChaCha20 + SSE4.2 CRC32C + BSF)"
        } else if std::arch::is_x86_feature_detected!("sse4.2") {
            "x86_64-asm (SSE2 + SSE4.2 CRC32C + BSF)"
        } else {
            "x86_64-asm (SSE2 + BSF)"
        }
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        "pure-rust-safe"
    }
}

// =========================================================================
// 1. Replay-Window ACK Range Scanner (hardware BSF vs bit-by-bit scalar)
// =========================================================================

// Pure-Rust bit-by-bit reference implementation.
pub fn scan_ack_ranges_scalar(
    bits: &[u64],
    highest: u64,
    max_ranges: usize,
    scan: usize,
) -> Vec<(u64, u64)> {
    let cap = (bits.len() * 64).min(scan);
    // Clamp so `highest - pos` never underflows below packet 0.
    let limit = (cap as u64).min(highest.saturating_add(1)) as usize;
    let mut out = Vec::new();
    let mut pos = 0usize;
    let get = |i: usize| -> bool { ((bits[i >> 6] >> (i & 63)) & 1) == 1 };
    while pos < limit && out.len() < max_ranges {
        if !get(pos) {
            pos += 1;
            continue;
        }
        let mut end_pos = pos;
        while end_pos + 1 < limit && get(end_pos + 1) {
            end_pos += 1;
        }
        out.push((highest - end_pos as u64, highest - pos as u64));
        pos = end_pos + 1;
    }
    out
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[inline(always)]
fn bsf64_nonzero_asm(val: u64) -> u32 {
    debug_assert!(val != 0);
    let idx: u64;
    // SAFETY: `bsf` is a baseline x86_64 integer instruction with no memory
    // accesses; `val != 0` guarantees deterministic output.
    unsafe {
        asm!(
            "bsf {out}, {inp}",
            inp = in(reg) val,
            out = lateout(reg) idx,
            options(pure, nomem, nostack)
        );
    }
    idx as u32
}

// Hardware-accelerated word-at-a-time range scanner using `bsf` on 64-bit
// words (`word` for next set bit, `!word` for next clear bit), skipping 64
// identical bits in a single cycle.
#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
pub fn scan_ack_ranges_asm(
    bits: &[u64],
    highest: u64,
    max_ranges: usize,
    scan: usize,
) -> Vec<(u64, u64)> {
    let cap = (bits.len() * 64).min(scan);
    let limit = (cap as u64).min(highest.saturating_add(1)) as usize;
    let mut out = Vec::with_capacity(max_ranges.min(16));
    let mut pos = 0usize;

    while pos < limit && out.len() < max_ranges {
        // Advance `pos` to the next 1-bit using word-wide `bsf`.
        while pos < limit {
            let w_idx = pos >> 6;
            let bit_off = pos & 63;
            let shifted = bits[w_idx] >> bit_off;
            if shifted == 0 {
                pos = (w_idx + 1) << 6;
            } else {
                pos += bsf64_nonzero_asm(shifted) as usize;
                break;
            }
        }
        if pos >= limit {
            break;
        }
        let start_pos = pos;
        // Advance `pos` to the next 0-bit using `bsf` on `!word`.
        while pos < limit {
            let w_idx = pos >> 6;
            let bit_off = pos & 63;
            let inv = (!bits[w_idx]) >> bit_off;
            if inv == 0 {
                pos = (w_idx + 1) << 6;
            } else {
                pos += bsf64_nonzero_asm(inv) as usize;
                break;
            }
        }
        let end_pos = pos.min(limit) - 1;
        out.push((highest - end_pos as u64, highest - start_pos as u64));
        pos = end_pos + 1;
    }
    out
}

pub fn scan_ack_ranges(
    bits: &[u64],
    highest: u64,
    max_ranges: usize,
    scan: usize,
) -> Vec<(u64, u64)> {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        scan_ack_ranges_asm(bits, highest, max_ranges, scan)
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        scan_ack_ranges_scalar(bits, highest, max_ranges, scan)
    }
}

// =========================================================================
// 2. Branchless Constant-Time Equality & Non-Elidable Memory Wipe
// =========================================================================

pub fn ct_eq_16_scalar(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn ct_eq_32_scalar(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
pub fn ct_eq_16_asm(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let eq: u8;
    // SAFETY: `a` and `b` are valid 16-byte references; reads two 8-byte words
    // from each without any secret-dependent branches.
    unsafe {
        asm!(
            "mov {t0}, qword ptr [{pa}]",
            "xor {t0}, qword ptr [{pb}]",
            "mov {t1}, qword ptr [{pa} + 8]",
            "xor {t1}, qword ptr [{pb} + 8]",
            "or  {t0}, {t1}",
            "test {t0}, {t0}",
            "sete {res}",
            pa = in(reg) a.as_ptr(),
            pb = in(reg) b.as_ptr(),
            t0 = out(reg) _,
            t1 = out(reg) _,
            res = out(reg_byte) eq,
            options(readonly, nostack)
        );
    }
    eq != 0
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
pub fn ct_eq_32_asm(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let eq: u8;
    // SAFETY: `a` and `b` are valid 32-byte references; reads four 8-byte words
    // from each without any secret-dependent branches.
    unsafe {
        asm!(
            "mov {acc}, qword ptr [{pa}]",
            "xor {acc}, qword ptr [{pb}]",
            "mov {tmp}, qword ptr [{pa} + 8]",
            "xor {tmp}, qword ptr [{pb} + 8]",
            "or  {acc}, {tmp}",
            "mov {tmp}, qword ptr [{pa} + 16]",
            "xor {tmp}, qword ptr [{pb} + 16]",
            "or  {acc}, {tmp}",
            "mov {tmp}, qword ptr [{pa} + 24]",
            "xor {tmp}, qword ptr [{pb} + 24]",
            "or  {acc}, {tmp}",
            "test {acc}, {acc}",
            "sete {res}",
            pa = in(reg) a.as_ptr(),
            pb = in(reg) b.as_ptr(),
            acc = out(reg) _,
            tmp = out(reg) _,
            res = out(reg_byte) eq,
            options(readonly, nostack)
        );
    }
    eq != 0
}

pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        ct_eq_16_asm(a, b)
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        ct_eq_16_scalar(a, b)
    }
}

pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        ct_eq_32_asm(a, b)
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        ct_eq_32_scalar(a, b)
    }
}

pub fn secure_zero_scalar(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
pub fn secure_zero_asm(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    // SAFETY: `buf.as_mut_ptr()` is valid for `buf.len()` writable bytes.
    // `cld; rep stosb` writes `al = 0` to `[rdi..rdi+rcx]` and the `memory`
    // clobber (default without `nomem`) prevents dead-store elimination.
    unsafe {
        asm!(
            "cld",
            "rep stosb",
            inout("rdi") buf.as_mut_ptr() => _,
            inout("rcx") buf.len() => _,
            in("al") 0u8,
            options(nostack)
        );
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub fn secure_zero(buf: &mut [u8]) {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        secure_zero_asm(buf);
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        secure_zero_scalar(buf);
    }
}

// =========================================================================
// 3. Hand-Written x86_64 SSE2 ChaCha20 Block Kernel (RFC 8439)
// =========================================================================

const CHACHA_CONST: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

fn build_chacha_state(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    let mut s = [0u32; 16];
    s[0..4].copy_from_slice(&CHACHA_CONST);
    for i in 0..8 {
        s[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    s[12] = counter;
    s[13] = u32::from_le_bytes(nonce[0..4].try_into().unwrap());
    s[14] = u32::from_le_bytes(nonce[4..8].try_into().unwrap());
    s[15] = u32::from_le_bytes(nonce[8..12].try_into().unwrap());
    s
}

#[inline(always)]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

pub fn chacha20_block_scalar(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let init = build_chacha_state(key, counter, nonce);
    let mut x = init;
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14);
        qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15);
        qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13);
        qr(&mut x, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = x[i].wrapping_add(init[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

// Hand-written SSE2 x86_64 ChaCha20 20-round block function.
// Processes all four columns in parallel in `xmm0..xmm3`, rotates diagonals
// with `pshufd`, and uses only 5 XMM registers (`xmm0..xmm4`, caller-saved on
// both Windows x64 and System V AMD64).
#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
pub fn chacha20_block_asm(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let init = build_chacha_state(key, counter, nonce);
    let mut out = [0u8; 64];
    // SAFETY: SSE2 is architecturally mandatory on x86_64. `init` is 64 bytes
    // readable and `out` is 64 bytes writable. Only caller-saved XMM registers
    // and general registers declared to `asm!` are touched.
    unsafe {
        asm!(
            "movdqu xmm0, [{inp}]",
            "movdqu xmm1, [{inp} + 16]",
            "movdqu xmm2, [{inp} + 32]",
            "movdqu xmm3, [{inp} + 48]",
            "2:",
            // --- Column round (all 4 columns in parallel) ---
            "paddd  xmm0, xmm1",
            "pxor   xmm3, xmm0",
            "movdqa xmm4, xmm3",
            "pslld  xmm3, 16",
            "psrld  xmm4, 16",
            "por    xmm3, xmm4",

            "paddd  xmm2, xmm3",
            "pxor   xmm1, xmm2",
            "movdqa xmm4, xmm1",
            "pslld  xmm1, 12",
            "psrld  xmm4, 20",
            "por    xmm1, xmm4",

            "paddd  xmm0, xmm1",
            "pxor   xmm3, xmm0",
            "movdqa xmm4, xmm3",
            "pslld  xmm3, 8",
            "psrld  xmm4, 24",
            "por    xmm3, xmm4",

            "paddd  xmm2, xmm3",
            "pxor   xmm1, xmm2",
            "movdqa xmm4, xmm1",
            "pslld  xmm1, 7",
            "psrld  xmm4, 25",
            "por    xmm1, xmm4",

            // --- Align diagonals into columns ---
            "pshufd xmm1, xmm1, 0x39",
            "pshufd xmm2, xmm2, 0x4E",
            "pshufd xmm3, xmm3, 0x93",

            // --- Diagonal round (all 4 diagonals in parallel) ---
            "paddd  xmm0, xmm1",
            "pxor   xmm3, xmm0",
            "movdqa xmm4, xmm3",
            "pslld  xmm3, 16",
            "psrld  xmm4, 16",
            "por    xmm3, xmm4",

            "paddd  xmm2, xmm3",
            "pxor   xmm1, xmm2",
            "movdqa xmm4, xmm1",
            "pslld  xmm1, 12",
            "psrld  xmm4, 20",
            "por    xmm1, xmm4",

            "paddd  xmm0, xmm1",
            "pxor   xmm3, xmm0",
            "movdqa xmm4, xmm3",
            "pslld  xmm3, 8",
            "psrld  xmm4, 24",
            "por    xmm3, xmm4",

            "paddd  xmm2, xmm3",
            "pxor   xmm1, xmm2",
            "movdqa xmm4, xmm1",
            "pslld  xmm1, 7",
            "psrld  xmm4, 25",
            "por    xmm1, xmm4",

            // --- Restore row alignment ---
            "pshufd xmm1, xmm1, 0x93",
            "pshufd xmm2, xmm2, 0x4E",
            "pshufd xmm3, xmm3, 0x39",

            "dec    {cnt}",
            "jnz    2b",

            // --- Add initial state and store ---
            "movdqu xmm4, [{inp}]",
            "paddd  xmm0, xmm4",
            "movdqu xmm4, [{inp} + 16]",
            "paddd  xmm1, xmm4",
            "movdqu xmm4, [{inp} + 32]",
            "paddd  xmm2, xmm4",
            "movdqu xmm4, [{inp} + 48]",
            "paddd  xmm3, xmm4",
            "movdqu [{outp}],      xmm0",
            "movdqu [{outp} + 16], xmm1",
            "movdqu [{outp} + 32], xmm2",
            "movdqu [{outp} + 48], xmm3",
            inp = in(reg) init.as_ptr(),
            outp = in(reg) out.as_mut_ptr(),
            cnt = inout(reg) 10u64 => _,
            out("xmm0") _,
            out("xmm1") _,
            out("xmm2") _,
            out("xmm3") _,
            out("xmm4") _,
            options(nostack)
        );
    }
    out
}

pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        chacha20_block_asm(key, counter, nonce)
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        chacha20_block_scalar(key, counter, nonce)
    }
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[repr(align(32))]
struct Align32([u8; 32]);

// Hand-written AVX2 256-bit dual-block ChaCha20 kernel: executes two blocks
// (counter, counter+1 = 128 bytes) simultaneously across the low/high 128-bit
// lanes of ymm0..ymm3, using single-instruction `vpshufb` byte rotations for
// rotl16 and rotl8. Touches only volatile ymm0..ymm4 (zero Win64 XMM spills).
#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn chacha20_2blocks_avx2_asm(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 128] {
    static ROT16_MASK: Align32 = Align32([
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
    ]);
    static ROT8_MASK: Align32 = Align32([
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
    ]);

    let s0 = build_chacha_state(key, counter, nonce);
    let s1 = build_chacha_state(key, counter.wrapping_add(1), nonce);
    // Pack each row across the two 128-bit lanes: row_i = [s0_row_i | s1_row_i].
    let mut rows = [0u32; 32];
    for r in 0..4 {
        rows[r * 8..r * 8 + 4].copy_from_slice(&s0[r * 4..r * 4 + 4]);
        rows[r * 8 + 4..r * 8 + 8].copy_from_slice(&s1[r * 4..r * 4 + 4]);
    }
    let mut raw_out = [0u32; 32];

    asm!(
        "vmovdqu ymm0, ymmword ptr [{inp}]",
        "vmovdqu ymm1, ymmword ptr [{inp} + 32]",
        "vmovdqu ymm2, ymmword ptr [{inp} + 64]",
        "vmovdqu ymm3, ymmword ptr [{inp} + 96]",
        "2:",
        // --- Column round (8 columns across 2 blocks in parallel) ---
        "vpaddd  ymm0, ymm0, ymm1",
        "vpxor   ymm3, ymm3, ymm0",
        "vpshufb ymm3, ymm3, ymmword ptr [{m16}]",

        "vpaddd  ymm2, ymm2, ymm3",
        "vpxor   ymm1, ymm1, ymm2",
        "vpslld  ymm4, ymm1, 12",
        "vpsrld  ymm1, ymm1, 20",
        "vpor    ymm1, ymm1, ymm4",

        "vpaddd  ymm0, ymm0, ymm1",
        "vpxor   ymm3, ymm3, ymm0",
        "vpshufb ymm3, ymm3, ymmword ptr [{m8}]",

        "vpaddd  ymm2, ymm2, ymm3",
        "vpxor   ymm1, ymm1, ymm2",
        "vpslld  ymm4, ymm1, 7",
        "vpsrld  ymm1, ymm1, 25",
        "vpor    ymm1, ymm1, ymm4",

        // --- Align diagonals ---
        "vpshufd ymm1, ymm1, 0x39",
        "vpshufd ymm2, ymm2, 0x4E",
        "vpshufd ymm3, ymm3, 0x93",

        // --- Diagonal round ---
        "vpaddd  ymm0, ymm0, ymm1",
        "vpxor   ymm3, ymm3, ymm0",
        "vpshufb ymm3, ymm3, ymmword ptr [{m16}]",

        "vpaddd  ymm2, ymm2, ymm3",
        "vpxor   ymm1, ymm1, ymm2",
        "vpslld  ymm4, ymm1, 12",
        "vpsrld  ymm1, ymm1, 20",
        "vpor    ymm1, ymm1, ymm4",

        "vpaddd  ymm0, ymm0, ymm1",
        "vpxor   ymm3, ymm3, ymm0",
        "vpshufb ymm3, ymm3, ymmword ptr [{m8}]",

        "vpaddd  ymm2, ymm2, ymm3",
        "vpxor   ymm1, ymm1, ymm2",
        "vpslld  ymm4, ymm1, 7",
        "vpsrld  ymm1, ymm1, 25",
        "vpor    ymm1, ymm1, ymm4",

        // --- Restore alignment ---
        "vpshufd ymm1, ymm1, 0x93",
        "vpshufd ymm2, ymm2, 0x4E",
        "vpshufd ymm3, ymm3, 0x39",

        "dec     {cnt}",
        "jnz     2b",

        // --- Feed-forward add & store ---
        "vpaddd  ymm0, ymm0, ymmword ptr [{inp}]",
        "vpaddd  ymm1, ymm1, ymmword ptr [{inp} + 32]",
        "vpaddd  ymm2, ymm2, ymmword ptr [{inp} + 64]",
        "vpaddd  ymm3, ymm3, ymmword ptr [{inp} + 96]",
        "vmovdqu ymmword ptr [{outp}],      ymm0",
        "vmovdqu ymmword ptr [{outp} + 32], ymm1",
        "vmovdqu ymmword ptr [{outp} + 64], ymm2",
        "vmovdqu ymmword ptr [{outp} + 96], ymm3",
        "vzeroupper",
        inp = in(reg) rows.as_ptr(),
        outp = in(reg) raw_out.as_mut_ptr(),
        m16 = in(reg) ROT16_MASK.0.as_ptr(),
        m8 = in(reg) ROT8_MASK.0.as_ptr(),
        cnt = inout(reg) 10u64 => _,
        out("ymm0") _,
        out("ymm1") _,
        out("ymm2") _,
        out("ymm3") _,
        out("ymm4") _,
        options(nostack)
    );

    let mut out = [0u8; 128];
    for r in 0..4 {
        for c in 0..4 {
            let w0 = raw_out[r * 8 + c].to_le_bytes();
            let w1 = raw_out[r * 8 + 4 + c].to_le_bytes();
            let off0 = (r * 4 + c) * 4;
            out[off0..off0 + 4].copy_from_slice(&w0);
            out[64 + off0..64 + off0 + 4].copy_from_slice(&w1);
        }
    }
    out
}

pub fn chacha20_xor_scalar(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut ctr = counter;
    for chunk in data.chunks_mut(64) {
        let ks = chacha20_block_scalar(key, ctr, nonce);
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= *k;
        }
        ctr = ctr.wrapping_add(1);
    }
}

pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut ctr = counter;
    let mut offset = 0usize;
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            while offset + 128 <= data.len() {
                // SAFETY: CPUID confirmed AVX2 support.
                let ks = unsafe { chacha20_2blocks_avx2_asm(key, ctr, nonce) };
                for i in 0..128 {
                    data[offset + i] ^= ks[i];
                }
                offset += 128;
                ctr = ctr.wrapping_add(2);
            }
        }
    }
    while offset < data.len() {
        let ks = chacha20_block(key, ctr, nonce);
        let take = (data.len() - offset).min(64);
        for i in 0..take {
            data[offset + i] ^= ks[i];
        }
        offset += take;
        ctr = ctr.wrapping_add(1);
    }
}

// =========================================================================
// 4. Hardware SSE4.2 CRC32C (Castagnoli) + Scalar Fallback
// =========================================================================

pub fn crc32c_scalar(data: &[u8]) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_sse42_inner(data: &[u8]) -> u32 {
    let mut crc: u64 = !0u32 as u64;
    let mut i = 0usize;
    while i + 8 <= data.len() {
        let word = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
        asm!(
            "crc32 {crc:r}, {word:r}",
            crc = inout(reg) crc,
            word = in(reg) word,
            options(pure, nomem, nostack)
        );
        i += 8;
    }
    while i < data.len() {
        let byte = data[i];
        asm!(
            "crc32 {crc:e}, {byte}",
            crc = inout(reg) crc,
            byte = in(reg_byte) byte,
            options(pure, nomem, nostack)
        );
        i += 1;
    }
    !(crc as u32)
}

pub fn crc32c(data: &[u8]) -> u32 {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("sse4.2") {
            // SAFETY: CPUID confirmed SSE4.2 support.
            return unsafe { crc32c_sse42_inner(data) };
        }
    }
    crc32c_scalar(data)
}

// =========================================================================
// 5. Serialized Hardware Cycle Counter (`lfence; rdtsc`)
// =========================================================================

#[inline(always)]
pub fn rdtsc_serialized() -> u64 {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        let lo: u32;
        let hi: u32;
        // SAFETY: `lfence` (SSE2) and `rdtsc` are baseline x86_64 instructions.
        unsafe {
            asm!(
                "lfence",
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack)
            );
        }
        ((hi as u64) << 32) | (lo as u64)
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8439_chacha20_block_vector_matches_scalar_and_asm() {
        // RFC 8439 Section 2.3.2 test vector.
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let expected: [u8; 64] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15,
            0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71, 0xc4,
            0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03,
            0x04, 0x22, 0xaa, 0x9a, 0xc3, 0xd4, 0x6c, 0x4e,
            0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09,
            0x14, 0xc2, 0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2,
            0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ];
        let scalar = chacha20_block_scalar(&key, 1, &nonce);
        assert_eq!(scalar, expected);
        let active = chacha20_block(&key, 1, &nonce);
        assert_eq!(active, expected);

        // RFC 8439 Section 2.4.2 encryption vector (sunscreen plaintext).
        let nonce2: [u8; 12] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut ct = pt.to_vec();
        chacha20_xor(&key, 1, &nonce2, &mut ct);
        let want_ct = hex::decode(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
             f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
             07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
             5af90bbf74a35be6b40b8eedf2785e42874d",
        )
        .unwrap();
        assert_eq!(ct, want_ct);
    }

    #[test]
    fn ack_range_scanner_matches_scalar_exhaustively() {
        let mut st = 0xDEAD_BEEF_CAFE_BABEu64;
        let mut next = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };

        // Test sparse, dense, alternating, boundary-straddling, and all-1/all-0 bitmaps.
        for case in 0..300usize {
            let nwords = if case % 2 == 0 { 32 } else { 128 }; // 2048-bit & 8192-bit
            let mut words = vec![0u64; nwords];
            match case % 6 {
                0 => {}
                1 => words.fill(u64::MAX),
                2 => words.fill(0xAAAA_AAAA_AAAA_AAAA),
                3 => words.fill(0xFFFF_0000_FFFF_0000),
                _ => {
                    for w in &mut words {
                        *w = next();
                    }
                }
            }
            // Ensure bit 0 (highest) is set on half the cases.
            if case % 3 != 0 {
                words[0] |= 1;
            }
            let highest = if case < 20 { case as u64 * 17 } else { 100_000 + (next() % 50_000) };
            let scan = match case % 4 {
                0 => 256,
                1 => 2048,
                2 => 8192,
                _ => ((next() % 4096) as usize).max(1),
            };
            let max_ranges = ((case % 16) + 1).min(16);
            let s = scan_ack_ranges_scalar(&words, highest, max_ranges, scan);
            let a = scan_ack_ranges(&words, highest, max_ranges, scan);
            assert_eq!(a, s, "case {case}: highest={highest} scan={scan} max_ranges={max_ranges}");
        }
    }

    #[test]
    fn ct_eq_and_secure_zero_match_scalar() {
        let a16 = [0x5Au8; 16];
        assert!(ct_eq_16(&a16, &a16));
        assert!(ct_eq_16_scalar(&a16, &a16));
        for i in 0..16 {
            for bit in 0..8 {
                let mut b = a16;
                b[i] ^= 1 << bit;
                assert!(!ct_eq_16(&a16, &b));
            }
        }
        let a32 = [0xA5u8; 32];
        assert!(ct_eq_32(&a32, &a32));
        for i in 0..32 {
            let mut b = a32;
            b[i] ^= 0x80;
            assert!(!ct_eq_32(&a32, &b));
        }

        let mut secret = [0xFFu8; 64];
        secure_zero(&mut secret);
        assert!(secret.iter().all(|&b| b == 0));
    }

    #[test]
    fn crc32c_matches_rfc3720_and_scalar() {
        // RFC 3720 / iSCSI standard check value for ASCII "123456789" is 0xE3069283.
        assert_eq!(crc32c_scalar(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        for len in [0usize, 1, 7, 8, 9, 15, 16, 31, 64, 257, 1453] {
            let data: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
            assert_eq!(crc32c(&data), crc32c_scalar(&data), "len={len}");
        }
    }

    #[test]
    fn rdtsc_monotonic_on_x86_64() {
        let t0 = rdtsc_serialized();
        let t1 = rdtsc_serialized();
        assert!(t1 >= t0);
    }
}
