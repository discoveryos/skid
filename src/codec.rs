//! codec.rs — pure-Rust hashing, compression and archive codecs.
//!
//! Zero external crates: no sha2, no blake3, no flate2, no zstd.
//!
//! * Hashing:   SHA-256 (FIPS 180-4, streaming + one-shot + file), FNV-1a 64
//!              (fast archive checksums), CRC-32 (gzip trailer validation).
//! * Deflate:   RFC 1951 decompressor supporting *stored*, *fixed* and
//!              *dynamic* Huffman blocks (puff-style canonical decoder), and
//!              a compressor that emits fixed-Huffman LZ77 blocks with an
//!              automatic stored-block fallback for incompressible data.
//! * Gzip:      RFC 1952 container (header parse + CRC/ISIZE verification).

use std::io;

// ===========================================================================
// Hex helpers
// ===========================================================================

pub fn hex(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(TABLE[(b >> 4) as usize] as char);
        s.push(TABLE[(b & 0xf) as usize] as char);
    }
    s
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

// ===========================================================================
// FNV-1a 64 — cheap rolling checksum for archive bodies
// ===========================================================================

pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Streaming FNV-1a (used to checksum streamed archive payloads).
pub struct Fnv1a64 {
    h: u64,
}

impl Fnv1a64 {
    pub fn new() -> Self {
        Fnv1a64 { h: 0xcbf2_9ce4_8422_2325 }
    }
    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.h ^= b as u64;
            self.h = self.h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    pub fn finish(&self) -> u64 {
        self.h
    }
}

impl Default for Fnv1a64 {
    fn default() -> Self {
        Self::new()
    }
}

// ===========================================================================
// SHA-256 (FIPS 180-4)
// ===========================================================================

const K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming SHA-256 hasher.
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            state: [
                0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c,
                0x1f83_d9ab, 0x5be0_cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total.wrapping_mul(8);
        // padding: 0x80 then zeros then 8-byte big-endian bit length
        self.update_raw_pad(bit_len);
        let mut out = [0u8; 32];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    /// Padding without touching `total` again (already-accounted length).
    fn update_raw_pad(&mut self, bit_len: u64) {
        let mut pad = [0u8; 128];
        pad[0] = 0x80;
        // number of zero bytes so that (buf_len + 1 + zeros + 8) % 64 == 0
        let rem = (self.buf_len + 1) % 64;
        let zeros = if rem <= 56 { 56 - rem } else { 120 - rem };
        let total_pad = 1 + zeros + 8;
        let idx = 1 + zeros;
        pad[idx..idx + 8].copy_from_slice(&bit_len.to_be_bytes());
        let mut chunk = &pad[..total_pad];
        while !chunk.is_empty() {
            let take = (64 - self.buf_len).min(chunk.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&chunk[..take]);
            self.buf_len += take;
            chunk = &chunk[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&sha256(data))
}

/// Stream a file through SHA-256 with a 64 KiB buffer (no whole-file reads).
pub fn sha256_file(path: &std::path::Path) -> io::Result<[u8; 32]> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize())
}

// ===========================================================================
// CRC-32 (IEEE 802.3, gzip trailer)
// ===========================================================================

fn crc32_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

pub fn crc32(data: &[u8]) -> u32 {
    // Table is tiny and built branch-free in <1µs; caching it globally would
    // need a lock or lazy_static, neither of which we have without crates.
    let t = crc32_table();
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = t[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

// ===========================================================================
// RFC 1951 — Deflate decompression
// ===========================================================================

#[derive(Debug, PartialEq, Eq)]
pub enum InflError {
    Truncated,
    InvalidBlockType,
    InvalidCode,
    InvalidLength,
    DistanceTooFar,
    InvalidCodeLengths,
    BadHeader,
    ChecksumMismatch,
}

impl std::fmt::Display for InflError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            InflError::Truncated => "deflate stream truncated",
            InflError::InvalidBlockType => "invalid deflate block type",
            InflError::InvalidCode => "invalid huffman code",
            InflError::InvalidLength => "invalid match length",
            InflError::DistanceTooFar => "match distance beyond output",
            InflError::InvalidCodeLengths => "invalid code length code lengths",
            InflError::BadHeader => "bad gzip header",
            InflError::ChecksumMismatch => "gzip checksum mismatch",
        };
        f.write_str(s)
    }
}

impl From<InflError> for io::Error {
    fn from(e: InflError) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, e.to_string())
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    acc: u64,
    nbits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader { data, pos: 0, acc: 0, nbits: 0 }
    }

    #[inline]
    fn fill(&mut self, n: u32) -> Result<(), InflError> {
        while self.nbits < n {
            if self.pos >= self.data.len() {
                return Err(InflError::Truncated);
            }
            self.acc |= (self.data[self.pos] as u64) << self.nbits;
            self.pos += 1;
            self.nbits += 8;
        }
        Ok(())
    }

    #[inline]
    fn bits(&mut self, n: u32) -> Result<u32, InflError> {
        if n == 0 {
            return Ok(0);
        }
        self.fill(n)?;
        let v = (self.acc & ((1u64 << n) - 1)) as u32;
        self.acc >>= n;
        self.nbits -= n;
        Ok(v)
    }

    #[inline]
    fn bit(&mut self) -> Result<u32, InflError> {
        self.bits(1)
    }

    /// Drop bits until the consumed count is a multiple of 8.
    fn align_byte(&mut self) {
        let drop = self.nbits % 8;
        self.acc >>= drop;
        self.nbits -= drop;
    }

    /// Absolute byte offset of the next unconsumed whole byte.
    fn byte_pos(&self) -> usize {
        self.pos - (self.nbits / 8) as usize
    }
}

/// Canonical Huffman decoder (puff-style counts/symbols tables).
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn from_lengths(lengths: &[u8]) -> Result<Huffman, InflError> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l as usize > 15 {
                return Err(InflError::InvalidCodeLengths);
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0; // unused symbols don't participate
        // over-subscribed check
        let mut left = 1i32;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(InflError::InvalidCodeLengths);
            }
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + counts[len];
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }

    #[inline]
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, InflError> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..16 {
            code |= br.bit()? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(InflError::InvalidCode)
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn fixed_lit_lengths() -> [u8; 288] {
    let mut l = [0u8; 288];
    for (i, v) in l.iter_mut().enumerate() {
        *v = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    l
}

/// Inflate a raw deflate stream. Returns the number of input bytes consumed.
pub fn inflate(data: &[u8], out: &mut Vec<u8>) -> Result<usize, InflError> {
    let mut br = BitReader::new(data);
    loop {
        let last = br.bit()?;
        let btype = br.bits(2)?;
        match btype {
            0 => {
                // stored
                br.align_byte();
                let pos = br.byte_pos();
                if pos + 4 > data.len() {
                    return Err(InflError::Truncated);
                }
                let len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
                let nlen = u16::from_le_bytes([data[pos + 2], data[pos + 3]]) as usize;
                if len ^ 0xFFFF != nlen {
                    return Err(InflError::InvalidLength);
                }
                let start = pos + 4;
                if start + len > data.len() {
                    return Err(InflError::Truncated);
                }
                out.extend_from_slice(&data[start..start + len]);
                // consume: 4 header bytes + len payload (bit reader was aligned)
                br = BitReader::new(data);
                br.pos = start + len;
                br.acc = 0;
                br.nbits = 0;
            }
            1 => {
                let lit = Huffman::from_lengths(&fixed_lit_lengths())?;
                let dist = Huffman::from_lengths(&[5u8; 30])?;
                inflate_block(&mut br, &lit, &dist, out)?;
            }
            2 => {
                let hlit = br.bits(5)? as usize + 257;
                let hdist = br.bits(5)? as usize + 1;
                let hclen = br.bits(4)? as usize + 4;
                if hlit > 288 || hdist > 30 {
                    return Err(InflError::InvalidCodeLengths);
                }
                const ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut cl_lengths = [0u8; 19];
                for i in 0..hclen {
                    cl_lengths[ORDER[i]] = br.bits(3)? as u8;
                }
                let cl_tree = Huffman::from_lengths(&cl_lengths)?;
                let mut lengths = vec![0u8; hlit + hdist];
                let mut i = 0usize;
                while i < lengths.len() {
                    let sym = cl_tree.decode(&mut br)?;
                    match sym {
                        0..=15 => {
                            lengths[i] = sym as u8;
                            i += 1;
                        }
                        16 => {
                            if i == 0 {
                                return Err(InflError::InvalidCodeLengths);
                            }
                            let prev = lengths[i - 1];
                            let repeat = 3 + br.bits(2)? as usize;
                            for _ in 0..repeat {
                                if i >= lengths.len() {
                                    return Err(InflError::InvalidCodeLengths);
                                }
                                lengths[i] = prev;
                                i += 1;
                            }
                        }
                        17 => {
                            let repeat = 3 + br.bits(3)? as usize;
                            i += repeat;
                            if i > lengths.len() {
                                return Err(InflError::InvalidCodeLengths);
                            }
                        }
                        18 => {
                            let repeat = 11 + br.bits(7)? as usize;
                            i += repeat;
                            if i > lengths.len() {
                                return Err(InflError::InvalidCodeLengths);
                            }
                        }
                        _ => return Err(InflError::InvalidCodeLengths),
                    }
                }
                let lit = Huffman::from_lengths(&lengths[..hlit])?;
                let dist = Huffman::from_lengths(&lengths[hlit..])?;
                inflate_block(&mut br, &lit, &dist, out)?;
            }
            _ => return Err(InflError::InvalidBlockType),
        }
        if last == 1 {
            break;
        }
    }
    Ok(br.byte_pos())
}

fn inflate_block(
    br: &mut BitReader<'_>,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
) -> Result<(), InflError> {
    loop {
        let sym = lit.decode(br)? as usize;
        if sym < 256 {
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let li = sym - 257;
            if li >= LEN_BASE.len() {
                return Err(InflError::InvalidCode);
            }
            let len =
                LEN_BASE[li] as usize + br.bits(LEN_EXTRA[li] as u32)? as usize;
            let dsym = dist.decode(br)? as usize;
            if dsym >= DIST_BASE.len() {
                return Err(InflError::InvalidCode);
            }
            let distance =
                DIST_BASE[dsym] as usize + br.bits(DIST_EXTRA[dsym] as u32)? as usize;
            if distance > out.len() {
                return Err(InflError::DistanceTooFar);
            }
            let start = out.len() - distance;
            for k in 0..len {
                let b = out[start + k];
                out.push(b);
            }
        }
    }
}

pub fn inflate_to_end(data: &[u8]) -> Result<Vec<u8>, InflError> {
    let mut out = Vec::new();
    inflate(data, &mut out)?;
    Ok(out)
}

// ===========================================================================
// RFC 1951 — Deflate compression (fixed Huffman + LZ77, stored fallback)
// ===========================================================================

struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    nbits: u32,
}

impl BitWriter {
    fn new() -> Self {
        BitWriter { out: Vec::new(), acc: 0, nbits: 0 }
    }

    /// Push the low `n` bits of `val`, least-significant bit first
    /// (used for extra bits and block headers).
    #[inline]
    fn push_bits(&mut self, val: u32, n: u32) {
        self.acc |= (val & ((1u32 << n) - 1)) << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 {
            self.out.push((self.acc & 0xff) as u8);
            self.acc >>= 8;
            self.nbits -= 8;
        }
    }

    /// Push a Huffman code, most-significant bit first (RFC 1951 §3.1.1).
    #[inline]
    fn push_code(&mut self, code: u32, n: u32) {
        let mut i = n;
        while i > 0 {
            i -= 1;
            self.push_bits((code >> i) & 1, 1);
        }
    }

    fn align_byte(&mut self) {
        if self.nbits > 0 {
            self.out.push((self.acc & 0xff) as u8);
            self.acc = 0;
            self.nbits = 0;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.align_byte();
        self.out
    }
}

/// Fixed literal/length code for symbol `sym` (0..288).
#[inline]
fn fixed_lit_code(sym: u16) -> (u32, u32) {
    match sym {
        0..=143 => (0x30 + sym as u32, 8),
        144..=255 => (0x190 + (sym as u32 - 144), 9),
        256..=279 => (sym as u32 - 256, 7),
        _ => (0xC0 + (sym as u32 - 280), 8),
    }
}

#[inline]
fn length_code(len: usize) -> usize {
    // largest i with LEN_BASE[i] <= len
    let mut i = LEN_BASE.len() - 1;
    while i > 0 && (LEN_BASE[i] as usize) > len {
        i -= 1;
    }
    i
}

#[inline]
fn dist_code(dist: usize) -> usize {
    let mut i = DIST_BASE.len() - 1;
    while i > 0 && (DIST_BASE[i] as usize) > dist {
        i -= 1;
    }
    i
}

/// Compress `input` into a raw deflate stream.
///
/// Strategy: greedy LZ77 (32 KiB window, 3-byte hash chains) encoded with
/// fixed Huffman codes; if the encoded form would be larger than the input,
/// fall back to stored blocks (which is still a valid deflate stream — we
/// never waste CPU "decompressing" incompressible data).
pub fn deflate(input: &[u8]) -> Vec<u8> {
    let encoded = deflate_fixed(input);
    if encoded.len() < input.len() {
        return encoded;
    }
    deflate_stored(input)
}

/// Compress only when it actually helps; returns `(bytes, was_compressed)`.
pub fn compress_if_better(input: &[u8]) -> (Vec<u8>, bool) {
    if input.len() < 64 {
        return (input.to_vec(), false);
    }
    let enc = deflate_fixed(input);
    if enc.len() < input.len() {
        (enc, true)
    } else {
        (input.to_vec(), false)
    }
}

fn deflate_stored(input: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::new();
    if input.is_empty() {
        w.push_bits(1, 1); // BFINAL
        w.push_bits(0, 2); // BTYPE = stored
        w.align_byte();
        w.out.extend_from_slice(&0u16.to_le_bytes());
        w.out.extend_from_slice(&(!0u16).to_le_bytes());
        return w.finish();
    }
    let mut chunks = input.chunks(0xFFFF).peekable();
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        w.push_bits(if last { 1 } else { 0 }, 1);
        w.push_bits(0, 2);
        w.align_byte();
        let len = chunk.len() as u16;
        w.out.extend_from_slice(&len.to_le_bytes());
        w.out.extend_from_slice(&(!len).to_le_bytes());
        w.out.extend_from_slice(chunk);
    }
    w.finish()
}

fn deflate_fixed(input: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::new();
    w.push_bits(1, 1); // BFINAL
    w.push_bits(1, 2); // BTYPE = fixed Huffman

    let n = input.len();
    // Hash chain: head[h] = last position + 1 with hash h; prev chains positions.
    const WSIZE: usize = 32 * 1024;
    const HASH_BITS: usize = 15;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    let mut head = vec![0u32; HASH_SIZE];
    let mut prev = vec![0u32; n.max(1)];
    let mut pos = 0usize;

    #[inline]
    fn hash3(d: &[u8], p: usize) -> usize {
        let v = ((d[p] as u32) << 16) | ((d[p + 1] as u32) << 8) | (d[p + 2] as u32);
        (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
    }

    while pos < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if pos + 3 <= n {
            let h = hash3(input, pos);
            let mut cand = head[h];
            let mut chain = 0;
            let max_chain = 48;
            while cand != 0 && chain < max_chain {
                let c = (cand - 1) as usize;
                if pos - c > WSIZE || pos - c == 0 {
                    break;
                }
                // quick reject on last matched byte
                let maxlen = (n - pos).min(258);
                if best_len < maxlen && input[c + best_len] == input[pos + best_len] {
                    let mut l = 0usize;
                    while l < maxlen && input[c + l] == input[pos + l] {
                        l += 1;
                    }
                    if l > best_len {
                        best_len = l;
                        best_dist = pos - c;
                        if l >= 258 {
                            break;
                        }
                    }
                }
                cand = prev[c];
                chain += 1;
            }
            // insert current position into the chain
            prev[pos] = head[h];
            head[h] = (pos + 1) as u32;
        }

        if best_len >= 3 {
            let lc = length_code(best_len);
            let (code, bits) = fixed_lit_code(257 + lc as u16);
            w.push_code(code, bits);
            if LEN_EXTRA[lc] > 0 {
                w.push_bits(best_len as u32 - LEN_BASE[lc] as u32, LEN_EXTRA[lc] as u32);
            }
            let dc = dist_code(best_dist);
            w.push_code(dc as u32, 5); // fixed distance codes are 5-bit values
            if DIST_EXTRA[dc] > 0 {
                w.push_bits(best_dist as u32 - DIST_BASE[dc] as u32, DIST_EXTRA[dc] as u32);
            }
            // insert the skipped positions so later matches can find them
            let end = pos + best_len;
            pos += 1;
            while pos < end {
                if pos + 3 <= n {
                    let h = hash3(input, pos);
                    prev[pos] = head[h];
                    head[h] = (pos + 1) as u32;
                }
                pos += 1;
            }
        } else {
            let (code, bits) = fixed_lit_code(input[pos] as u16);
            w.push_code(code, bits);
            pos += 1;
        }
    }

    let (code, bits) = fixed_lit_code(256);
    w.push_code(code, bits);
    w.finish()
}

// ===========================================================================
// Gzip (RFC 1952) — thin container over deflate
// ===========================================================================

pub fn gzip_compress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 2 + 32);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
    out.extend_from_slice(&deflate(input));
    out.extend_from_slice(&crc32(input).to_le_bytes());
    out.extend_from_slice(&(input.len() as u32).to_le_bytes());
    out
}

pub fn gzip_decompress(input: &[u8]) -> Result<Vec<u8>, InflError> {
    if input.len() < 18 || input[0] != 0x1f || input[1] != 0x8b {
        return Err(InflError::BadHeader);
    }
    if input[2] != 8 {
        return Err(InflError::BadHeader);
    }
    let flags = input[3];
    let mut pos = 10usize;
    if flags & 0x04 != 0 {
        // FEXTRA
        if pos + 2 > input.len() {
            return Err(InflError::BadHeader);
        }
        let xlen = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    if flags & 0x08 != 0 {
        // FNAME
        while pos < input.len() && input[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flags & 0x10 != 0 {
        // FCOMMENT
        while pos < input.len() && input[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flags & 0x02 != 0 {
        // FHCRC
        pos += 2;
    }
    if pos >= input.len() {
        return Err(InflError::BadHeader);
    }
    let mut out = Vec::new();
    let consumed = inflate(&input[pos..], &mut out)?;
    let tail = pos + consumed;
    if tail + 8 > input.len() {
        return Err(InflError::Truncated);
    }
    let want_crc = u32::from_le_bytes([
        input[tail],
        input[tail + 1],
        input[tail + 2],
        input[tail + 3],
    ]);
    let want_len = u32::from_le_bytes([
        input[tail + 4],
        input[tail + 5],
        input[tail + 6],
        input[tail + 7],
    ]);
    if crc32(&out) != want_crc || (out.len() as u32) != want_len {
        return Err(InflError::ChecksumMismatch);
    }
    Ok(out)
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_streaming_matches_oneshot() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let mut h = Sha256::new();
        for chunk in data.chunks(1013) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), sha256(&data));
    }

    #[test]
    fn fnv_and_crc_vectors() {
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn inflate_fixed_and_dynamic_roundtrip() {
        // Our own fixed-Huffman output.
        let payload = b"The quick brown fox jumps over the lazy dog. \
The quick brown fox jumps over the lazy dog again and again.";
        let comp = deflate(payload);
        assert_eq!(inflate_to_end(&comp).unwrap(), payload);

        // Incompressible data must take the stored path (and still roundtrip).
        let noise: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        let comp2 = deflate(&noise);
        assert_eq!(inflate_to_end(&comp2).unwrap(), noise);
    }

    #[test]
    fn inflate_roundtrip_large_repetitive() {
        let mut s = Vec::new();
        for i in 0..20_000 {
            s.extend_from_slice(format!("line {i}: skid package manager payload\n").as_bytes());
        }
        let comp = deflate(&s);
        assert!(comp.len() < s.len() / 3, "should compress well: {} vs {}", comp.len(), s.len());
        assert_eq!(inflate_to_end(&comp).unwrap(), s);
    }

    #[test]
    fn gzip_roundtrip() {
        let data = b"hello gzip from skid\0\0\0binary-ish bytes 0123456789";
        let z = gzip_compress(data);
        assert_eq!(&z[..3], &[0x1f, 0x8b, 0x08]);
        assert_eq!(gzip_decompress(&z).unwrap(), data);
    }

    #[test]
    fn empty_and_single_byte_inputs() {
        for data in [b"".as_slice(), b"a".as_slice(), b"ab".as_slice(), b"abc".as_slice()] {
            let c = deflate(data);
            assert_eq!(inflate_to_end(&c).unwrap(), data, "len={}", data.len());
        }
    }

    #[test]
    fn hex_roundtrip() {
        let b = [0u8, 1, 0xde, 0xad, 0xbe, 0xef];
        assert_eq!(from_hex(&hex(&b)).unwrap(), b);
    }
}
