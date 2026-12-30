//! `.tar.xz` support: the XZ container (streams, blocks, index, footer)
//! and its LZMA2 codec, in tree — zero external crates.
//!
//! Ported from a zero-growth streaming design: the LZMA history lives in a
//! dictionary ring sized from the block header, never allocated as a
//! growing window, and every decoded byte flows through it into the
//! caller's output. Filters other than LZMA2 (the optional BCJ
//! executables filters) are rejected with a clear error — real-world
//! `.tar.xz` archives carry plain LZMA2.

use std::io;

const MAX_LIT_STATES: usize = 16;
const PROB_INIT: u16 = 1024;
const NUM_STATES: usize = 12;

/// Hard ceiling on the LZMA dictionary ring:64 MiB is xz's largest
/// sensible preset (`-9`); beyond that the archive is hostile or exotic.
const MAX_DICT: usize = 64 * 1024 * 1024;

/// Errors from the decoder; mapped to [`io::Error`] at the boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XzError {
    UnexpectedEof,
    InvalidMagic,
    InvalidHeader,
    CrcMismatch,
    UnsupportedFilter,
    UnsupportedCheck,
    InvalidLzmaProps,
    InvalidLzmaData,
    DictionaryTooLarge,
    LitStatesExceeded,
}

impl XzError {
    fn msg(self) -> &'static str {
        match self {
            XzError::UnexpectedEof => "truncated xz stream",
            XzError::InvalidMagic => "not an xz stream",
            XzError::InvalidHeader => "corrupt xz header",
            XzError::CrcMismatch => "xz checksum mismatch",
            XzError::UnsupportedFilter => "unsupported xz filter (only LZMA2 is implemented)",
            XzError::UnsupportedCheck => "unsupported xz check type",
            XzError::InvalidLzmaProps => "invalid LZMA properties",
            XzError::InvalidLzmaData => "corrupt LZMA2 data",
            XzError::DictionaryTooLarge => "xz dictionary larger than 64 MiB",
            XzError::LitStatesExceeded => "LZMA literal states exceed the limit",
        }
    }
}

type Result<T> = std::result::Result<T, XzError>;

fn io_err(e: XzError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.msg())
}

/// Does this look like an XZ stream? (`FD 37 7A 58 5A 00`)
pub fn is_xz(data: &[u8]) -> bool {
    data.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00])
}

/// Decompress a whole `.xz` stream (multiple concatenated streams are
/// fine) and return the raw bytes — the tar reader takes over from here.
pub fn decompress(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len().saturating_mul(4).min(32 << 20));
    decode(data, &mut out).map_err(io_err)?;
    Ok(out)
}

// --- incremental checks ----------------------------------------------------

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if (c & 1) != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

const CRC64_TABLE: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u64;
        let mut k = 0;
        while k < 8 {
            c = if (c & 1) != 0 {
                0xC96C_5795_D787_0F42 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

enum RunningCheck {
    None,
    Crc32(u32),
    Crc64(u64),
    Sha256Skip,
}

impl RunningCheck {
    fn new(check_type: u8) -> Result<Self> {
        match check_type {
            0x00 => Ok(Self::None),
            0x01 => Ok(Self::Crc32(0xFFFF_FFFF)),
            0x04 => Ok(Self::Crc64(0xFFFF_FFFF_FFFF_FFFF)),
            0x0A => Ok(Self::Sha256Skip),
            _ => Err(XzError::UnsupportedCheck),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Crc32(state) => {
                for &b in data {
                    *state = CRC32_TABLE[((*state ^ (b as u32)) & 0xFF) as usize] ^ (*state >> 8);
                }
            }
            Self::Crc64(state) => {
                for &b in data {
                    *state = CRC64_TABLE[((*state ^ (b as u64)) & 0xFF) as usize] ^ (*state >> 8);
                }
            }
            Self::None | Self::Sha256Skip => {}
        }
    }

    fn verify_and_advance(&self, input: &[u8], pos: &mut usize) -> Result<()> {
        match *self {
            Self::None => Ok(()),
            Self::Crc32(state) => {
                if *pos + 4 > input.len() {
                    return Err(XzError::UnexpectedEof);
                }
                let expected = read_u32_le(input, *pos);
                *pos += 4;
                if !state != expected {
                    return Err(XzError::CrcMismatch);
                }
                Ok(())
            }
            Self::Crc64(state) => {
                if *pos + 8 > input.len() {
                    return Err(XzError::UnexpectedEof);
                }
                let expected = read_u64_le(input, *pos);
                *pos += 8;
                if !state != expected {
                    return Err(XzError::CrcMismatch);
                }
                Ok(())
            }
            Self::Sha256Skip => {
                if *pos + 32 > input.len() {
                    return Err(XzError::UnexpectedEof);
                }
                *pos += 32;
                Ok(())
            }
        }
    }
}

#[inline]
fn read_u16_be(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
#[inline]
fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
fn read_u32_be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

// --- circular dictionary ring ----------------------------------------------

struct DictRing<'a> {
    buf: &'a mut [u8],
    dict_size: usize,
    total_written: usize,
    write_idx: usize,
    read_idx: usize,
}

impl<'a> DictRing<'a> {
    fn new(buf: &'a mut [u8], dict_size: usize) -> Result<Self> {
        let effective_dict = dict_size.max(4096);
        if buf.len() < effective_dict {
            return Err(XzError::InvalidLzmaData);
        }
        Ok(Self {
            buf,
            dict_size: effective_dict,
            total_written: 0,
            write_idx: 0,
            read_idx: 0,
        })
    }

    #[inline]
    fn reset_history(&mut self) {
        self.total_written = 0;
    }

    #[inline]
    fn lookback(&self, dist: usize) -> Result<u8> {
        if dist == 0 || dist > self.total_written || dist > self.dict_size {
            return Err(XzError::InvalidLzmaData);
        }
        let idx = if self.write_idx >= dist {
            self.write_idx - dist
        } else {
            self.buf.len() - (dist - self.write_idx)
        };
        Ok(self.buf[idx])
    }

    #[inline]
    fn push_byte<F: FnMut(&[u8]) -> Result<()>>(&mut self, b: u8, flush: &mut F) -> Result<()> {
        self.buf[self.write_idx] = b;
        self.write_idx += 1;
        if self.write_idx == self.buf.len() {
            self.write_idx = 0;
        }
        self.total_written = self.total_written.saturating_add(1);

        if self.write_idx == self.read_idx {
            self.flush_pending(flush)?;
        }
        Ok(())
    }

    fn flush_pending<F: FnMut(&[u8]) -> Result<()>>(&mut self, flush: &mut F) -> Result<()> {
        if self.read_idx < self.write_idx {
            flush(&self.buf[self.read_idx..self.write_idx])?;
            self.read_idx = self.write_idx;
        } else if self.read_idx > self.write_idx
            || (self.read_idx == self.write_idx && self.total_written > 0)
        {
            // wrapped around: flush [read_idx..end], then [0..write_idx)
            if self.read_idx < self.buf.len() {
                flush(&self.buf[self.read_idx..])?;
            }
            if self.write_idx > 0 {
                flush(&self.buf[..self.write_idx])?;
            }
            self.read_idx = self.write_idx;
        }
        Ok(())
    }
}

// --- range decoder ----------------------------------------------------------

struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        if data.len() < 5 || data[0] != 0 {
            return Err(XzError::InvalidLzmaData);
        }
        Ok(Self {
            data,
            pos: 5,
            range: 0xFFFF_FFFF,
            code: read_u32_be(data, 1),
        })
    }

    #[inline]
    fn normalize(&mut self) -> Result<()> {
        if self.range < (1 << 24) {
            if self.pos >= self.data.len() {
                return Err(XzError::UnexpectedEof);
            }
            self.range <<= 8;
            self.code = (self.code << 8) | (self.data[self.pos] as u32);
            self.pos += 1;
        }
        Ok(())
    }

    fn decode_bit(&mut self, prob: &mut u16) -> Result<u32> {
        self.normalize()?;
        let bound = (self.range >> 11) * (*prob as u32);
        if self.code < bound {
            self.range = bound;
            *prob += (2048 - *prob) >> 5;
            Ok(0)
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob -= *prob >> 5;
            Ok(1)
        }
    }

    fn decode_direct_bits(&mut self, mut num_bits: u32) -> Result<u32> {
        let mut res = 0;
        while num_bits > 0 {
            self.normalize()?;
            self.range >>= 1;
            self.code = self.code.wrapping_sub(self.range);
            let t = 0u32.wrapping_sub(self.code >> 31);
            self.code = self.code.wrapping_add(self.range & t);
            res = (res << 1) | t.wrapping_add(1);
            num_bits -= 1;
        }
        Ok(res)
    }

    fn decode_bittree(&mut self, probs: &mut [u16], num_bits: u32) -> Result<u32> {
        let mut m = 1usize;
        for _ in 0..num_bits {
            m = (m << 1) | (self.decode_bit(&mut probs[m])? as usize);
        }
        Ok((m as u32) - (1 << num_bits))
    }

    fn decode_reverse_bittree(&mut self, probs: &mut [u16], num_bits: u32) -> Result<u32> {
        let mut m = 1usize;
        let mut symbol = 0u32;
        for i in 0..num_bits {
            let bit = self.decode_bit(&mut probs[m])?;
            m = (m << 1) | (bit as usize);
            symbol |= bit << i;
        }
        Ok(symbol)
    }
}

// --- length decoder ---------------------------------------------------------

struct LenDecoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; 16],
    mid: [[u16; 8]; 16],
    high: [u16; 256],
}

impl LenDecoder {
    const fn new() -> Self {
        Self {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: [[PROB_INIT; 8]; 16],
            mid: [[PROB_INIT; 8]; 16],
            high: [PROB_INIT; 256],
        }
    }

    fn reset(&mut self) {
        self.choice = PROB_INIT;
        self.choice2 = PROB_INIT;
        self.low = [[PROB_INIT; 8]; 16];
        self.mid = [[PROB_INIT; 8]; 16];
        self.high = [PROB_INIT; 256];
    }

    fn decode(&mut self, rc: &mut RangeDecoder, pos_state: usize) -> Result<u32> {
        if rc.decode_bit(&mut self.choice)? == 0 {
            rc.decode_bittree(&mut self.low[pos_state], 3)
        } else if rc.decode_bit(&mut self.choice2)? == 0 {
            Ok(8 + rc.decode_bittree(&mut self.mid[pos_state], 3)?)
        } else {
            Ok(16 + rc.decode_bittree(&mut self.high, 8)?)
        }
    }
}

// --- LZMA2 decoder state ----------------------------------------------------

struct LzmaState {
    lc: u32,
    lp: u32,
    pb: u32,
    state: usize,
    rep: [u32; 4],
    is_match: [[u16; 16]; NUM_STATES],
    is_rep: [u16; NUM_STATES],
    is_rep_g0: [u16; NUM_STATES],
    is_rep_g1: [u16; NUM_STATES],
    is_rep_g2: [u16; NUM_STATES],
    is_rep0_long: [[u16; 16]; NUM_STATES],
    pos_slot: [[u16; 64]; 4],
    pos_decoders: [u16; 115],
    align: [u16; 16],
    len_dec: LenDecoder,
    rep_len_dec: LenDecoder,
    lit_probs: [[u16; 0x300]; MAX_LIT_STATES],
}

impl LzmaState {
    fn new() -> Self {
        Self {
            lc: 3,
            lp: 0,
            pb: 2,
            state: 0,
            rep: [0; 4],
            is_match: [[PROB_INIT; 16]; NUM_STATES],
            is_rep: [PROB_INIT; NUM_STATES],
            is_rep_g0: [PROB_INIT; NUM_STATES],
            is_rep_g1: [PROB_INIT; NUM_STATES],
            is_rep_g2: [PROB_INIT; NUM_STATES],
            is_rep0_long: [[PROB_INIT; 16]; NUM_STATES],
            pos_slot: [[PROB_INIT; 64]; 4],
            pos_decoders: [PROB_INIT; 115],
            align: [PROB_INIT; 16],
            len_dec: LenDecoder::new(),
            rep_len_dec: LenDecoder::new(),
            lit_probs: [[PROB_INIT; 0x300]; MAX_LIT_STATES],
        }
    }

    fn reset(&mut self, props: u8) -> Result<()> {
        if props >= 9 * 5 * 5 {
            return Err(XzError::InvalidLzmaProps);
        }
        self.lc = (props % 9) as u32;
        let rem = props / 9;
        self.lp = (rem % 5) as u32;
        self.pb = (rem / 5) as u32;
        self.reset_state()
    }

    fn reset_state(&mut self) -> Result<()> {
        let num_lit_states = 1usize << (self.lc + self.lp);
        if num_lit_states > MAX_LIT_STATES {
            return Err(XzError::LitStatesExceeded);
        }
        self.state = 0;
        self.rep = [0; 4];
        self.is_match = [[PROB_INIT; 16]; NUM_STATES];
        self.is_rep = [PROB_INIT; NUM_STATES];
        self.is_rep_g0 = [PROB_INIT; NUM_STATES];
        self.is_rep_g1 = [PROB_INIT; NUM_STATES];
        self.is_rep_g2 = [PROB_INIT; NUM_STATES];
        self.is_rep0_long = [[PROB_INIT; 16]; NUM_STATES];
        self.pos_slot = [[PROB_INIT; 64]; 4];
        self.pos_decoders = [PROB_INIT; 115];
        self.align = [PROB_INIT; 16];
        self.len_dec.reset();
        self.rep_len_dec.reset();
        for p in self.lit_probs.iter_mut().take(num_lit_states) {
            *p = [PROB_INIT; 0x300];
        }
        Ok(())
    }

    fn decode_chunk_ring<F: FnMut(&[u8]) -> Result<()>>(
        &mut self,
        comp: &[u8],
        ring: &mut DictRing,
        uncomp_len: usize,
        flush: &mut F,
    ) -> Result<()> {
        let mut rc = RangeDecoder::new(comp)?;
        let pos_mask = (1u32 << self.pb) - 1;
        let lp_mask = (1u32 << self.lp) - 1;
        let mut produced = 0usize;

        while produced < uncomp_len {
            let pos = ring.total_written as u32;
            let pos_state = (pos & pos_mask) as usize;

            if rc.decode_bit(&mut self.is_match[self.state][pos_state])? == 0 {
                // literal
                let prev_byte = if ring.total_written == 0 {
                    0
                } else {
                    ring.lookback(1)?
                };
                let lit_idx = (((pos & lp_mask) << self.lc)
                    + ((prev_byte as u32) >> (8 - self.lc))) as usize;
                let probs = &mut self.lit_probs[lit_idx];

                let mut symbol = 1u32;
                if self.state >= 7 {
                    // matched literal: reuse the last match's byte pattern
                    let match_dist = (self.rep[0] as usize) + 1;
                    let mut match_byte = ring.lookback(match_dist).unwrap_or(0);
                    while symbol < 0x100 {
                        let match_bit = ((match_byte >> 7) & 1) as u32;
                        match_byte <<= 1;
                        let bit = rc
                            .decode_bit(&mut probs[((1 + match_bit) << 8) as usize + symbol as usize])?;
                        symbol = (symbol << 1) | bit;
                        if match_bit != bit {
                            break;
                        }
                    }
                }
                while symbol < 0x100 {
                    symbol = (symbol << 1) | rc.decode_bit(&mut probs[symbol as usize])?;
                }
                ring.push_byte((symbol - 0x100) as u8, flush)?;
                produced += 1;
                self.state = match self.state {
                    0..=3 => 0,
                    4..=9 => self.state - 3,
                    _ => self.state - 6,
                };
            } else {
                // match
                let len: u32;
                if rc.decode_bit(&mut self.is_rep[self.state])? == 1 {
                    // repeated match
                    if rc.decode_bit(&mut self.is_rep_g0[self.state])? == 0 {
                        if rc.decode_bit(&mut self.is_rep0_long[self.state][pos_state])? == 0 {
                            self.state = if self.state < 7 { 9 } else { 11 };
                            let b = ring.lookback((self.rep[0] as usize) + 1)?;
                            ring.push_byte(b, flush)?;
                            produced += 1;
                            continue;
                        }
                    } else {
                        let dist = if rc.decode_bit(&mut self.is_rep_g1[self.state])? == 0 {
                            self.rep[1]
                        } else {
                            let d = if rc.decode_bit(&mut self.is_rep_g2[self.state])? == 0 {
                                self.rep[2]
                            } else {
                                let d3 = self.rep[3];
                                self.rep[3] = self.rep[2];
                                d3
                            };
                            self.rep[2] = self.rep[1];
                            d
                        };
                        self.rep[1] = self.rep[0];
                        self.rep[0] = dist;
                    }
                    len = self.rep_len_dec.decode(&mut rc, pos_state)? + 2;
                    self.state = if self.state < 7 { 8 } else { 11 };
                } else {
                    // new match
                    self.rep[3] = self.rep[2];
                    self.rep[2] = self.rep[1];
                    self.rep[1] = self.rep[0];
                    len = self.len_dec.decode(&mut rc, pos_state)? + 2;
                    self.state = if self.state < 7 { 7 } else { 10 };

                    let len_state = (len - 2).min(3) as usize;
                    let slot = rc.decode_bittree(&mut self.pos_slot[len_state], 6)?;
                    if slot >= 4 {
                        let num_direct_bits = (slot >> 1) - 1;
                        let mut dist = (2 | (slot & 1)) << num_direct_bits;
                        if slot < 14 {
                            let offset = (dist as usize) - (slot as usize);
                            dist += rc.decode_reverse_bittree(
                                &mut self.pos_decoders[offset..],
                                num_direct_bits,
                            )?;
                        } else {
                            dist += rc.decode_direct_bits(num_direct_bits - 4)? << 4;
                            dist += rc.decode_reverse_bittree(&mut self.align, 4)?;
                        }
                        self.rep[0] = dist;
                    } else {
                        self.rep[0] = slot;
                    }
                }

                let dist = (self.rep[0] as usize) + 1;
                for _ in 0..len {
                    if produced >= uncomp_len {
                        break;
                    }
                    let b = ring.lookback(dist)?;
                    ring.push_byte(b, flush)?;
                    produced += 1;
                }
            }
        }
        Ok(())
    }
}

// --- container parsing ------------------------------------------------------

fn read_vli(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut num = 0u64;
    let mut shift = 0;
    loop {
        if *pos >= data.len() {
            return Err(XzError::UnexpectedEof);
        }
        let b = data[*pos];
        *pos += 1;
        num |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(num);
        }
        shift += 7;
        if shift > 63 {
            return Err(XzError::InvalidHeader);
        }
    }
}

const XZ_HEADER_MAGIC: [u8; 6] = [0xFD, b'7', b'z', b'X', b'Z', 0x00];
const XZ_FOOTER_MAGIC: [u8; 2] = [b'Y', b'Z'];

fn decode(xz_bytes: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut pos = 0;
    let mut lzma_state = LzmaState::new();

    while pos < xz_bytes.len() {
        // padding between concatenated streams
        while pos + 4 <= xz_bytes.len() && xz_bytes[pos..pos + 4] == [0, 0, 0, 0] {
            pos += 4;
        }
        if pos >= xz_bytes.len() {
            break;
        }

        // --- stream header ---
        if pos + 12 > xz_bytes.len() {
            return Err(XzError::UnexpectedEof);
        }
        if xz_bytes[pos..pos + 6] != XZ_HEADER_MAGIC {
            return Err(XzError::InvalidMagic);
        }
        let stream_flags = &xz_bytes[pos + 6..pos + 8];
        if stream_flags[0] != 0 || (stream_flags[1] & 0xF0) != 0 {
            return Err(XzError::InvalidHeader);
        }
        let check_type = stream_flags[1] & 0x0F;
        if crc32_bytes(stream_flags) != read_u32_le(xz_bytes, pos + 8) {
            return Err(XzError::CrcMismatch);
        }
        pos += 12;

        // --- blocks until the index ---
        loop {
            if pos >= xz_bytes.len() {
                return Err(XzError::UnexpectedEof);
            }
            let header_size_byte = xz_bytes[pos];
            if header_size_byte == 0x00 {
                break; // index follows
            }

            let block_header_size = (header_size_byte as usize + 1) * 4;
            if pos + block_header_size > xz_bytes.len() {
                return Err(XzError::UnexpectedEof);
            }
            let header_bytes = &xz_bytes[pos..pos + block_header_size - 4];
            if crc32_bytes(header_bytes) != read_u32_le(xz_bytes, pos + block_header_size - 4) {
                return Err(XzError::CrcMismatch);
            }

            let mut hpos = 1;
            let block_flags = header_bytes[hpos];
            hpos += 1;

            let num_filters = ((block_flags & 0x03) + 1) as usize;
            if (block_flags & 0x40) != 0 {
                let _ = read_vli(header_bytes, &mut hpos)?;
            }
            if (block_flags & 0x80) != 0 {
                let _ = read_vli(header_bytes, &mut hpos)?;
            }

            let mut dict_size = 0usize;
            for f_idx in 0..num_filters {
                let filter_id = read_vli(header_bytes, &mut hpos)?;
                let props_size = read_vli(header_bytes, &mut hpos)? as usize;
                if hpos + props_size > header_bytes.len() {
                    return Err(XzError::InvalidHeader);
                }
                let props = &header_bytes[hpos..hpos + props_size];
                hpos += props_size;

                if f_idx != num_filters - 1 || filter_id != 0x21 {
                    // BCJ and friends: rejected rather than mis-decoded
                    return Err(XzError::UnsupportedFilter);
                }
                if props.len() != 1 {
                    return Err(XzError::InvalidHeader);
                }
                let bits = props[0] & 0x3F;
                if bits > 40 {
                    return Err(XzError::InvalidHeader);
                }
                dict_size = if bits == 40 {
                    u32::MAX as usize
                } else {
                    (2 | ((bits & 1) as usize)) << (bits / 2 + 11)
                };
            }
            if dict_size > MAX_DICT {
                return Err(XzError::DictionaryTooLarge);
            }

            pos += block_header_size;

            // one dictionary ring per block, sized from the header
            let mut dict = vec![0u8; dict_size.max(4096)];
            let mut ring = DictRing::new(&mut dict, dict_size)?;
            let mut running_check = RunningCheck::new(check_type)?;

            let mut flush = |slice: &[u8]| -> Result<()> {
                running_check.update(slice);
                out.extend_from_slice(slice);
                Ok(())
            };

            // --- LZMA2 chunks ---
            let mut lzma_pos = 0;
            let block_payload = &xz_bytes[pos..];
            loop {
                if lzma_pos >= block_payload.len() {
                    return Err(XzError::UnexpectedEof);
                }
                let ctrl = block_payload[lzma_pos];
                lzma_pos += 1;

                if ctrl == 0x00 {
                    break; // end of block
                } else if ctrl == 0x01 || ctrl == 0x02 {
                    // uncompressed chunk; 0x01 also resets the decoder
                    if ctrl == 0x01 {
                        lzma_state.reset(0)?;
                        ring.reset_history();
                    }
                    if lzma_pos + 2 > block_payload.len() {
                        return Err(XzError::UnexpectedEof);
                    }
                    let uncomp_len = (read_u16_be(block_payload, lzma_pos) as usize) + 1;
                    lzma_pos += 2;
                    if lzma_pos + uncomp_len > block_payload.len() {
                        return Err(XzError::UnexpectedEof);
                    }
                    for &b in &block_payload[lzma_pos..lzma_pos + uncomp_len] {
                        ring.push_byte(b, &mut flush)?;
                    }
                    lzma_pos += uncomp_len;
                } else if (ctrl & 0x80) != 0 {
                    // compressed chunk
                    let reset_mode = (ctrl >> 5) & 0x03;
                    if lzma_pos + 4 > block_payload.len() {
                        return Err(XzError::UnexpectedEof);
                    }
                    let uncomp_len = (((ctrl & 0x1F) as usize) << 16)
                        + (read_u16_be(block_payload, lzma_pos) as usize)
                        + 1;
                    let comp_len = (read_u16_be(block_payload, lzma_pos + 2) as usize) + 1;
                    lzma_pos += 4;

                    if reset_mode >= 2 {
                        if lzma_pos >= block_payload.len() {
                            return Err(XzError::UnexpectedEof);
                        }
                        let props = block_payload[lzma_pos];
                        lzma_pos += 1;
                        if reset_mode == 3 {
                            ring.reset_history();
                        }
                        lzma_state.reset(props)?;
                    }
                    if lzma_pos + comp_len > block_payload.len() {
                        return Err(XzError::UnexpectedEof);
                    }
                    lzma_state.decode_chunk_ring(
                        &block_payload[lzma_pos..lzma_pos + comp_len],
                        &mut ring,
                        uncomp_len,
                        &mut flush,
                    )?;
                    lzma_pos += comp_len;
                } else {
                    return Err(XzError::InvalidLzmaData);
                }
            }

            // drain the ring, then verify the block's check
            ring.flush_pending(&mut flush)?;
            drop(ring);
            drop(flush);
            pos += lzma_pos;
            let pad = (4 - (lzma_pos % 4)) % 4;
            if pos + pad > xz_bytes.len() {
                return Err(XzError::UnexpectedEof);
            }
            pos += pad;

            running_check.verify_and_advance(xz_bytes, &mut pos)?;
        }

        // --- index ---
        let index_start = pos;
        pos += 1; // index indicator (0x00)
        let num_records = read_vli(xz_bytes, &mut pos)?;
        for _ in 0..num_records {
            let _ = read_vli(xz_bytes, &mut pos)?; // unpadded size
            let _ = read_vli(xz_bytes, &mut pos)?; // uncompressed size
        }
        let idx_pad = (4 - ((pos - index_start) % 4)) % 4;
        pos += idx_pad;
        if pos + 4 > xz_bytes.len() {
            return Err(XzError::UnexpectedEof);
        }
        if crc32_bytes(&xz_bytes[index_start..pos]) != read_u32_le(xz_bytes, pos) {
            return Err(XzError::CrcMismatch);
        }
        pos += 4;

        // --- stream footer ---
        if pos + 12 > xz_bytes.len() {
            return Err(XzError::UnexpectedEof);
        }
        if crc32_bytes(&xz_bytes[pos + 4..pos + 10]) != read_u32_le(xz_bytes, pos) {
            return Err(XzError::CrcMismatch);
        }
        if &xz_bytes[pos + 8..pos + 10] != stream_flags
            || xz_bytes[pos + 10..pos + 12] != XZ_FOOTER_MAGIC
        {
            return Err(XzError::InvalidHeader);
        }
        pos += 12;
    }

    Ok(())
}

fn crc32_bytes(data: &[u8]) -> u32 {
    let mut state = 0xFFFF_FFFFu32;
    for &b in data {
        state = CRC32_TABLE[((state ^ (b as u32)) & 0xFF) as usize] ^ (state >> 8);
    }
    !state
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xz(name: &str) -> &'static [u8] {
        match name {
            "demo.tar.xz" => include_bytes!("../tests/fixtures/demo.tar.xz"),
            "demo.tar.bz2" => include_bytes!("../tests/fixtures/demo.tar.bz2"),
            "sample.txt.xz" => include_bytes!("../tests/fixtures/sample.txt.xz"),
            "sample.txt" => include_bytes!("../tests/fixtures/sample.txt"),
            other => panic!("unknown fixture {other}"),
        }
    }

    #[test]
    fn recognises_the_magic_only() {
        assert!(is_xz(xz("sample.txt.xz")));
        assert!(!is_xz(b"hello world"));
        assert!(!is_xz(&[0x1f, 0x8b, 0x08, 0x00]));
    }

    #[test]
    fn decodes_reference_stream() {
        let got = decompress(xz("sample.txt.xz")).expect("decode");
        assert_eq!(got, xz("sample.txt"));
    }

    #[test]
    fn xz_and_bzip2_agree_on_the_same_tar() {
        // the two codecs must produce byte-identical tar bytes from the
        // committed fixture pair
        let from_xz = decompress(xz("demo.tar.xz")).expect("xz decode");
        let from_bz2 = crate::bzip2::decompress(xz("demo.tar.bz2")).expect("bz2 decode");
        assert_eq!(from_xz, from_bz2);
        assert!(crate::tar::is_tar(&from_xz));
    }

    fn stress(name: &str) -> &'static [u8] {
        match name {
            "bin" => include_bytes!("../tests/fixtures/stress.bin"),
            "xz" => include_bytes!("../tests/fixtures/stress.xz"),
            "none" => include_bytes!("../tests/fixtures/stress-none.xz"),
            "crc32" => include_bytes!("../tests/fixtures/stress-crc32.xz"),
            "sha" => include_bytes!("../tests/fixtures/stress-sha.xz"),
            "p9" => include_bytes!("../tests/fixtures/stress-p9.xz"),
            "mb" => include_bytes!("../tests/fixtures/stress-mb.xz"),
            "2stream" => include_bytes!("../tests/fixtures/stress-2stream.xz"),
            "bcj" => include_bytes!("../tests/fixtures/stress-bcj.xz"),
            other => panic!("unknown fixture {other}"),
        }
    }

    #[test]
    fn every_check_type_and_layout_decodes_byte_identically() {
        // generated with liblzma (python) and the xz CLI: CRC64/CRC32/
        // SHA256/none checks, a 64 MiB dictionary (the cap's exact edge),
        // many small blocks, and two concatenated streams — all must
        // reproduce the original payload exactly
        let orig = stress("bin");
        for name in ["xz", "none", "crc32", "sha", "p9", "mb", "2stream"] {
            let got = decompress(stress(name)).expect(name);
            assert_eq!(got.len(), orig.len(), "{name}: length");
            assert!(got == orig, "{name}: payload differs");
        }
    }

    #[test]
    fn bcj_filter_is_rejected_not_misdecoded() {
        let err = decompress(stress("bcj")).expect_err("must reject");
        assert!(err.to_string().contains("filter"), "err: {err}");
    }

    #[test]
    fn rejects_garbage_and_truncation() {
        assert!(matches!(
            decompress(b"not an xz file at all"),
            Err(e) if e.to_string() == "not an xz stream"
        ));
        let cut = &xz("sample.txt.xz")[..20];
        assert!(decompress(cut).is_err(), "truncated stream must fail");
        let mut flipped = xz("sample.txt.xz").to_vec();
        let n = flipped.len();
        flipped[n - 3] ^= 0xFF; // corrupt the footer CRC
        assert!(matches!(
            decompress(&flipped),
            Err(e) if e.to_string() == "xz checksum mismatch"
        ));
    }
}
