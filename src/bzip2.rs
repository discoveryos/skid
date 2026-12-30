//! Minimal bzip2 decompressor — zero external dependencies.
//!
//! Decodes a whole `.bz2` stream: Huffman blocks, MTF + RUNA/RUNB run
//! lengths, inverse BWT, RLE1 expansion and both CRCs. Randomised blocks
//! (removed from bzip2 years ago) are rejected rather than decoded.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BzError {
    /// Not a bzip2 stream (bad magic or block size).
    BadHeader,
    /// Structurally invalid stream.
    Data,
    /// Input ended in the middle of the stream.
    Truncated,
    /// A stored CRC did not match the decoded data.
    Crc,
}

impl fmt::Display for BzError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BzError::BadHeader => "not a bzip2 stream",
            BzError::Data => "corrupt bzip2 stream",
            BzError::Truncated => "bzip2 stream truncated",
            BzError::Crc => "bzip2 checksum mismatch",
        })
    }
}

impl std::error::Error for BzError {}

impl From<BzError> for std::io::Error {
    fn from(e: BzError) -> Self {
        std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
    }
}

/// Cheap sniff used by the archive dispatcher.
pub fn is_bzip2(data: &[u8]) -> bool {
    data.len() > 4 && data[0] == b'B' && data[1] == b'Z' && data[2] == b'h' && (0x31..=0x39).contains(&data[3])
}

// ---------------------------------------------------------------------------
// CRC-32 as used by bzip2: 0x04C11DB7, MSB-first, init/final all-ones.
// (Different from the reflected CRC-32 gzip uses in `codec`.)
// ---------------------------------------------------------------------------

const fn bz_crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000_0000 != 0 { (c << 1) ^ 0x04C1_1DB7 } else { c << 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

const BZ_CRC: [u32; 256] = bz_crc_table();


#[inline]
fn crc_byte(crc: u32, b: u8) -> u32 {
    (crc << 8) ^ BZ_CRC[(((crc >> 24) ^ b as u32) & 0xff) as usize]
}

// ---------------------------------------------------------------------------
// Bit reader (MSB first, as bzip2's `GET_BIT`/`GET_BITS` do)
// ---------------------------------------------------------------------------

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    cur: u32,
    left: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader { data, pos: 0, cur: 0, left: 0 }
    }

    #[inline]
    fn bit(&mut self) -> Result<u32, BzError> {
        if self.left == 0 {
            if self.pos >= self.data.len() {
                return Err(BzError::Truncated);
            }
            self.cur = self.data[self.pos] as u32;
            self.pos += 1;
            self.left = 8;
        }
        self.left -= 1;
        Ok((self.cur >> self.left) & 1)
    }

    fn bits(&mut self, n: u32) -> Result<u32, BzError> {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.bit()?;
        }
        Ok(v)
    }

    #[inline]
    fn byte(&mut self) -> Result<u8, BzError> {
        Ok(self.bits(8)? as u8)
    }

    fn u32_be(&mut self) -> Result<u32, BzError> {
        self.bits(32)
    }
}

// ---------------------------------------------------------------------------
// Canonical Huffman decode tables (BZ2_hbCreateDecodeTables)
// ---------------------------------------------------------------------------

const MAX_CODE_LEN: usize = 23;
const MAX_ALPHA: usize = 258;
const G_SIZE: u32 = 50;
const MAX_SELECTORS: usize = 18002;

struct Tables {
    limit: [i32; MAX_CODE_LEN],
    base: [i32; MAX_CODE_LEN],
    perm: [u16; MAX_ALPHA],
    min_len: u32,
    alpha: usize,
}

fn make_tables(len: &[u8], min_len: u32, max_len: u32, alpha: usize) -> Tables {
    let mut t = Tables {
        limit: [0; MAX_CODE_LEN],
        base: [0; MAX_CODE_LEN],
        perm: [0; MAX_ALPHA],
        min_len,
        alpha,
    };

    let mut pp = 0usize;
    for i in min_len..=max_len {
        for (j, &l) in len.iter().enumerate().take(alpha) {
            if l as u32 == i {
                t.perm[pp] = j as u16;
                pp += 1;
            }
        }
    }
    for i in 0..alpha {
        t.base[len[i] as usize + 1] += 1;
    }
    for i in 1..MAX_CODE_LEN {
        t.base[i] += t.base[i - 1];
    }
    let mut vec = 0i32;
    for i in min_len..=max_len {
        vec += t.base[i as usize + 1] - t.base[i as usize];
        t.limit[i as usize] = vec - 1;
        vec <<= 1;
    }
    for i in min_len + 1..=max_len {
        t.base[i as usize] = ((t.limit[i as usize - 1] + 1) << 1) - t.base[i as usize];
    }
    t
}

/// Per-block symbol reader: selector group state + Huffman tables.
struct Symbols {
    selector: Vec<u8>,
    tables: Vec<Tables>,
    group_no: i32,
    group_pos: u32,
    g_sel: usize,
}

impl Symbols {
    fn next(&mut self, br: &mut BitReader) -> Result<u32, BzError> {
        if self.group_pos == 0 {
            self.group_no += 1;
            if self.group_no as usize >= self.selector.len() {
                return Err(BzError::Data);
            }
            self.group_pos = G_SIZE;
            self.g_sel = self.selector[self.group_no as usize] as usize;
        }
        self.group_pos -= 1;

        let t = &self.tables[self.g_sel];
        let mut zn = t.min_len;
        let mut zvec = br.bits(zn)?;
        loop {
            if zn > 20 {
                return Err(BzError::Data);
            }
            if (zvec as i32) <= t.limit[zn as usize] {
                break;
            }
            zn += 1;
            zvec = (zvec << 1) | br.bit()?;
        }
        let idx = (zvec as i32) - t.base[zn as usize];
        if idx < 0 || idx as usize >= t.alpha {
            return Err(BzError::Data);
        }
        Ok(t.perm[idx as usize] as u32)
    }
}

// ---------------------------------------------------------------------------
// Decompression
// ---------------------------------------------------------------------------

/// Decompress a complete bzip2 stream.
pub fn decompress(input: &[u8]) -> Result<Vec<u8>, BzError> {
    let mut br = BitReader::new(input);

    if br.byte()? != 0x42 || br.byte()? != 0x5A || br.byte()? != 0x68 {
        return Err(BzError::BadHeader);
    }
    let level = br.byte()?;
    if !(0x31..=0x39).contains(&level) {
        return Err(BzError::BadHeader);
    }
    let nblock_max = 100_000 * (level - 0x30) as usize;

    let mut out: Vec<u8> = Vec::new();
    let mut combined: u32 = 0;

    loop {
        let b0 = br.byte()?;
        if b0 == 0x17 {
            // stream trailer: 0x17 0x72 0x45 0x38 0x50 0x90 + combined CRC
            for &want in &[0x72u8, 0x45, 0x38, 0x50, 0x90] {
                if br.byte()? != want {
                    return Err(BzError::Data);
                }
            }
            if br.u32_be()? != combined {
                return Err(BzError::Crc);
            }
            return Ok(out);
        }
        if b0 != 0x31 {
            return Err(BzError::Data);
        }
        for &want in &[0x41u8, 0x59, 0x26, 0x53, 0x59] {
            if br.byte()? != want {
                return Err(BzError::Data);
            }
        }
        let stored_crc = br.u32_be()?;
        if br.bit()? == 1 {
            // randomised blocks are never produced by modern bzip2
            return Err(BzError::Data);
        }
        let orig_ptr = br.bits(24)? as usize;

        // --- symbol map -------------------------------------------------
        let mut in_use16 = [false; 16];
        for f in in_use16.iter_mut() {
            *f = br.bit()? == 1;
        }
        let mut in_use = [false; 256];
        for i in 0..16 {
            if in_use16[i] {
                for j in 0..16 {
                    in_use[i * 16 + j] = br.bit()? == 1;
                }
            }
        }
        let mut seq_to_unseq = [0u8; 256];
        let mut n_in_use = 0usize;
        for (i, &u) in in_use.iter().enumerate() {
            if u {
                seq_to_unseq[n_in_use] = i as u8;
                n_in_use += 1;
            }
        }
        if n_in_use == 0 {
            return Err(BzError::Data);
        }
        let alpha = n_in_use + 2;
        let eob = n_in_use + 1;

        // --- selector groups -------------------------------------------
        let n_groups = br.bits(3)? as usize;
        if !(2..=6).contains(&n_groups) {
            return Err(BzError::Data);
        }
        let mut n_selectors = br.bits(15)? as usize;
        if n_selectors == 0 {
            return Err(BzError::Data);
        }
        let mut selector_mtf = Vec::with_capacity(n_selectors);
        for _ in 0..n_selectors {
            let mut j = 0usize;
            loop {
                if br.bit()? == 0 {
                    break;
                }
                j += 1;
                if j >= n_groups {
                    return Err(BzError::Data);
                }
            }
            selector_mtf.push(j);
        }
        if n_selectors > MAX_SELECTORS {
            n_selectors = MAX_SELECTORS;
        }
        let mut pos = vec![0u8; n_groups];
        for (i, p) in pos.iter_mut().enumerate() {
            *p = i as u8;
        }
        let mut selector = vec![0u8; n_selectors];
        for i in 0..n_selectors {
            let v = selector_mtf[i] as usize;
            let tmp = pos[v];
            let mut k = v;
            while k > 0 {
                pos[k] = pos[k - 1];
                k -= 1;
            }
            pos[0] = tmp;
            selector[i] = tmp;
        }

        // --- code tables -------------------------------------------------
        let mut tables = Vec::with_capacity(n_groups);
        for _ in 0..n_groups {
            let mut curr = br.bits(5)? as i32;
            let mut len = vec![0u8; alpha];
            for slot in len.iter_mut() {
                loop {
                    if curr < 1 || curr > 20 {
                        return Err(BzError::Data);
                    }
                    if br.bit()? == 0 {
                        break;
                    }
                    if br.bit()? == 1 {
                        curr -= 1;
                    } else {
                        curr += 1;
                    }
                }
                *slot = curr as u8;
            }
            let min_len = *len.iter().min().unwrap_or(&1) as u32;
            let max_len = *len.iter().max().unwrap_or(&1) as u32;
            tables.push(make_tables(&len, min_len, max_len, alpha));
        }
        let mut syms = Symbols {
            selector,
            tables,
            group_no: -1,
            group_pos: 0,
            g_sel: 0,
        };

        // --- MTF / RUNA-RUNB decode → BWT output ------------------------
        let mut tt: Vec<u32> = Vec::with_capacity(nblock_max);
        let mut unzftab = [0u32; 256];
        let mut mtf: Vec<u8> = (0..=255u8).collect();
        let mut nblock = 0usize;
        let mut sym = syms.next(&mut br)?;

        while sym != eob as u32 {
            if sym == 0 || sym == 1 {
                // run of the current front-of-list byte, RUNA/RUNB encoded
                let mut es: i64 = -1;
                let mut n: i64 = 1;
                loop {
                    if n >= 2 * 1024 * 1024 {
                        return Err(BzError::Data);
                    }
                    if sym == 0 {
                        es += n;
                    } else {
                        es += 2 * n;
                    }
                    n *= 2;
                    sym = syms.next(&mut br)?;
                    if sym != 0 && sym != 1 {
                        break;
                    }
                }
                es += 1;
                if es <= 0 {
                    return Err(BzError::Data);
                }
                let uc = seq_to_unseq[mtf[0] as usize];
                let es = es as usize;
                if nblock + es > nblock_max {
                    return Err(BzError::Data);
                }
                unzftab[uc as usize] += es as u32;
                tt.resize(nblock + es, uc as u32);
                nblock += es;
                continue;
            }

            let idx = (sym - 1) as usize;
            if idx >= 256 {
                return Err(BzError::Data);
            }
            let front = mtf[idx];
            mtf.copy_within(0..idx, 1);
            mtf[0] = front;
            let uc = seq_to_unseq[front as usize];
            if nblock >= nblock_max {
                return Err(BzError::Data);
            }
            unzftab[uc as usize] += 1;
            tt.push(uc as u32);
            nblock += 1;
            sym = syms.next(&mut br)?;
        }

        if nblock == 0 || orig_ptr >= nblock {
            return Err(BzError::Data);
        }

        // --- inverse BWT (pointer reversal over cftab) -------------------
        let mut cftab = [0u32; 257];
        for i in 1..=256 {
            cftab[i] = unzftab[i - 1];
        }
        for i in 1..=256 {
            cftab[i] += cftab[i - 1];
        }
        for i in 0..nblock {
            let uc = (tt[i] & 0xff) as usize;
            let p = cftab[uc] as usize;
            if p >= nblock {
                return Err(BzError::Data);
            }
            tt[p] |= (i as u32) << 8;
            cftab[uc] += 1;
        }
        let mut tpos = tt[orig_ptr] >> 8;

        // --- RLE1 expansion + block CRC ---------------------------------
        let mut produced = 0usize;
        let mut next_byte = || -> Option<u8> {
            if produced >= nblock {
                return None;
            }
            let cell = tt[tpos as usize];
            tpos = cell >> 8;
            produced += 1;
            Some((cell & 0xff) as u8)
        };

        let mut crc: u32 = 0xFFFF_FFFF;
        let mut pend: Option<(u8, usize)> = None;
        let mut carry: Option<u8> = None;
        loop {
            if let Some((ch, len)) = pend.take() {
                for _ in 0..len {
                    out.push(ch);
                    crc = crc_byte(crc, ch);
                }
            }
            let ch = match carry.take() {
                Some(c) => c,
                None => match next_byte() {
                    None => break,
                    Some(b) => b,
                },
            };
            // Grow the run while the next byte still matches `ch`. After four
            // identical bytes bzip2 stores a repeat count instead of data.
            let mut k1 = match next_byte() {
                None => {
                    pend = Some((ch, 1));
                    continue;
                }
                Some(b) => b,
            };
            if k1 != ch {
                pend = Some((ch, 1));
                carry = Some(k1);
                continue;
            }
            k1 = match next_byte() {
                None => {
                    pend = Some((ch, 2));
                    continue;
                }
                Some(b) => b,
            };
            if k1 != ch {
                pend = Some((ch, 2));
                carry = Some(k1);
                continue;
            }
            k1 = match next_byte() {
                None => {
                    pend = Some((ch, 3));
                    continue;
                }
                Some(b) => b,
            };
            if k1 != ch {
                pend = Some((ch, 3));
                carry = Some(k1);
                continue;
            }
            let count = match next_byte() {
                None => {
                    pend = Some((ch, 4));
                    continue;
                }
                Some(b) => b,
            };
            pend = Some((ch, count as usize + 4));
            if let Some(b) = next_byte() {
                carry = Some(b);
            }
        }

        let block_crc = !crc; // BZ_FINALISE_CRC
        if block_crc != stored_crc {
            return Err(BzError::Crc);
        }
        combined = combined.rotate_left(1) ^ block_crc;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_bzip2() {
        assert!(!is_bzip2(b"hello world"));
        assert!(is_bzip2(b"BZh91AY&SY"));
        assert!(matches!(decompress(b"nope"), Err(BzError::Truncated | BzError::BadHeader)));
    }

    #[test]
    fn decodes_reference_stream() {
        // `bzip2 -9` over b"bzip2 test payload\n" repeated, committed as a
        // fixture so the test never shells out.
        let raw = include_bytes!("../tests/fixtures/sample.txt.bz2");
        let expect = include_str!("../tests/fixtures/sample.txt");
        let got = decompress(raw).expect("decode");
        assert_eq!(String::from_utf8(got).unwrap(), expect);
    }

    #[test]
    fn detects_corruption() {
        let mut raw = include_bytes!("../tests/fixtures/sample.txt.bz2").to_vec();
        raw[20] ^= 0x40;
        assert!(decompress(&raw).is_err());
    }

    #[test]
    fn decodes_binary_payload() {
        // 4 KiB of pseudo-random bytes: exercises long Huffman codes and the
        // inverse BWT on non-text data.
        let raw = include_bytes!("../tests/fixtures/blob.bin.bz2");
        let mut expect = Vec::with_capacity(4096);
        let mut x: u32 = 0x1234_5678;
        for _ in 0..4096 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            expect.push((x >> 24) as u8);
        }
        assert_eq!(decompress(raw).unwrap(), expect);
    }
}
