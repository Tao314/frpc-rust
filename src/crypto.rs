// MD5, SHA1, PBKDF2, AES-128-CFB, CRC32C, snappy framing. Std only.

pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
    const K: [u32; 64] = [
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391];
    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    let mut msg = data.to_vec();
    let bitlen = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for i in 0..16 { m[i] = u32::from_le_bytes([chunk[4*i],chunk[4*i+1],chunk[4*i+2],chunk[4*i+3]]); }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5*i + 1) % 16),
                2 => (b ^ c ^ d, (3*i + 5) % 16),
                _ => (c ^ (b | !d), (7*i) % 16),
            };
            let tmp = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d; d = c; c = b;
            b = b.wrapping_add(tmp.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a); b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c); d0 = d0.wrapping_add(d);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] { for byte in v.to_le_bytes() { out.push_str(&format!("{:02x}", byte)); } }
    out
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    let bitlen = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 { w[i] = u32::from_be_bytes([chunk[4*i],chunk[4*i+1],chunk[4*i+2],chunk[4*i+3]]); }
        for i in 16..80 { w[i] = (w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16]).rotate_left(1); }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(w[i]);
            e = d; d = c; c = b.rotate_left(30); b = a; a = tmp;
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d); h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for i in 0..5 { out[4*i..4*i+4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut k = [0u8; 64];
    if key.len() > 64 { k[..20].copy_from_slice(&sha1(key)); } else { k[..key.len()].copy_from_slice(key); }
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(data);
    let ih = sha1(&inner);
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&ih);
    sha1(&outer)
}

// frp golib: pbkdf2.Key(token, "crypto", 64, 16, sha1)
pub fn derive_key(token: &[u8]) -> [u8; 16] {
    let mut data = b"frp".to_vec();
    data.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha1(token, &data);
    let mut t = u;
    for _ in 1..64 {
        u = hmac_sha1(token, &u);
        for i in 0..20 { t[i] ^= u[i]; }
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&t[..16]);
    out
}

// AES-128 encrypt block (CFB only needs encrypt)
pub struct Aes { rk: [[u8; 16]; 11] }

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    while b != 0 {
        if b & 1 != 0 { r ^= a; }
        a = if a & 0x80 != 0 { (a << 1) ^ 0x1b } else { a << 1 };
        b >>= 1;
    }
    r
}
fn sbox(x: u8) -> u8 {
    use std::sync::OnceLock;
    static TABLE: OnceLock<[u8; 256]> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u8; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let x = i as u8;
            let mut inv = 0u8;
            if x != 0 { for j in 1..=255u16 { if gf_mul(x, j as u8) == 1 { inv = j as u8; break; } } }
            let mut s = inv;
            for k in 1..5 { s ^= inv.rotate_left(k); }
            *slot = s ^ 0x63;
        }
        t
    });
    table[x as usize]
}

impl Aes {
    pub fn new(key: &[u8; 16]) -> Self {
        let mut rk = [[0u8; 16]; 11];
        rk[0] = *key;
        let mut rcon = 1u8;
        for round in 1..11 {
            let prev = rk[round - 1];
            let mut w = [0u8; 16];
            // first word
            w[0] = prev[0] ^ sbox(prev[13]) ^ rcon;
            w[1] = prev[1] ^ sbox(prev[14]);
            w[2] = prev[2] ^ sbox(prev[15]);
            w[3] = prev[3] ^ sbox(prev[12]);
            for i in 4..16 { w[i] = prev[i] ^ w[i - 4]; }
            rk[round] = w;
            rcon = gf_mul(rcon, 2);
        }
        Aes { rk }
    }
    pub fn encrypt(&self, block: &mut [u8; 16]) {
        let mut s = *block;
        for i in 0..16 { s[i] ^= self.rk[0][i]; }
        for round in 1..11 {
            for i in 0..16 { s[i] = sbox(s[i]); }
            // ShiftRows (column-major state: index = row + 4*col)
            let t = s;
            for r in 0..4 { for c in 0..4 { s[r + 4*c] = t[r + 4*((c + r) % 4)]; } }
            if round < 10 {
                for c in 0..4 {
                    let a = [s[4*c], s[4*c+1], s[4*c+2], s[4*c+3]];
                    s[4*c]   = gf_mul(a[0],2) ^ gf_mul(a[1],3) ^ a[2] ^ a[3];
                    s[4*c+1] = a[0] ^ gf_mul(a[1],2) ^ gf_mul(a[2],3) ^ a[3];
                    s[4*c+2] = a[0] ^ a[1] ^ gf_mul(a[2],2) ^ gf_mul(a[3],3);
                    s[4*c+3] = gf_mul(a[0],3) ^ a[1] ^ a[2] ^ gf_mul(a[3],2);
                }
            }
            for i in 0..16 { s[i] ^= self.rk[round][i]; }
        }
        *block = s;
    }
}

pub struct Cfb {
    aes: Aes,
    state: [u8; 16], // previous ciphertext block (or IV)
    ks: [u8; 16],
    pos: usize, // 16 = need new keystream block
    encrypt: bool,
}
impl Cfb {
    pub fn new(key: &[u8; 16], iv: [u8; 16], encrypt: bool) -> Self {
        Cfb { aes: Aes::new(key), state: iv, ks: [0; 16], pos: 16, encrypt }
    }
    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.pos == 16 {
                self.ks = self.state;
                self.aes.encrypt(&mut self.ks);
                self.pos = 0;
            }
            let input = *b;
            *b ^= self.ks[self.pos];
            // CFB128: state is ciphertext; update bytewise into a shift register is
            // wrong for CFB128 segment=128: feedback is whole block. We buffer:
            // state[pos] = ciphertext byte; when block completes it becomes feedback.
            self.state[self.pos] = if self.encrypt { *b } else { input };
            self.pos += 1;
        }
    }
}

pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xffffffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0x82f63b78 } else { crc >> 1 };
        }
    }
    !crc
}
pub fn mask_crc(crc: u32) -> u32 { ((crc >> 15) | (crc << 17)).wrapping_add(0xa282ead8) }

// Snappy block decompress
pub fn snappy_decompress(input: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut shift = 0;
    let mut expected = 0usize;
    loop {
        let b = *input.get(pos)?; pos += 1;
        expected |= ((b & 0x7f) as usize) << shift;
        if b & 0x80 == 0 { break; }
        shift += 7;
        if shift > 28 { return None; }
    }
    if expected > 16 * 1024 * 1024 { return None; }
    let mut out: Vec<u8> = Vec::with_capacity(expected);
    while pos < input.len() {
        let tag = input[pos]; pos += 1;
        match tag & 3 {
            0 => {
                let mut len = (tag >> 2) as usize;
                if len >= 60 {
                    let n = len - 59;
                    if pos + n > input.len() { return None; }
                    len = 0;
                    for i in 0..n { len |= (input[pos + i] as usize) << (8 * i); }
                    pos += n;
                }
                len += 1;
                if pos + len > input.len() { return None; }
                out.extend_from_slice(&input[pos..pos + len]);
                pos += len;
            }
            1 => {
                let len = 4 + ((tag >> 2) & 7) as usize;
                let off = (((tag as usize) >> 5) << 8) | (*input.get(pos)? as usize);
                pos += 1;
                copy_from(&mut out, off, len)?;
            }
            2 => {
                let len = 1 + (tag >> 2) as usize;
                if pos + 2 > input.len() { return None; }
                let off = u16::from_le_bytes([input[pos], input[pos+1]]) as usize;
                pos += 2;
                copy_from(&mut out, off, len)?;
            }
            _ => {
                let len = 1 + (tag >> 2) as usize;
                if pos + 4 > input.len() { return None; }
                let off = u32::from_le_bytes([input[pos],input[pos+1],input[pos+2],input[pos+3]]) as usize;
                pos += 4;
                copy_from(&mut out, off, len)?;
            }
        }
        if out.len() > expected { return None; }
    }
    if out.len() != expected { return None; }
    Some(out)
}
fn copy_from(out: &mut Vec<u8>, off: usize, len: usize) -> Option<()> {
    if off == 0 || off > out.len() { return None; }
    for _ in 0..len {
        let b = out[out.len() - off];
        out.push(b);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vectors() {
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(sha1(b"abc").iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            "a9993e364706816aba3e25717850c26c9cd0d89d");
        // AES-128 FIPS-197
        let key: [u8;16] = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15];
        let mut blk: [u8;16] = [0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff];
        Aes::new(&key).encrypt(&mut blk);
        assert_eq!(blk.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(crc32c(b"123456789"), 0xe3069283);
        assert_eq!(derive_key(b"testtoken123").iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            "f8fda61f1decd6a9e88801f31dced58a");
    }
}
