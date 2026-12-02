#[derive(Clone, Debug)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: usize,
}

// Private
impl Sha256 {

    const K: [u32; 64] = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];

    const H: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    fn ch(x: u32, y: u32, z: u32) -> u32 {
        (x & y) ^ (!x & z)
    }

    fn maj(x: u32, y: u32, z: u32) -> u32 {
        (x & y) ^ (x & z) ^ (y & z)
    }

    fn sigma0(x: u32) -> u32 {
        x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
    }

    fn sigma1(x: u32) -> u32 {
        x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
    }

    fn s0(x: u32) -> u32 {
        x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
    }

    fn s1(x: u32) -> u32 {
        x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
    }

    fn preprocess(&mut self) -> Vec<u8> {
        let mut blocks: Vec<u8> = vec![];
        let l: u64 = ((self.buffer_len + self.total_len) * 8) as u64;

        for i in 0..self.buffer_len {
            blocks.push(self.buffer[i]);
        }

        blocks.push(0x80);
        while blocks.len() % 64 != 56 {
            blocks.push(0x00);
        }
        blocks.extend_from_slice(&l.to_be_bytes());

        blocks
    }

    fn compress_block(&mut self) {
        let mut w: [u32; 64] = [0; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(self.buffer[(4*i)..(4*i + 4)].try_into().unwrap());
        }
        for i in 16..64 {
            w[i] = Self::s1(w[i-2]).wrapping_add(w[i-7]).wrapping_add(Self::s0(w[i-15])).wrapping_add(w[i-16]);
        }

        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];

        for i in 0..64 {
            let t1 = h.wrapping_add(Self::sigma1(e)).wrapping_add(Self::ch(e, f, g)).wrapping_add(Self::K[i]).wrapping_add(w[i]);
            let t2 = Self::sigma0(a).wrapping_add(Self::maj(a, b, c));
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        self.state[0] = a.wrapping_add(self.state[0]);
        self.state[1] = b.wrapping_add(self.state[1]);
        self.state[2] = c.wrapping_add(self.state[2]);
        self.state[3] = d.wrapping_add(self.state[3]);
        self.state[4] = e.wrapping_add(self.state[4]);
        self.state[5] = f.wrapping_add(self.state[5]);
        self.state[6] = g.wrapping_add(self.state[6]);
        self.state[7] = h.wrapping_add(self.state[7]);
    }
}

// Public
impl Sha256 {
    pub fn new() -> Self {
        Self {state: Self::H, buffer: [0; 64], buffer_len: 0, total_len: 0}
    }

    pub fn update(&mut self, data: &[u8]) {
        for byte in data {
            if self.buffer_len == 64 {
                self.compress_block();
                self.buffer = [0; 64];
                self.total_len += 64;
                self.buffer_len = 0;
            }
            self.buffer[self.buffer_len] = *byte;
            self.buffer_len += 1;
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let mut ret: [u8; 32] = [0; 32];

        let blocks = self.preprocess();

        for block in blocks.chunks_exact(64) {
            self.buffer.copy_from_slice(block);
            self.compress_block();
        }

        for i in 0..8 {
            let tmp = self.state[i].to_be_bytes();
            ret[4*i] = tmp[0];
            ret[4*i+1] = tmp[1];
            ret[4*i+2] = tmp[2];
            ret[4*i+3] = tmp[3];
        }

        ret
    }

    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut sha256 = Sha256::new();
        sha256.update(data);
        sha256.finalize()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

pub trait Hasher: Sized {
    const BLOCK_SIZE: usize;
    type Output: AsRef<[u8]>;

    fn new() -> Self;
    fn update(&mut self, data: &[u8]);
    fn finalize(self) -> Self::Output;

    fn digest(data: &[u8]) -> Self::Output {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }
}

impl Hasher for Sha256 {
    const BLOCK_SIZE: usize = 64;
    type Output = [u8; 32];
    fn new() -> Self {
        Sha256::new()
    }
    fn update(&mut self, data: &[u8]) {
        Sha256::update(self, data);
    }

    fn finalize(self) -> Self::Output {
        Sha256::finalize(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Sha256 as RefSha256, Digest};
    use rand::{Rng, RngExt};
    #[test]
    fn simple() {
        let x = b"abc";
        assert_eq!(Sha256::digest(x), RefSha256::digest(x).as_slice());
        let x = b"";
        let mut sha256 = Sha256::new();
        sha256.update(x);
        assert_eq!(sha256.finalize(), RefSha256::digest(x).as_slice());
        let x = b"jsajd2p1je0213;ad0wi312jdlsadi201i321d3sad2sad1sa3sad2sa12412dsadwa";
        assert_eq!(Sha256::digest(x), RefSha256::digest(x).as_slice());
    }

    #[test]
    fn rand() {
        let mut rng = rand::rngs::ThreadRng::default();

        for _ in 0..1000 {
            let len = rng.random_range(1000..2000);
            let mut buf = vec![0u8; len];
            rng.fill_bytes(&mut buf[..]);
            assert_eq!(Sha256::digest(&buf), RefSha256::digest(&buf).as_slice());
        }
    }
}