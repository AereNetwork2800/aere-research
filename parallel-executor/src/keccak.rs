//! A compact, from-scratch Keccak-256 (the exact hash Ethereum/EVM uses). Used
//! to fold the final committed state into a single 32-byte state root that the
//! AERE rollup sequencer commits on-chain via
//! `AereRollupSettlement.proposeStateRoot`. Keeping it dependency-free means the
//! executor produces a real EVM-compatible root with zero external crates.
//!
//! This is standard Keccak-f[1600] with rate 1088 bits (136 bytes) and the
//! original Keccak padding (0x01 .. 0x80), i.e. keccak256, NOT SHA3-256.

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f(st: &mut [u64; 25]) {
    for round in 0..24 {
        // theta
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }
        // rho + pi
        let mut t = st[1];
        for i in 0..24 {
            let j = PILN[i];
            let tmp = st[j];
            st[j] = t.rotate_left(ROTC[i]);
            t = tmp;
        }
        // chi
        for j in (0..25).step_by(5) {
            let mut bc2 = [0u64; 5];
            for i in 0..5 {
                bc2[i] = st[j + i];
            }
            for i in 0..5 {
                st[j + i] ^= (!bc2[(i + 1) % 5]) & bc2[(i + 2) % 5];
            }
        }
        // iota
        st[0] ^= RC[round];
    }
}

/// keccak256 of `input`.
pub fn keccak256(input: &[u8]) -> [u8; 32] {
    let mut st = [0u64; 25];
    const RATE: usize = 136; // 1088 bits
    let mut offset = 0;
    let len = input.len();

    // absorb full blocks
    while len - offset >= RATE {
        for i in 0..RATE / 8 {
            let mut lane = 0u64;
            for b in 0..8 {
                lane |= (input[offset + i * 8 + b] as u64) << (8 * b);
            }
            st[i] ^= lane;
        }
        keccak_f(&mut st);
        offset += RATE;
    }

    // last block with padding
    let mut block = [0u8; RATE];
    let rem = len - offset;
    block[..rem].copy_from_slice(&input[offset..]);
    block[rem] ^= 0x01; // keccak padding start
    block[RATE - 1] ^= 0x80; // padding end
    for i in 0..RATE / 8 {
        let mut lane = 0u64;
        for b in 0..8 {
            lane |= (block[i * 8 + b] as u64) << (8 * b);
        }
        st[i] ^= lane;
    }
    keccak_f(&mut st);

    let mut out = [0u8; 32];
    for i in 0..4 {
        let lane = st[i].to_le_bytes();
        out[i * 8..i * 8 + 8].copy_from_slice(&lane);
    }
    out
}

/// Fold a materialized state into a single keccak256 root. Keys are serialized
/// in a canonical, sorted order so the root is deterministic and independent of
/// hashmap iteration order -- exactly what a rollup state commitment needs.
pub fn state_root(state: &crate::types::StateMap) -> [u8; 32] {
    use crate::types::Key;
    let mut entries: Vec<(Key, u128)> = state
        .iter()
        .filter(|(_, v)| **v != 0) // absent == 0; omit zeros for a canonical form
        .map(|(k, v)| (*k, *v))
        .collect();
    entries.sort();
    let mut buf: Vec<u8> = Vec::with_capacity(entries.len() * 40);
    for (k, v) in entries {
        match k {
            Key::Balance(a) => {
                buf.push(0x00);
                buf.extend_from_slice(&a.to_be_bytes());
            }
            Key::Storage(c, s) => {
                buf.push(0x01);
                buf.extend_from_slice(&c.to_be_bytes());
                buf.extend_from_slice(&s.to_be_bytes());
            }
        }
        buf.extend_from_slice(&v.to_be_bytes());
    }
    keccak256(&buf)
}

pub fn hex32(b: &[u8; 32]) -> String {
    let mut s = String::with_capacity(66);
    s.push_str("0x");
    for byte in b {
        s.push_str(&format!("{:02x}", byte));
    }
    s
}
