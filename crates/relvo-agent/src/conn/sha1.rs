//! SHA-1 (FIPS 180-1) for the WebSocket accept key.
//! Extracted from `ws.rs`; see that module's docs for why.

/// Compute the SHA-1 digest of `input` (hand-rolled: the agent
/// crate has no `sha1` edge and the control handshake needs
/// exactly this one digest).
#[must_use]
pub fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut block = input.to_vec();
    block.push(0x80);
    while block.len() % 64 != 56 {
        block.push(0);
    }
    block.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in block.as_chunks::<64>().0 {
        let mut schedule: Vec<u32> = chunk
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| u32::from_be_bytes(*word))
            .collect();
        while schedule.len() < 80 {
            let len = schedule.len();
            let mixed =
                schedule[len - 3] ^ schedule[len - 8] ^ schedule[len - 14] ^ schedule[len - 16];
            schedule.push(mixed.rotate_left(1));
        }
        let (mut alpha, mut bravo, mut charlie, mut delta, mut echo) =
            (state[0], state[1], state[2], state[3], state[4]);
        for (round, word) in schedule.iter().enumerate() {
            let (round_fn, round_const) = match round {
                0..=19 => ((bravo & charlie) | ((!bravo) & delta), 0x5A82_7999_u32),
                20..=39 => (bravo ^ charlie ^ delta, 0x6ED9_EBA1),
                40..=59 => (
                    (bravo & charlie) | (bravo & delta) | (charlie & delta),
                    0x8F1B_BCDC,
                ),
                _ => (bravo ^ charlie ^ delta, 0xCA62_C1D6),
            };
            let next_alpha = alpha
                .rotate_left(5)
                .wrapping_add(round_fn)
                .wrapping_add(echo)
                .wrapping_add(round_const)
                .wrapping_add(*word);
            echo = delta;
            delta = charlie;
            charlie = bravo.rotate_left(30);
            bravo = alpha;
            alpha = next_alpha;
        }
        state[0] = state[0].wrapping_add(alpha);
        state[1] = state[1].wrapping_add(bravo);
        state[2] = state[2].wrapping_add(charlie);
        state[3] = state[3].wrapping_add(delta);
        state[4] = state[4].wrapping_add(echo);
    }
    let mut out = [0_u8; 20];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
