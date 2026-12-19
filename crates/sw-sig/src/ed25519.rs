//! Ed25519 verification as RFC 8032 section 5.1.7 describes it, on aws-lc-rs.
//!
//! The rule that the second half of the signature is below the group order is checked here and
//! not left to the library. A signature `(R, S + L)` has the same effect as `(R, S)` in the
//! curve arithmetic, so a verifier that skips the check accepts two different signature files
//! for one signature. This one accepts only the smaller.

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};

/// The order of the group, `2^252 + 27742317777372353535851937790883648493`, as 32 bytes in
/// little endian order.
const GROUP_ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// True if the 32 byte little endian number `s` is below the group order. A number equal to the
/// order is not below it.
pub(crate) fn below_group_order(s: &[u8; 32]) -> bool {
    // Compare from the most significant byte, which is the last one.
    for (a, b) in s.iter().rev().zip(GROUP_ORDER.iter().rev()) {
        match a.cmp(b) {
            std::cmp::Ordering::Less => return true,
            std::cmp::Ordering::Greater => return false,
            std::cmp::Ordering::Equal => {}
        }
    }
    false
}

/// Verifies `signature` over `message` with the 32 byte public key.
///
/// The second half of the signature must be below the group order. The rest of the check (the
/// key and `R` must decode, and the equation must hold) is the library's.
pub(crate) fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Some((_, s)) = signature.split_last_chunk::<32>() else {
        return false;
    };
    below_group_order(s)
        && UnparsedPublicKey::new(&ED25519, public_key)
            .verify(message, signature)
            .is_ok()
}

#[cfg(test)]
mod tests {
    use super::{GROUP_ORDER, below_group_order};

    /// `GROUP_ORDER` plus a small number, as little endian bytes.
    fn order_plus(delta: i8) -> [u8; 32] {
        let mut n = GROUP_ORDER;
        if delta >= 0 {
            n[0] = n[0].wrapping_add(u8::try_from(delta).unwrap_or(0));
        } else {
            n[0] = n[0].wrapping_sub(u8::try_from(-i16::from(delta)).unwrap_or(0));
        }
        n
    }

    #[test]
    fn the_boundary_of_the_group_order() {
        assert!(below_group_order(&[0; 32]));
        assert!(below_group_order(&order_plus(-1)));
        assert!(!below_group_order(&order_plus(0)));
        assert!(!below_group_order(&order_plus(1)));
        assert!(!below_group_order(&[0xff; 32]));
        // The most significant byte decides first. With every lower byte at its largest, a top byte
        // under the order's 0x10 is below it, and 0x10 or more is not.
        for top in [0x00u8, 0x0f, 0x10, 0x11, 0xff] {
            let mut n = [0xffu8; 32];
            n[31] = top;
            assert_eq!(below_group_order(&n), top < 0x10, "top byte {top:#04x}");
        }
    }

    #[test]
    fn every_byte_position_is_compared() {
        // Raising any one byte of the order, or lowering it, moves the number across the line, as
        // long as the bytes above it are equal to the order's.
        for i in 0..32 {
            let mut up = GROUP_ORDER;
            up[i] = up[i].wrapping_add(1);
            let mut down = GROUP_ORDER;
            down[i] = down[i].wrapping_sub(1);
            if up[i] > GROUP_ORDER[i] {
                assert!(!below_group_order(&up), "byte {i} up");
            }
            if down[i] < GROUP_ORDER[i] {
                assert!(below_group_order(&down), "byte {i} down");
            }
        }
    }
}
