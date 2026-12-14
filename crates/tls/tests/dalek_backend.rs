//! RUSTSEC-2026-0620 (ADR-396): the regression vector of curve25519-dalek 5.1.0 for the arithmetic bug of its
//! AVX-512 IFMA backend, run against the curve25519-dalek this workspace links.
//!
//! The bug is in one backend, so this test says something only about the backend the host selects: on an
//! x86_64 CPU with AVX-512 IFMA it fails if the crate was built without
//! `--cfg curve25519_dalek_backend="serial"` (.cargo/config.toml); on every other host (AArch64, x86_64 without
//! IFMA) the serial or AVX2 code runs and it passes either way. It is not evidence about a CPU it did not run on.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::VartimeMultiscalarMul;

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    assert_eq!(s.len(), 64);
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// Upstream's `vartime_multiscalar_mul_negate_lazy_regression` (dalek-cryptography/curve25519-dalek issue 934):
/// three torsion-free points whose sum, computed as a multiscalar multiplication by one, makes a limb of an
/// intermediate product exceed the bias the IFMA `negate_lazy` subtracts from.
#[test]
fn multiscalar_mul_regression_vector_of_rustsec_2026_0620() {
    let points = [
        "9fcf3efa6d9a76544361721c251451d40f9b8ddfb6e5fa7f2f259511cb593cdf",
        "bf3f1a1b1eeffe7b314612bc48d227fe6b4af13d7ee2e4abe3466ecda70ba0d0",
        "35d9a062e4f3baf9f2c050e43bd9acf67781133c5ce256e7f5abdc29419164de",
    ]
    .map(|h| CompressedEdwardsY(hex32(h)).decompress().unwrap());
    let expected = CompressedEdwardsY(hex32(
        "3467c6aa0cee2f61068fdcbd788b52ca056af230f04c5c3ba057f2eaaeb96b97",
    ));
    for p in &points {
        assert!(p.is_torsion_free());
    }
    assert_eq!((points[0] + points[1] + points[2]).compress(), expected);
    let r = EdwardsPoint::vartime_multiscalar_mul([Scalar::ONE; 3], points);
    assert_eq!(
        r.compress(),
        expected,
        "vartime_multiscalar_mul is wrong: the AVX-512 IFMA backend of curve25519-dalek 4 is in use"
    );
    // The same sum through the variable-base path a signature check takes (one point, one scalar at a time).
    let by_one = points.iter().fold(None::<EdwardsPoint>, |acc, p| {
        let t = p * Scalar::ONE;
        Some(acc.map_or(t, |a| a + t))
    });
    assert_eq!(by_one.unwrap().compress(), expected);
}

/// On x86_64 the serial backend is a build flag; a test binary built without it would run the vector above
/// against the vector backends and say nothing about what ships.
#[cfg(target_arch = "x86_64")]
#[test]
fn x86_64_builds_force_the_serial_backend() {
    assert!(
        cfg!(curve25519_dalek_backend = "serial"),
        "built without --cfg curve25519_dalek_backend=\"serial\" (.cargo/config.toml; RUSTFLAGS replaces it)"
    );
}
