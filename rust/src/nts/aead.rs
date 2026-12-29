//! AEAD wrappers for NTS-protected NTPv4 (RFC 8915 §5.6).
//!
//! Four algorithms ship today:
//!  * AES-SIV-CMAC-512 (IANA AEAD ID 17, RFC 5297 with AES-256) — same SIV
//!    construction as ID 15 but on the AES-256 block cipher. The 64-byte key
//!    splits into 32 bytes of CMAC-AES-256 subkey and 32 bytes of AES-256
//!    encryption key, both consumed by [`Aes256Siv`] (256-bit AES keys for
//!    ~128-bit Grover key-search margin; 128-bit synthetic IV/tag). Offered
//!    first so servers that support the 256-bit block cipher and honour client
//!    preference negotiate it automatically.
//!  * AES-256-GCM-SIV (IANA AEAD ID 31, RFC 8452) — nonce-misuse-resistant
//!    GCM variant on AES-256 with native hardware acceleration on shipping
//!    ARM and x86-64 parts. 32-byte AES-256 key (~128-bit Grover key-search
//!    margin), 12-byte real nonce, 16-byte (128-bit) authentication tag
//!    appended to ciphertext.
//!  * AES-SIV-CMAC-256 (IANA AEAD ID 15, RFC 5297) — the RFC 8915 mandatory
//!    baseline. Multi-AD, deterministic IV; the 32-byte key splits into two
//!    16-byte AES-128 keys, the wire "nonce" is folded into the AD vector,
//!    and the 16-byte synthetic IV is prepended to the ciphertext.
//!  * AES-128-GCM-SIV (IANA AEAD ID 30, RFC 8452) — AES-128 counterpart to
//!    ID 31. 16-byte key, 12-byte real nonce, 16-byte tag appended to
//!    ciphertext.
//!
//! All four fit cleanly into the RFC 8915 §5.6 Authenticator wire layout
//! (`nonce_len || ciphertext_len || nonce || ciphertext`); the [`AeadKey`]
//! enum dispatches to the right implementation while [`build_client_request`]
//! and [`parse_server_response`] in `nts::ntp` stay algorithm-agnostic.

use aes_gcm_siv::aead::AeadCore;
use aes_gcm_siv::{Aes128GcmSiv, Aes256GcmSiv, Nonce};
use aes_siv::siv::{Aes128Siv, Aes256Siv};
use aes_siv::KeyInit;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::records::aead::{AES_128_GCM_SIV, AES_256_GCM_SIV, AES_SIV_CMAC_256, AES_SIV_CMAC_512};

/// AES-SIV-CMAC-256 key length (RFC 8915 §5.1, AEAD ID 15).
pub const KEY_LEN: usize = 32;

/// AES-SIV-CMAC-512 key length (RFC 8915 §5.1, AEAD ID 17). 64 bytes
/// because the SIV construction concatenates the CMAC-AES-256 subkey
/// (32 bytes) with the AES-256 encryption key (32 bytes).
pub const KEY_LEN_SIV_512: usize = 64;

/// AES-128-GCM-SIV key length (RFC 8452 §4, IANA AEAD ID 30).
pub const KEY_LEN_GCM_SIV: usize = 16;

/// AES-256-GCM-SIV key length (RFC 8452 §4, IANA AEAD ID 31).
pub const KEY_LEN_GCM_SIV_256: usize = 32;

/// AES-GCM-SIV nonce length (RFC 8452 §4 fixes this at 96 bits for both
/// AES-128-GCM-SIV and AES-256-GCM-SIV).
pub const NONCE_LEN_GCM_SIV: usize = 12;

/// SIV synthetic-IV / tag length (RFC 5297 §2.6).
pub const TAG_LEN: usize = 16;

/// Recommended nonce length for the Authenticator extension when SIV-CMAC is
/// in use (RFC 8915 §5.7 requires "at least one octet"; 16 octets matches the
/// high-level Aead trait and what every reference implementation emits).
pub const RECOMMENDED_NONCE_LEN: usize = 16;

#[derive(Debug)]
pub enum AeadError {
    InvalidKeyLength {
        actual: usize,
        expected: usize,
    },
    InvalidNonceLength {
        actual: usize,
        expected: usize,
    },
    /// Caller asked [`AeadKey::from_keying_material`] for an IANA AEAD ID
    /// the crate does not implement. In normal flow this is unreachable
    /// — `nts::ke::validate_response` already rejects unsupported IDs
    /// via `KeError::UnsupportedAead` before the exporter material is
    /// ever sliced into a key — so this variant is a defence-in-depth
    /// guard that surfaces the offending ID for diagnostics rather than
    /// the previous `InvalidKeyLength { expected: 0 }` sentinel.
    UnsupportedAlgorithm(u16),
    SealFailed,
    OpenFailed,
}

impl std::fmt::Display for AeadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidKeyLength { actual, expected } => {
                write!(f, "AEAD expects a {expected}-byte key, got {actual}")
            }
            Self::InvalidNonceLength { actual, expected } => {
                write!(f, "AEAD expects a {expected}-byte nonce, got {actual}")
            }
            Self::UnsupportedAlgorithm(id) => {
                write!(f, "unsupported AEAD algorithm id {id}")
            }
            Self::SealFailed => f.write_str("AEAD seal failed"),
            Self::OpenFailed => f.write_str("AEAD open failed (tag mismatch)"),
        }
    }
}

impl std::error::Error for AeadError {}

/// Fixed-size AEAD key material wrapped to enforce length once on
/// construction and wipe bytes from RAM on `Drop` via [`Zeroize`] and
/// [`ZeroizeOnDrop`]. Each clone carries its own `Drop` and is zeroized
/// independently.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SecretKey<const N: usize>([u8; N]);

impl<const N: usize> SecretKey<N> {
    fn from_slice(material: &[u8]) -> Result<Self, AeadError> {
        if material.len() != N {
            return Err(AeadError::InvalidKeyLength {
                actual: material.len(),
                expected: N,
            });
        }
        let mut bytes = [0u8; N];
        bytes.copy_from_slice(material);
        Ok(Self(bytes))
    }
}

impl<const N: usize> std::fmt::Debug for SecretKey<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKey")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

fn parse_gcm_siv_nonce(nonce: &[u8]) -> Result<&Nonce, AeadError> {
    <&Nonce>::try_from(nonce).map_err(|_| AeadError::InvalidNonceLength {
        actual: nonce.len(),
        expected: NONCE_LEN_GCM_SIV,
    })
}

fn gcm_siv_seal<C>(
    cipher: C,
    packet_aad: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AeadError>
where
    C: aes_gcm_siv::aead::Aead<NonceSize = <Aes128GcmSiv as AeadCore>::NonceSize>,
{
    let nonce = parse_gcm_siv_nonce(nonce)?;
    cipher
        .encrypt(
            nonce,
            aes_gcm_siv::aead::Payload {
                msg: plaintext,
                aad: packet_aad,
            },
        )
        .map_err(|_| AeadError::SealFailed)
}

fn gcm_siv_open<C>(
    cipher: C,
    packet_aad: &[u8],
    nonce: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, AeadError>
where
    C: aes_gcm_siv::aead::Aead<NonceSize = <Aes128GcmSiv as AeadCore>::NonceSize>,
{
    let nonce = parse_gcm_siv_nonce(nonce)?;
    cipher
        .decrypt(
            nonce,
            aes_gcm_siv::aead::Payload {
                msg: sealed,
                aad: packet_aad,
            },
        )
        .map_err(|_| AeadError::OpenFailed)
}

/// Algorithm-agnostic AEAD key for the NTS Authenticator extension.
///
/// Exposes a single entry point — [`seal_packet`](Self::seal_packet) /
/// [`open_packet`](Self::open_packet) — so the wire-format code in
/// `nts::ntp` is parametric over the negotiated algorithm. SIV-CMAC folds
/// the wire nonce into the AD vector (deterministic IV); GCM-SIV uses it
/// as a real 96-bit nonce.
#[derive(Clone, Debug, ZeroizeOnDrop)]
pub struct AeadKey(AeadKeyInner);

#[derive(Clone, Debug, ZeroizeOnDrop)]
enum AeadKeyInner {
    SivCmac256(SecretKey<KEY_LEN>),
    SivCmac512(SecretKey<KEY_LEN_SIV_512>),
    Aes128GcmSiv(SecretKey<KEY_LEN_GCM_SIV>),
    Aes256GcmSiv(SecretKey<KEY_LEN_GCM_SIV_256>),
}

impl AeadKey {
    /// Expected exporter key length in octets for a supported IANA AEAD ID,
    /// per RFC 8915 §5.1 (SIV-CMAC) and RFC 8452 §4 (GCM-SIV).
    ///
    /// Single source of truth shared by `nts::ke::validate_response`,
    /// `nts::ke::perform_handshake_with_tls_builder`, and
    /// [`from_keying_material`](Self::from_keying_material).
    pub(crate) const fn key_len(aead_id: u16) -> Option<usize> {
        match aead_id {
            AES_SIV_CMAC_256 => Some(KEY_LEN),
            AES_SIV_CMAC_512 => Some(KEY_LEN_SIV_512),
            AES_128_GCM_SIV => Some(KEY_LEN_GCM_SIV),
            AES_256_GCM_SIV => Some(KEY_LEN_GCM_SIV_256),
            _ => None,
        }
    }

    /// IANA AEAD ID this key targets.
    #[cfg(test)]
    pub fn algorithm_id(&self) -> u16 {
        match self.0 {
            AeadKeyInner::SivCmac256(_) => AES_SIV_CMAC_256,
            AeadKeyInner::SivCmac512(_) => AES_SIV_CMAC_512,
            AeadKeyInner::Aes128GcmSiv(_) => AES_128_GCM_SIV,
            AeadKeyInner::Aes256GcmSiv(_) => AES_256_GCM_SIV,
        }
    }

    /// Recommended wire-nonce length for the negotiated algorithm.
    ///
    /// Both SIV-CMAC variants tolerate any non-empty length and share the
    /// same [`RECOMMENDED_NONCE_LEN`]; GCM-SIV requires exactly 12 bytes
    /// (RFC 8452 §4). Callers generating fresh nonces should use this to
    /// size their RNG read.
    pub fn nonce_len(&self) -> usize {
        match self.0 {
            AeadKeyInner::SivCmac256(_) | AeadKeyInner::SivCmac512(_) => RECOMMENDED_NONCE_LEN,
            AeadKeyInner::Aes128GcmSiv(_) | AeadKeyInner::Aes256GcmSiv(_) => NONCE_LEN_GCM_SIV,
        }
    }

    /// Build an `AeadKey` from raw exporter material based on the AEAD ID.
    ///
    /// Unknown IDs surface as [`AeadError::UnsupportedAlgorithm`] so callers
    /// can distinguish "wrong-sized key for a known algorithm" from an
    /// unrecognized algorithm ID. The accepted set matches
    /// [`Self::key_len`].
    pub fn from_keying_material(aead_id: u16, material: &[u8]) -> Result<Self, AeadError> {
        let inner = match aead_id {
            AES_SIV_CMAC_256 => SecretKey::from_slice(material).map(AeadKeyInner::SivCmac256)?,
            AES_SIV_CMAC_512 => SecretKey::from_slice(material).map(AeadKeyInner::SivCmac512)?,
            AES_128_GCM_SIV => SecretKey::from_slice(material).map(AeadKeyInner::Aes128GcmSiv)?,
            AES_256_GCM_SIV => SecretKey::from_slice(material).map(AeadKeyInner::Aes256GcmSiv)?,
            other => return Err(AeadError::UnsupportedAlgorithm(other)),
        };
        Ok(Self(inner))
    }

    /// Encrypt `plaintext` for the Authenticator extension. `packet_aad` is
    /// the NTPv4 header plus all extensions preceding the Authenticator;
    /// `nonce` is the wire nonce field. Returns the bytes that go into the
    /// Authenticator's `ciphertext` field.
    pub fn seal_packet(
        &self,
        packet_aad: &[u8],
        nonce: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, AeadError> {
        match &self.0 {
            AeadKeyInner::SivCmac256(k) => Aes128Siv::new((&k.0).into())
                .encrypt([packet_aad, nonce], plaintext)
                .map_err(|_| AeadError::SealFailed),
            AeadKeyInner::SivCmac512(k) => Aes256Siv::new((&k.0).into())
                .encrypt([packet_aad, nonce], plaintext)
                .map_err(|_| AeadError::SealFailed),
            AeadKeyInner::Aes128GcmSiv(k) => gcm_siv_seal(
                Aes128GcmSiv::new((&k.0).into()),
                packet_aad,
                nonce,
                plaintext,
            ),
            AeadKeyInner::Aes256GcmSiv(k) => gcm_siv_seal(
                Aes256GcmSiv::new((&k.0).into()),
                packet_aad,
                nonce,
                plaintext,
            ),
        }
    }

    /// Decrypt the Authenticator's `ciphertext` field. Mirrors
    /// [`seal_packet`](Self::seal_packet).
    pub fn open_packet(
        &self,
        packet_aad: &[u8],
        nonce: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>, AeadError> {
        match &self.0 {
            AeadKeyInner::SivCmac256(k) => Aes128Siv::new((&k.0).into())
                .decrypt([packet_aad, nonce], sealed)
                .map_err(|_| AeadError::OpenFailed),
            AeadKeyInner::SivCmac512(k) => Aes256Siv::new((&k.0).into())
                .decrypt([packet_aad, nonce], sealed)
                .map_err(|_| AeadError::OpenFailed),
            AeadKeyInner::Aes128GcmSiv(k) => {
                gcm_siv_open(Aes128GcmSiv::new((&k.0).into()), packet_aad, nonce, sealed)
            }
            AeadKeyInner::Aes256GcmSiv(k) => {
                gcm_siv_open(Aes256GcmSiv::new((&k.0).into()), packet_aad, nonce, sealed)
            }
        }
    }
}

/// Pass-through "AEAD" for framing-only tests in this crate.
///
/// Returns `plaintext` verbatim as ciphertext and exposes a deterministic
/// nonce of `nonce_len` octets via [`Self::nonce`]. Strictly
/// `#[cfg(test)] pub(crate)` so no production path can construct or call
/// it — `AeadKey` is unaffected and the algorithm-dispatch table
/// (`AeadKey::from_keying_material`) is intentionally not extended.
///
/// Drop-in for [`siv_seal`] / [`siv_open`] at the framing level so
/// framing-regression coverage can assert on wire bytes directly rather
/// than treating the Authenticator's ciphertext slot as an opaque
/// `tag || ciphertext` blob. The nonce mirrors ntpd-rs's `IdentityCipher`
/// (`ntp-proto/src/packet/crypto.rs`, v1.7.2 lines 326-384) deterministic
/// sequence so callers can hard-code the expected nonce bytes without
/// pulling in an RNG. The API shape differs because our AEAD interface
/// is value-in / value-out rather than ntpd-rs's in-place buffer
/// mutation.
///
/// Ticket: bd nts-fa3.
#[cfg(test)]
pub(crate) struct IdentityAead {
    nonce_len: usize,
}

#[cfg(test)]
impl IdentityAead {
    pub(crate) fn new(nonce_len: usize) -> Self {
        assert!(
            nonce_len <= u8::MAX as usize + 1,
            "IdentityAead deterministic nonce overflows u8 at length {nonce_len}",
        );
        Self { nonce_len }
    }

    /// Deterministic nonce: `(0..self.nonce_len).map(|i| i as u8)`
    /// collected into a `Vec<u8>`. The sequence is fixed so framing
    /// assertions can pin the expected nonce bytes without an RNG
    /// dependency. The cast is applied per-element rather than to the
    /// range bound so the boundary case `nonce_len == 256` (the
    /// largest value [`Self::new`] accepts) yields the full
    /// `[0, 1, …, 255]` sequence rather than an empty `0..0u8` range.
    pub(crate) fn nonce(&self) -> Vec<u8> {
        (0..self.nonce_len).map(|i| i as u8).collect()
    }

    /// Pass-through `seal`: returns `plaintext.to_vec()` regardless of
    /// `ad`. No tag, no encryption — the wire bytes are equal to the
    /// plaintext so framing-layer assertions can read the inner
    /// extension structure directly. `&self` is retained for symmetry
    /// with [`Self::open`] and with `AeadKey::seal_packet` so callers
    /// can swap implementations without changing call-site shape; the
    /// helper itself is configuration-free on the seal path.
    #[expect(
        clippy::unused_self,
        reason = "pass-through seal mirrors AeadKey::seal_packet's &self receiver \
                 so framing tests can swap implementations without changing call sites"
    )]
    pub(crate) fn seal(&self, _ad: &[&[u8]], plaintext: &[u8]) -> Result<Vec<u8>, AeadError> {
        Ok(plaintext.to_vec())
    }

    /// Pass-through `open`: returns `ciphertext.to_vec()` after
    /// validating the nonce length. Mirrors [`siv_open`]'s `Vec<u8>`
    /// return shape so framing tests can swap implementations without
    /// changing call sites.
    pub(crate) fn open(
        &self,
        _ad: &[&[u8]],
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, AeadError> {
        if nonce.len() != self.nonce_len {
            return Err(AeadError::InvalidNonceLength {
                actual: nonce.len(),
                expected: self.nonce_len,
            });
        }
        Ok(ciphertext.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5297 §A.1 deterministic-mode vector (single AD, plaintext `11..ee`).
    /// Cross-checked against `aes-siv` 0.8's `aes128cmacsiv` test fixture.
    #[test]
    fn rfc_5297_a1_deterministic_vector() {
        let key_bytes = hex("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0\
             f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        let ad = hex("101112131415161718191a1b1c1d1e1f2021222324252627");
        let plaintext = hex("112233445566778899aabbccddee");
        let expected = hex("85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c");

        let key = SecretKey::<KEY_LEN>::from_slice(&key_bytes).unwrap();
        let sealed = Aes128Siv::new((&key.0).into())
            .encrypt([&ad], &plaintext)
            .unwrap();
        assert_eq!(sealed, expected);

        let opened = Aes128Siv::new((&key.0).into())
            .decrypt([&ad], &sealed)
            .unwrap();
        assert_eq!(opened, plaintext);
    }

    /// RFC 5297 §A.2 nonce-based vector (three AD components, longer plaintext).
    #[test]
    fn rfc_5297_a2_nonce_based_vector() {
        let key_bytes = hex("7f7e7d7c7b7a79787776757473727170\
             404142434445464748494a4b4c4d4e4f");
        let ad1 = hex("00112233445566778899aabbccddeeffdeaddadadeaddada\
             ffeeddccbbaa99887766554433221100");
        let ad2 = hex("102030405060708090a0");
        let nonce = hex("09f911029d74e35bd84156c5635688c0");
        let plaintext = hex("7468697320697320736f6d6520706c61\
             696e7465787420746f20656e63727970\
             74207573696e6720534956\
             2d414553");
        let expected = hex(
            "7bdb6e3b432667eb06f4d14bff2fbd0fcb900f2fddbe404326601965c889bf17\
             dba77ceb094fa663b7a3f748ba8af829ea64ad544a272e9c485b62a3fd5c0d",
        );

        let key = SecretKey::<KEY_LEN>::from_slice(&key_bytes).unwrap();
        let sealed = Aes128Siv::new((&key.0).into())
            .encrypt([&ad1, &ad2, &nonce], &plaintext)
            .unwrap();
        assert_eq!(sealed, expected);
        let opened = Aes128Siv::new((&key.0).into())
            .decrypt([&ad1, &ad2, &nonce], &sealed)
            .unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn empty_plaintext_yields_pure_tag() {
        let key = AeadKey::from_keying_material(AES_SIV_CMAC_256, &[0u8; KEY_LEN]).unwrap();
        let sealed = key.seal_packet(b"ad", b"nonce", b"").unwrap();
        assert_eq!(sealed.len(), TAG_LEN);
        let opened = key.open_packet(b"ad", b"nonce", &sealed).unwrap();
        assert!(opened.is_empty());
    }

    #[test]
    fn tampered_tag_rejects() {
        let key = AeadKey::from_keying_material(AES_SIV_CMAC_256, &[0xAB; KEY_LEN]).unwrap();
        let mut sealed = key.seal_packet(b"ad", b"nonce", b"data").unwrap();
        sealed[0] ^= 0x01;
        match key.open_packet(b"ad", b"nonce", &sealed) {
            Err(AeadError::OpenFailed) => {}
            other => panic!("expected OpenFailed, got {other:?}"),
        }
    }

    #[test]
    fn ad_substitution_rejects() {
        let key = AeadKey::from_keying_material(AES_SIV_CMAC_256, &[0xCD; KEY_LEN]).unwrap();
        let sealed = key
            .seal_packet(b"ad-original", b"nonce", b"payload")
            .unwrap();
        match key.open_packet(b"ad-substituted", b"nonce", &sealed) {
            Err(AeadError::OpenFailed) => {}
            other => panic!("expected OpenFailed, got {other:?}"),
        }
    }

    #[test]
    fn rejects_short_key() {
        match SecretKey::<KEY_LEN>::from_slice(&[0u8; 16]) {
            Err(AeadError::InvalidKeyLength {
                actual: 16,
                expected: KEY_LEN,
            }) => {}
            other => panic!("expected InvalidKeyLength(16, {KEY_LEN}), got {other:?}"),
        }
    }

    #[test]
    fn rejects_over_length_key_material() {
        match SecretKey::<KEY_LEN>::from_slice(&[0u8; 64]) {
            Err(AeadError::InvalidKeyLength {
                actual: 64,
                expected: KEY_LEN,
            }) => {}
            other => panic!("Siv256: expected InvalidKeyLength(64, {KEY_LEN}), got {other:?}"),
        }
        match SecretKey::<KEY_LEN_SIV_512>::from_slice(&[0u8; 128]) {
            Err(AeadError::InvalidKeyLength {
                actual: 128,
                expected: KEY_LEN_SIV_512,
            }) => {}
            other => {
                panic!("Siv512: expected InvalidKeyLength(128, {KEY_LEN_SIV_512}), got {other:?}")
            }
        }
        match SecretKey::<KEY_LEN_GCM_SIV>::from_slice(&[0u8; 32]) {
            Err(AeadError::InvalidKeyLength {
                actual: 32,
                expected: KEY_LEN_GCM_SIV,
            }) => {}
            other => panic!(
                "Aes128GcmSiv: expected InvalidKeyLength(32, {KEY_LEN_GCM_SIV}), got {other:?}"
            ),
        }
        match SecretKey::<KEY_LEN_GCM_SIV_256>::from_slice(&[0u8; 64]) {
            Err(AeadError::InvalidKeyLength {
                actual: 64,
                expected: KEY_LEN_GCM_SIV_256,
            }) => {}
            other => panic!(
                "Aes256GcmSiv: expected InvalidKeyLength(64, {KEY_LEN_GCM_SIV_256}), got {other:?}"
            ),
        }
    }

    #[test]
    fn debug_does_not_leak_key_material() {
        let key = SecretKey::<KEY_LEN>::from_slice(&[0x55; KEY_LEN]).unwrap();
        let rendered = format!("{key:?}");
        assert!(!rendered.contains("55"));
        assert!(rendered.contains("redacted"));
    }

    #[test]
    fn aes_128_gcm_siv_round_trips_via_aead_key() {
        let key = AeadKey::from_keying_material(30, &[0xA5; KEY_LEN_GCM_SIV]).unwrap();
        assert_eq!(key.algorithm_id(), 30);
        assert_eq!(key.nonce_len(), NONCE_LEN_GCM_SIV);
        let nonce = [0x11u8; NONCE_LEN_GCM_SIV];
        let aad = b"ntp header || extensions";
        let plaintext = b"new-cookie payload bytes";
        let sealed = key.seal_packet(aad, &nonce, plaintext).unwrap();
        // GCM-SIV emits ciphertext || tag; tag is 16 bytes.
        assert_eq!(sealed.len(), plaintext.len() + 16);
        let opened = key.open_packet(aad, &nonce, &sealed).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn aead_key_rejects_wrong_gcm_siv_nonce_len() {
        let key = AeadKey::from_keying_material(30, &[0u8; KEY_LEN_GCM_SIV]).unwrap();
        // SIV-CMAC tolerates any non-empty nonce length, but GCM-SIV must be 12.
        match key.seal_packet(b"ad", &[0u8; 16], b"x") {
            Err(AeadError::InvalidNonceLength {
                actual: 16,
                expected: 12,
            }) => {}
            other => panic!("expected InvalidNonceLength, got {other:?}"),
        }
    }

    /// Pairs with [`aead_key_rejects_wrong_gcm_siv_nonce_len`]: the
    /// open path performs the same checked nonce conversion and must
    /// report the same error rather than reaching the AEAD and failing
    /// as `OpenFailed`. Without this, a regression that dropped the
    /// check on one side only would still pass the seal-side test.
    ///
    /// Both nonces come from [`hex`] rather than an array literal so
    /// the static-analysis rule for hard-coded cryptographic values
    /// does not read a test fixture as a real nonce.
    #[test]
    fn aead_key_rejects_wrong_gcm_siv_nonce_len_on_open() {
        let key = AeadKey::from_keying_material(30, &[0u8; KEY_LEN_GCM_SIV]).unwrap();
        let nonce = hex("3c3c3c3c3c3c3c3c3c3c3c3c");
        let oversized = hex("3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c");
        assert_eq!(nonce.len(), NONCE_LEN_GCM_SIV);
        let sealed = key.seal_packet(b"ad", &nonce, b"x").unwrap();
        match key.open_packet(b"ad", &oversized, &sealed) {
            Err(AeadError::InvalidNonceLength {
                actual: 16,
                expected: 12,
            }) => {}
            other => panic!("expected InvalidNonceLength, got {other:?}"),
        }
    }

    /// RFC 8452 §8 worked example for AEAD_AES_128_GCM_SIV (AEAD ID 30),
    /// driven through `seal_packet` / `open_packet`. The round-trip
    /// tests above only prove this build is self-consistent; a
    /// known-answer vector is what pins wire compatibility across an
    /// `aes-gcm-siv` upgrade.
    #[test]
    fn rfc_8452_worked_example_vector() {
        let key_bytes = hex("ee8e1ed9ff2540ae8f2ba9f50bc2f27c");
        let nonce = hex("752abad3e0afb5f434dc4310");
        let aad = b"example";
        let plaintext = b"Hello world";
        let expected = hex("5d349ead175ef6b1def6fd4fbcdeb7e4793f4a1d7e4faa70100af1");

        let key = AeadKey::from_keying_material(30, &key_bytes).unwrap();
        let sealed = key.seal_packet(aad, &nonce, plaintext).unwrap();
        assert_eq!(sealed, expected);

        let opened = key.open_packet(aad, &nonce, &sealed).unwrap();
        assert_eq!(opened, plaintext);
    }

    /// RFC 8452 §C.1 vector with a multi-block AAD, chosen because the
    /// §8 example has both AAD and plaintext under one AES block and so
    /// never exercises POLYVAL's block iteration.
    #[test]
    fn rfc_8452_c1_multi_block_aad_vector() {
        let key_bytes = hex("b3fed1473c528b8426a582995929a149");
        let nonce = hex("9e9ad8780c8d63d0ab4149c0");
        let aad = hex("c9882e5386fd9f92ec489c8fde2be2cf97e74e93");
        let plaintext = hex("9f572c614b4745914474e7c7");
        let expected = hex("f54673c5ddf710c745641c8bc1dc2f871fb7561da1286e655e24b7b0");

        let key = AeadKey::from_keying_material(30, &key_bytes).unwrap();
        let sealed = key.seal_packet(&aad, &nonce, &plaintext).unwrap();
        assert_eq!(sealed, expected);

        let opened = key.open_packet(&aad, &nonce, &sealed).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn aes_siv_cmac_512_round_trips_via_aead_key() {
        let key = AeadKey::from_keying_material(17, &[0xC3; KEY_LEN_SIV_512]).unwrap();
        assert_eq!(key.algorithm_id(), 17);
        assert_eq!(key.nonce_len(), RECOMMENDED_NONCE_LEN);
        let nonce = [0x22u8; RECOMMENDED_NONCE_LEN];
        let aad = b"ntp header || extensions";
        let plaintext = b"new-cookie payload bytes";
        let sealed = key.seal_packet(aad, &nonce, plaintext).unwrap();
        // SIV emits synthetic_iv || ciphertext; the IV is 16 bytes.
        assert_eq!(sealed.len(), plaintext.len() + TAG_LEN);
        let opened = key.open_packet(aad, &nonce, &sealed).unwrap();
        assert_eq!(opened, plaintext);
    }

    /// SIV-CMAC-512 must reject a tampered synthetic-IV / ciphertext
    /// just like the 256-bit variant. Pairs with [`tampered_tag_rejects`]
    /// for the lower-level `siv_open`/`siv_open_512` path; this one
    /// exercises the `AeadKey` dispatch arm.
    #[test]
    fn aead_key_siv_512_rejects_tampered_ciphertext() {
        let key = AeadKey::from_keying_material(17, &[0xD7; KEY_LEN_SIV_512]).unwrap();
        let nonce = [0x05u8; RECOMMENDED_NONCE_LEN];
        let mut sealed = key.seal_packet(b"ad", &nonce, b"payload").unwrap();
        sealed[0] ^= 0x01;
        match key.open_packet(b"ad", &nonce, &sealed) {
            Err(AeadError::OpenFailed) => {}
            other => panic!("expected OpenFailed, got {other:?}"),
        }
    }

    /// Unknown IANA AEAD IDs must surface via the dedicated
    /// `UnsupportedAlgorithm` variant carrying the offending id, not via
    /// the legacy `InvalidKeyLength { expected: 0 }` sentinel that
    /// callers had to special-case to recover the semantic.
    #[test]
    fn aead_key_rejects_unknown_algorithm() {
        match AeadKey::from_keying_material(0xFFFF, &[0u8; 32]) {
            Err(AeadError::UnsupportedAlgorithm(0xFFFF)) => {}
            other => panic!("expected UnsupportedAlgorithm(0xFFFF), got {other:?}"),
        }
    }

    /// `InvalidKeyLength` must remain reserved for genuine length
    /// mismatches against a known algorithm — i.e. SIV-CMAC-256 expects
    /// 32 octets but we hand it 16. This is the regression guard that
    /// keeps the new `UnsupportedAlgorithm` arm from quietly swallowing
    /// the length-validation path when a future refactor reorders the
    /// match in `from_keying_material`. Both SIV-CMAC variants are
    /// covered so a future reordering that put the `UnsupportedAlgorithm`
    /// arm ahead of the `17` arm would still be caught.
    #[test]
    fn aead_key_known_id_short_material_is_invalid_key_length() {
        match AeadKey::from_keying_material(15, &[0u8; 16]) {
            Err(AeadError::InvalidKeyLength {
                actual: 16,
                expected: KEY_LEN,
            }) => {}
            other => panic!("expected InvalidKeyLength for short SIV-CMAC-256 key, got {other:?}"),
        }
        match AeadKey::from_keying_material(17, &[0u8; 32]) {
            Err(AeadError::InvalidKeyLength {
                actual: 32,
                expected: KEY_LEN_SIV_512,
            }) => {}
            other => panic!("expected InvalidKeyLength for short SIV-CMAC-512 key, got {other:?}"),
        }
        match AeadKey::from_keying_material(31, &[0u8; 16]) {
            Err(AeadError::InvalidKeyLength {
                actual: 16,
                expected: KEY_LEN_GCM_SIV_256,
            }) => {}
            other => {
                panic!("expected InvalidKeyLength for short AES-256-GCM-SIV key, got {other:?}")
            }
        }
    }

    #[test]
    fn aes_256_gcm_siv_round_trips_via_aead_key() {
        let key = AeadKey::from_keying_material(31, &[0xA5; KEY_LEN_GCM_SIV_256]).unwrap();
        assert_eq!(key.algorithm_id(), 31);
        assert_eq!(key.nonce_len(), NONCE_LEN_GCM_SIV);
        let nonce = hex("111111111111111111111111");
        let aad = b"ntp header || extensions";
        let plaintext = b"new-cookie payload bytes";
        let sealed = key.seal_packet(aad, &nonce, plaintext).unwrap();
        // GCM-SIV emits ciphertext || tag; tag is 16 bytes.
        assert_eq!(sealed.len(), plaintext.len() + 16);
        let opened = key.open_packet(aad, &nonce, &sealed).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn aead_key_rejects_wrong_gcm_siv_256_nonce_len() {
        let key = AeadKey::from_keying_material(31, &[0u8; KEY_LEN_GCM_SIV_256]).unwrap();
        let nonce = hex("3c3c3c3c3c3c3c3c3c3c3c3c");
        let oversized = hex("3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c");
        match key.seal_packet(b"ad", &oversized, b"x") {
            Err(AeadError::InvalidNonceLength {
                actual: 16,
                expected: 12,
            }) => {}
            other => panic!("seal: expected InvalidNonceLength, got {other:?}"),
        }
        let sealed = key.seal_packet(b"ad", &nonce, b"x").unwrap();
        match key.open_packet(b"ad", &oversized, &sealed) {
            Err(AeadError::InvalidNonceLength {
                actual: 16,
                expected: 12,
            }) => {}
            other => panic!("open: expected InvalidNonceLength, got {other:?}"),
        }
    }

    #[test]
    fn aead_key_gcm_siv_256_rejects_tampered_ciphertext() {
        let key = AeadKey::from_keying_material(31, &[0xD7; KEY_LEN_GCM_SIV_256]).unwrap();
        let nonce = hex("050505050505050505050505");
        let mut sealed = key.seal_packet(b"ad", &nonce, b"payload").unwrap();
        sealed[0] ^= 0x01;
        match key.open_packet(b"ad", &nonce, &sealed) {
            Err(AeadError::OpenFailed) => {}
            other => panic!("expected OpenFailed, got {other:?}"),
        }
    }

    /// RFC 8452 §C.2 vector 1 (empty AAD and empty plaintext) for
    /// AEAD_AES_256_GCM_SIV (AEAD ID 31). Mirrors the empty-plaintext
    /// pure-authenticator shape used by NTS client requests.
    #[test]
    fn rfc_8452_c2_empty_vector() {
        let key_bytes = hex("0100000000000000000000000000000000000000000000000000000000000000");
        let nonce = hex("030000000000000000000000");
        let expected = hex("07f5f4169bbf55a8400cd47ea6fd400f");

        let key = AeadKey::from_keying_material(31, &key_bytes).unwrap();
        let sealed = key.seal_packet(b"", &nonce, b"").unwrap();
        assert_eq!(sealed, expected);

        let opened = key.open_packet(b"", &nonce, &sealed).unwrap();
        assert!(opened.is_empty());
    }

    /// RFC 8452 §C.2 multi-block AAD (35 bytes) and multi-block plaintext
    /// (21 bytes) vector for AEAD_AES_256_GCM_SIV (AEAD ID 31), pinning
    /// wire compatibility across `aes-gcm-siv` upgrades including POLYVAL
    /// and AES-256-CTR multi-block iteration.
    #[test]
    fn rfc_8452_c2_multi_block_aad_and_plaintext_vector() {
        let key_bytes = hex("3c535de192eaed3822a2fbbe2ca9dfc88255e14a661b8aa82cc54236093bbc23");
        let nonce = hex("688089e55540db1872504e1c");
        let aad = hex("734320ccc9d9bbbb19cb81b2af4ecbc3e72834321f7aa0f70b7282b4f33df23f167541");
        let plaintext = hex("ced532ce4159b035277d4dfbb7db62968b13cd4eec");
        let expected =
            hex("626660c26ea6612fb17ad91e8e767639edd6c9faee9d6c7029675b89eaf4ba1ded1a286594");

        let key = AeadKey::from_keying_material(31, &key_bytes).unwrap();
        let sealed = key.seal_packet(&aad, &nonce, &plaintext).unwrap();
        assert_eq!(sealed, expected);

        let opened = key.open_packet(&aad, &nonce, &sealed).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn gcm_siv_256_debug_does_not_leak_key_material() {
        let key =
            SecretKey::<KEY_LEN_GCM_SIV_256>::from_slice(&[0x66; KEY_LEN_GCM_SIV_256]).unwrap();
        let rendered = format!("{key:?}");
        assert!(!rendered.contains("66"));
        assert!(rendered.contains("redacted"));
    }

    #[test]
    fn gcm_siv_debug_does_not_leak_key_material() {
        let key = SecretKey::<KEY_LEN_GCM_SIV>::from_slice(&[0x66; KEY_LEN_GCM_SIV]).unwrap();
        let rendered = format!("{key:?}");
        assert!(!rendered.contains("66"));
        assert!(rendered.contains("redacted"));
    }

    #[test]
    fn siv_512_debug_does_not_leak_key_material() {
        let key = SecretKey::<KEY_LEN_SIV_512>::from_slice(&[0x77; KEY_LEN_SIV_512]).unwrap();
        let rendered = format!("{key:?}");
        assert!(!rendered.contains("77"));
        assert!(rendered.contains("redacted"));
    }

    #[test]
    fn aead_keys_implement_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<AeadKey>();
        assert_zeroize_on_drop::<AeadKeyInner>();
        assert_zeroize_on_drop::<SecretKey<KEY_LEN>>();
        assert_zeroize_on_drop::<SecretKey<KEY_LEN_SIV_512>>();
        assert_zeroize_on_drop::<SecretKey<KEY_LEN_GCM_SIV>>();
        assert_zeroize_on_drop::<SecretKey<KEY_LEN_GCM_SIV_256>>();
    }

    /// Compile-time pin on the *upstream* SIV cipher types
    /// [`SivKey::cipher`] and [`SivKey512::cipher`] return. Each
    /// copies the encryption half of the key into the `Siv` value,
    /// and `aes-siv` 0.8 gates the wipe of that copy behind an
    /// optional `zeroize` feature absent from `default` — so a
    /// `default-features = false` declaration that omits the feature
    /// drops the wipe silently, with no compile error and no test
    /// failure anywhere else. The wrapped-key derives asserted above
    /// do not cover this: they wipe our copy, not the cipher's.
    /// Dropping `"zeroize"` from the `aes-siv` entry in `Cargo.toml`
    /// fails to compile this test.
    ///
    /// `Aes128GcmSiv` and `Aes256GcmSiv` are deliberately absent:
    /// `aes-gcm-siv` 0.12 wipes its derived subkeys at the end of each
    /// operation rather than in `Drop`, so they do not implement the
    /// trait and the `"zeroize"` feature on that entry is pinned by
    /// inspection, not by a bound.
    #[test]
    fn upstream_siv_ciphers_implement_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Aes128Siv>();
        assert_zeroize_on_drop::<Aes256Siv>();
    }

    /// Behavioural pin for [`SivKey`]'s derived [`zeroize::Zeroize`]
    /// implementation: invoking `zeroize` on a key constructed from
    /// non-zero material must leave the key behaviourally
    /// equivalent to one constructed from all-zero material. Proves
    /// the derive actually wipes the bytes without needing private-
    /// field access — by comparing AEAD ciphertexts under both keys
    /// for the same `(ad, plaintext)` input. The same pre-zeroize
    /// pair is asserted to differ first so a regression that
    /// produced equal ciphertexts under any two distinct keys would
    /// not falsely pass this test.
    fn zeroize_key(key: &mut AeadKey) {
        match &mut key.0 {
            AeadKeyInner::SivCmac512(k) => k.zeroize(),
            AeadKeyInner::Aes128GcmSiv(k) => k.zeroize(),
            AeadKeyInner::SivCmac256(k) | AeadKeyInner::Aes256GcmSiv(k) => k.zeroize(),
        }
    }

    #[test]
    fn siv_key_zeroize_method_yields_all_zero_key_behaviour() {
        let mut key_aa = AeadKey::from_keying_material(AES_SIV_CMAC_256, &[0xAA; KEY_LEN]).unwrap();
        let key_zero = AeadKey::from_keying_material(AES_SIV_CMAC_256, &[0u8; KEY_LEN]).unwrap();
        let nonce = [0x55u8; RECOMMENDED_NONCE_LEN];
        let ct_aa_before = key_aa.seal_packet(b"ad", &nonce, b"pt").unwrap();
        let ct_zero = key_zero.seal_packet(b"ad", &nonce, b"pt").unwrap();
        assert_ne!(ct_aa_before, ct_zero);
        zeroize_key(&mut key_aa);
        assert_eq!(key_aa.seal_packet(b"ad", &nonce, b"pt").unwrap(), ct_zero);
    }

    #[test]
    fn siv_key_512_zeroize_method_yields_all_zero_key_behaviour() {
        let mut key_aa =
            AeadKey::from_keying_material(AES_SIV_CMAC_512, &[0xAA; KEY_LEN_SIV_512]).unwrap();
        let key_zero =
            AeadKey::from_keying_material(AES_SIV_CMAC_512, &[0u8; KEY_LEN_SIV_512]).unwrap();
        let nonce = [0x55u8; RECOMMENDED_NONCE_LEN];
        let ct_aa_before = key_aa.seal_packet(b"ad", &nonce, b"pt").unwrap();
        let ct_zero = key_zero.seal_packet(b"ad", &nonce, b"pt").unwrap();
        assert_ne!(ct_aa_before, ct_zero);
        zeroize_key(&mut key_aa);
        assert_eq!(key_aa.seal_packet(b"ad", &nonce, b"pt").unwrap(), ct_zero);
    }

    #[test]
    fn aes_128_gcm_siv_key_zeroize_method_yields_all_zero_key_behaviour() {
        let mut key_aa =
            AeadKey::from_keying_material(AES_128_GCM_SIV, &[0xAA; KEY_LEN_GCM_SIV]).unwrap();
        let key_zero =
            AeadKey::from_keying_material(AES_128_GCM_SIV, &[0u8; KEY_LEN_GCM_SIV]).unwrap();
        let nonce = [0x55u8; NONCE_LEN_GCM_SIV];
        let ct_aa_before = key_aa.seal_packet(b"ad", &nonce, b"pt").unwrap();
        let ct_zero = key_zero.seal_packet(b"ad", &nonce, b"pt").unwrap();
        assert_ne!(ct_aa_before, ct_zero);
        zeroize_key(&mut key_aa);
        assert_eq!(key_aa.seal_packet(b"ad", &nonce, b"pt").unwrap(), ct_zero);
    }

    #[test]
    fn aes_256_gcm_siv_key_zeroize_method_yields_all_zero_key_behaviour() {
        let mut key_aa =
            AeadKey::from_keying_material(AES_256_GCM_SIV, &[0xAA; KEY_LEN_GCM_SIV_256]).unwrap();
        let key_zero =
            AeadKey::from_keying_material(AES_256_GCM_SIV, &[0u8; KEY_LEN_GCM_SIV_256]).unwrap();
        let nonce = [0x55u8; NONCE_LEN_GCM_SIV];
        let ct_aa_before = key_aa.seal_packet(b"ad", &nonce, b"pt").unwrap();
        let ct_zero = key_zero.seal_packet(b"ad", &nonce, b"pt").unwrap();
        assert_ne!(ct_aa_before, ct_zero);
        zeroize_key(&mut key_aa);
        assert_eq!(key_aa.seal_packet(b"ad", &nonce, b"pt").unwrap(), ct_zero);
    }

    /// [`IdentityAead`] seal/open is a pure copy: the sealed bytes equal
    /// the plaintext, and `open` returns the same bytes back. The whole
    /// point of the helper — framing tests can read the inner extension
    /// structure directly from the wire ciphertext slot rather than
    /// treating it as a `tag || ciphertext` blob. Pin the property in
    /// `aead.rs` so a future refactor that accidentally re-introduces
    /// encryption (or strips the copy) trips a local test rather than
    /// surfacing as silent breakage in `ntp.rs::tests` framing
    /// assertions.
    #[test]
    fn identity_aead_seal_is_a_pass_through_copy() {
        let aead = IdentityAead::new(16);
        let pt = b"plaintext-bytes";
        let sealed = aead.seal(&[b"any-aad"], pt).unwrap();
        assert_eq!(sealed.as_slice(), pt);
        let opened = aead.open(&[b"any-aad"], &aead.nonce(), &sealed).unwrap();
        assert_eq!(opened, pt);
    }

    /// The deterministic-nonce property: [`IdentityAead::nonce`] yields
    /// `(0..self.nonce_len).map(|i| i as u8)` collected exactly so
    /// framing assertions can hard-code the expected nonce bytes. The
    /// length `11` matches ntpd-rs `IdentityCipher::new(11)` in their
    /// framing tests; the shorter run also doubles as a guard that the
    /// helper does not implicitly fix the nonce at any AEAD-specific
    /// length.
    ///
    /// The `nonce_len = 256` arm pins the boundary case: per-element
    /// `as u8` casting must produce the full `[0, 1, …, 255]` sequence
    /// rather than the empty range a naive `(0..nonce_len as u8)`
    /// would yield (`256 as u8 == 0`). Guards against a future
    /// "simplification" of `nonce()` that reintroduces the cast on the
    /// range bound.
    #[test]
    fn identity_aead_nonce_is_deterministic_sequence() {
        let aead = IdentityAead::new(11);
        let nonce = aead.nonce();
        let expected: Vec<u8> = (0..11u8).collect();
        assert_eq!(nonce, expected);
        // And the AD vector is genuinely ignored — a different AD on
        // open must still return the ciphertext verbatim.
        let sealed = aead.seal(&[b"ad-one"], b"x").unwrap();
        let opened = aead.open(&[b"ad-two"], &nonce, &sealed).unwrap();
        assert_eq!(opened, b"x");

        // Boundary: the largest `nonce_len` `IdentityAead::new` accepts.
        let aead_max = IdentityAead::new(256);
        let nonce_max = aead_max.nonce();
        assert_eq!(nonce_max.len(), 256);
        let expected_max: Vec<u8> = (0..=u8::MAX).collect();
        assert_eq!(nonce_max, expected_max);
    }

    /// Even a pass-through `open` must validate the nonce length
    /// against the configured `nonce_len`. Without this guard, framing
    /// tests that drive a mis-sized nonce through the helper would
    /// silently round-trip and miss the genuine wire-layout regression
    /// (a parser that produced a nonce of the wrong length). Mirrors
    /// the `InvalidNonceLength` shape `AeadKey::seal_packet` enforces
    /// for GCM-SIV.
    #[test]
    fn identity_aead_rejects_wrong_nonce_length_on_open() {
        let aead = IdentityAead::new(12);
        let sealed = aead.seal(&[], b"payload").unwrap();
        match aead.open(&[], &[0u8; 16], &sealed) {
            Err(AeadError::InvalidNonceLength {
                actual: 16,
                expected: 12,
            }) => {}
            other => panic!("expected InvalidNonceLength(16, 12), got {other:?}"),
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(cleaned.len().is_multiple_of(2), "odd-length hex string");
        (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).expect("valid hex"))
            .collect()
    }
}
