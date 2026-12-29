use super::*;
use zeroize::Zeroizing;

use crate::nts::aead::{AeadKey, IdentityAead, NONCE_LEN_GCM_SIV};
use crate::nts::test_helpers::{
    craft_response, craft_response_with, craft_unauthenticated_ntsn, fresh_keys, sample_request,
    CLIENT_TX, COOKIE, S2C, UID,
};

mod header {
    use super::*;

    #[test]
    fn header_round_trips() {
        let h = NtpHeader {
            li_vn_mode: 0x24,
            stratum: 2,
            poll: 6,
            precision: -20,
            root_delay: 0x0001_2345,
            root_dispersion: 0x0000_ABCD,
            reference_id: *b"GPS\0",
            reference_timestamp: 1,
            origin_timestamp: 2,
            receive_timestamp: 3,
            transmit_timestamp: 4,
        };
        let bytes = h.to_bytes();
        assert_eq!(NtpHeader::from_bytes(&bytes), h);
    }

    #[test]
    fn client_header_has_canonical_li_vn_mode() {
        let h = NtpHeader::client_request(123);
        assert_eq!(h.li_vn_mode, 0x23);
        assert_eq!(h.version(), 4);
        assert_eq!(h.mode(), mode::CLIENT);
    }

    /// Sanity-check the bit-shifting in `NtpHeader::leap()` so the
    /// downstream LI=3 rejection has a stable foundation. Each LI value
    /// (`00`, `01`, `10`, `11`) must round-trip through the standard
    /// `LL VVV MMM` packing with VN=4 and Mode=server.
    #[test]
    fn leap_indicator_extracts_two_high_bits() {
        for li in 0u8..=3 {
            let li_vn_mode = (li << 6) | (VERSION_4 << 3) | mode::SERVER;
            let mut h = NtpHeader::client_request(0);
            h.li_vn_mode = li_vn_mode;
            assert_eq!(h.leap(), li, "leap() failed to recover LI={li:#b}");
            assert_eq!(h.version(), VERSION_4);
            assert_eq!(h.mode(), mode::SERVER);
        }
    }
}

mod extensions {
    use super::*;

    #[test]
    fn encode_extension_meets_rfc_7822_minimum() {
        let bytes = encode_extension(0x0104, &[1, 2, 3, 4]);
        assert_eq!(bytes.len(), EXT_MIN_TOTAL);
        assert_eq!(&bytes[..2], &[0x01, 0x04]);
        assert_eq!(&bytes[2..4], &[0x00, 0x10]);
        assert_eq!(&bytes[4..8], &[1, 2, 3, 4]);
        assert_eq!(&bytes[8..], &[0; 8]);
    }

    #[test]
    fn encode_extension_aligns_to_four_bytes() {
        let body: Vec<u8> = (0..21).collect();
        let bytes = encode_extension(0x0204, &body);
        assert_eq!(bytes.len() % 4, 0);
        assert_eq!(bytes.len(), 28);
        assert_eq!(u16::from_be_bytes([bytes[2], bytes[3]]) as usize, 28);
    }

    #[test]
    fn parse_extensions_rejects_unaligned_length() {
        let mut bytes = vec![0x01, 0x04, 0x00, 0x11];
        bytes.extend_from_slice(&[0u8; 13]);
        match parse_extensions(&bytes) {
            Err(NtpError::InvalidExtensionLength) => {}
            other => panic!("expected InvalidExtensionLength, got {other:?}"),
        }
    }

    #[test]
    fn parse_extensions_rejects_below_minimum() {
        let bytes = vec![
            0x01, 0x04, 0x00, 0x0C, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        ];
        match parse_extensions(&bytes) {
            Err(NtpError::InvalidExtensionLength) => {}
            other => panic!("expected InvalidExtensionLength, got {other:?}"),
        }
    }

    #[test]
    fn parse_extensions_rejects_overflow() {
        let bytes = vec![0x01, 0x04, 0x00, 0x18, 0u8, 0u8, 0u8, 0u8];
        match parse_extensions(&bytes) {
            Err(NtpError::InvalidExtensionLength) => {}
            other => panic!("expected InvalidExtensionLength, got {other:?}"),
        }
    }
}

mod authenticator {
    use super::*;

    #[test]
    fn authenticator_body_round_trips() {
        let nonce = [0x77u8; 16];
        let ct = [0x88u8; 32];
        let body = encode_authenticator_body(&nonce, &ct, 4).unwrap();
        assert_eq!(body.len() % 4, 0);
        let parsed = parse_authenticator_body(&body).unwrap();
        assert_eq!(parsed.nonce, nonce);
        assert_eq!(parsed.ciphertext, ct);
    }

    /// Companion to [`authenticator_body_round_trips`] using
    /// [`IdentityAead`] to pin the AEAD-agnosticism of
    /// [`encode_authenticator_body`] / [`parse_authenticator_body`]:
    /// the framing layer must accept whatever the AEAD layer produces
    /// without coupling to algorithm-specific tag/nonce lengths.
    ///
    /// Identity-AEAD's pass-through `seal` makes the inner extension
    /// structure visible verbatim in the wire ciphertext slot, so
    /// framing assertions can pin the on-wire layout without driving a
    /// real AES-SIV-CMAC round trip and treating the ciphertext as an
    /// opaque blob. The nonce length `11` mirrors ntpd-rs's
    /// `IdentityCipher::new(11)` in their framing tests; it also
    /// exercises the non-aligned-to-4 padding path in
    /// `encode_authenticator_body` (`nonce_padded = ceil(11/4)*4 = 12`)
    /// that a 16-byte SIV nonce would skip.
    ///
    /// Ticket: bd nts-fa3.
    #[test]
    fn authenticator_body_round_trips_under_identity_aead() {
        let aead = IdentityAead::new(11);
        let nonce = aead.nonce();
        // A "structured" plaintext — one NTS Cookie extension — so the
        // assertion proves the wire ciphertext slot carries the exact
        // encoded extension bytes, not just arbitrary 0x88 padding.
        let plaintext = encode_extension(ext_type::NTS_COOKIE, &[0xAB; 32]);
        let sealed = aead.seal(&[b"aad-header"], &plaintext).unwrap();
        assert_eq!(
            sealed, plaintext,
            "IdentityAead must surface the plaintext verbatim",
        );
        let body = encode_authenticator_body(&nonce, &sealed, 0).unwrap();
        let parsed = parse_authenticator_body(&body).unwrap();
        assert_eq!(parsed.nonce, nonce.as_slice());
        assert_eq!(parsed.ciphertext, plaintext.as_slice());
        let opened = aead
            .open(&[b"aad-header"], parsed.nonce, parsed.ciphertext)
            .unwrap();
        assert_eq!(opened, plaintext);
    }
}

mod request_build {
    use super::*;

    #[test]
    fn build_request_emits_well_formed_packet() {
        let (c2s, _) = fresh_keys();
        let req = sample_request();
        let packet = build_client_request(&req, &c2s).unwrap();
        assert!(packet.len() > HEADER_LEN);
        assert_eq!(packet[0], LI_VN_MODE_CLIENT);
        let exts = parse_extensions(&packet[HEADER_LEN..]).unwrap();
        assert_eq!(exts.len(), 3);
        assert_eq!(exts[0].field_type, ext_type::UNIQUE_IDENTIFIER);
        assert_eq!(exts[1].field_type, ext_type::NTS_COOKIE);
        assert_eq!(exts[2].field_type, ext_type::NTS_AUTHENTICATOR);
        assert_eq!(exts[0].body, UID);
        assert_eq!(exts[1].body, COOKIE);
    }

    #[test]
    fn build_request_includes_placeholders() {
        let (c2s, _) = fresh_keys();
        let mut req = sample_request();
        req.placeholder_count = 4;
        let packet = build_client_request(&req, &c2s).unwrap();
        let exts = parse_extensions(&packet[HEADER_LEN..]).unwrap();
        // 1 UID + 1 Cookie + 4 Placeholder + 1 Authenticator = 7
        assert_eq!(exts.len(), 7);
        for ext in &exts[2..6] {
            assert_eq!(ext.field_type, ext_type::NTS_COOKIE_PLACEHOLDER);
            assert_eq!(ext.body.len(), COOKIE.len());
        }
    }

    /// The size projection driving the [`MAX_CLIENT_PACKET_BYTES`] guard
    /// must agree exactly with what the encoder actually emits. A
    /// projection that under-counts would let an oversized datagram
    /// through; one that over-counts would refuse conforming requests.
    /// Pinned across a spread of placeholder counts because the
    /// placeholder term is the only one that scales.
    #[test]
    fn build_request_projection_matches_encoded_length() {
        let (c2s, _) = fresh_keys();
        for placeholder_count in [0usize, 1, 4] {
            let mut req = sample_request();
            req.placeholder_count = placeholder_count;
            let packet = build_client_request(&req, &c2s).unwrap();
            let projected = HEADER_LEN
                + extension_total_len(req.unique_id.len())
                + extension_total_len(req.cookie.len())
                + placeholder_count * extension_total_len(req.cookie.len())
                + extension_total_len(authenticator_body_len(req.nonce.len()));
            assert_eq!(
                projected,
                packet.len(),
                "projection diverged at placeholder_count={placeholder_count}",
            );
        }
    }

    /// A cookie at exactly the cap must still build — inclusive bound.
    #[test]
    fn build_request_accepts_cookie_at_size_cap() {
        let (c2s, _) = fresh_keys();
        let mut req = sample_request();
        req.cookie = Zeroizing::new(vec![0xAB; crate::nts::cookies::MAX_COOKIE_LEN]);
        req.placeholder_count = 1;
        build_client_request(&req, &c2s).expect("cookie at the cap must build");
    }

    /// One octet past the cap is refused before any packet bytes are
    /// allocated. Only reachable via a hand-minted [`ClientRequest`];
    /// the jar-sourced production path cannot hold such a cookie.
    #[test]
    fn build_request_rejects_oversized_cookie() {
        let (c2s, _) = fresh_keys();
        let over = crate::nts::cookies::MAX_COOKIE_LEN + 1;
        let mut req = sample_request();
        req.cookie = Zeroizing::new(vec![0xAB; over]);
        match build_client_request(&req, &c2s) {
            Err(NtpError::CookieTooLarge { actual }) => assert_eq!(actual, over),
            other => panic!("expected CookieTooLarge, got {other:?}"),
        }
    }

    /// The cookie cap alone does not bound the packet: `placeholder_count`
    /// is caller-supplied and each placeholder is sized to the cookie, so
    /// a conforming cookie with enough placeholders still overruns
    /// [`MAX_CLIENT_PACKET_BYTES`]. This is the case the packet guard
    /// exists for.
    #[test]
    fn build_request_rejects_oversized_packet_from_placeholder_count() {
        let (c2s, _) = fresh_keys();
        let mut req = sample_request();
        req.cookie = Zeroizing::new(vec![0xAB; crate::nts::cookies::MAX_COOKIE_LEN]);
        req.placeholder_count = 8;
        match build_client_request(&req, &c2s) {
            Err(NtpError::PacketTooLarge { actual }) => {
                assert!(
                    actual > MAX_CLIENT_PACKET_BYTES,
                    "reported size {actual} must exceed the cap",
                );
            }
            other => panic!("expected PacketTooLarge, got {other:?}"),
        }
    }

    /// A `placeholder_count` large enough to overflow the projection must
    /// still be refused. The failure mode this guards is subtle: the
    /// projection is a sum, so a term that wraps produces a *small*
    /// total that slips under [`MAX_CLIENT_PACKET_BYTES`] and passes the
    /// check. Saturating arithmetic pins the total at [`usize::MAX`]
    /// instead, so the request is refused. Release builds wrap silently,
    /// which is exactly where the guard would matter.
    #[test]
    fn build_request_rejects_overflowing_placeholder_count() {
        let (c2s, _) = fresh_keys();
        let mut req = sample_request();
        req.placeholder_count = usize::MAX;
        match build_client_request(&req, &c2s) {
            Err(NtpError::PacketTooLarge { actual }) => {
                assert!(
                    actual > MAX_CLIENT_PACKET_BYTES,
                    "overflowed projection must saturate above the cap, got {actual}",
                );
            }
            other => panic!("expected PacketTooLarge, got {other:?}"),
        }
    }

    /// The projection helpers saturate rather than wrap, so a body length
    /// near [`usize::MAX`] cannot produce a small total. Unreachable from
    /// a real `Vec` — the allocation would fail first — but the helper is
    /// `pub`, and the guard depends on it failing safe.
    #[test]
    fn extension_total_len_saturates_instead_of_wrapping() {
        assert_eq!(extension_total_len(usize::MAX), usize::MAX);
    }

    /// Pins the headroom relationship the two caps are chosen for: a
    /// cookie at [`crate::nts::cookies::MAX_COOKIE_LEN`] with the
    /// production `PLACEHOLDERS_PER_QUERY` of 1 must fit inside
    /// [`MAX_CLIENT_PACKET_BYTES`]. Raising the cookie cap without
    /// raising the packet cap would make every production request fail
    /// the packet guard; this test fails first if that happens.
    #[test]
    fn worst_case_production_request_fits_packet_cap() {
        let (c2s, _) = fresh_keys();
        let mut req = sample_request();
        req.cookie = Zeroizing::new(vec![0xAB; crate::nts::cookies::MAX_COOKIE_LEN]);
        req.placeholder_count = 1;
        let packet = build_client_request(&req, &c2s)
            .expect("max-size cookie with one placeholder must fit the packet cap");
        assert!(
            packet.len() <= MAX_CLIENT_PACKET_BYTES,
            "worst-case production request is {} bytes, over the {MAX_CLIENT_PACKET_BYTES} cap",
            packet.len(),
        );
    }
}

mod parse_response {
    use super::*;

    #[test]
    fn parse_response_recovers_fresh_cookies() {
        let (_, s2c) = fresh_keys();
        let cookies: &[&[u8]] = &[&[0xAA; 64], &[0xBB; 64], &[0xCC; 64]];
        let packet = craft_response(&UID, cookies, &s2c);
        let parsed = parse_server_response(&packet, &UID, CLIENT_TX, &s2c).unwrap();
        assert_eq!(parsed.unique_id, UID);
        assert_eq!(parsed.fresh_cookies.len(), 3);
        assert_eq!(*parsed.fresh_cookies[0], cookies[0]);
        assert_eq!(*parsed.fresh_cookies[2], cookies[2]);
        assert_eq!(parsed.header.mode(), mode::SERVER);
        assert_eq!(parsed.header.origin_timestamp, CLIENT_TX);
    }

    /// An oversized cookie in an AEAD-authenticated response is filtered
    /// out, not treated as a packet-level failure: the sample is sound
    /// and discarding it would trade a real synchronisation for a cookie
    /// the client is free to ignore. Conforming cookies in the same
    /// packet still land, and the drop is reported in
    /// `oversized_cookies_dropped` so the jar starving is observable
    /// rather than silent (bd nts-r11f.4).
    #[test]
    fn parse_response_filters_oversized_cookies_and_keeps_sample() {
        let (_, s2c) = fresh_keys();
        let over = vec![0xDD; crate::nts::cookies::MAX_COOKIE_LEN + 1];
        let at_cap = vec![0xEE; crate::nts::cookies::MAX_COOKIE_LEN];
        let cookies: &[&[u8]] = &[&[0xAA; 64], &over, &at_cap];
        let packet = craft_response(&UID, cookies, &s2c);
        let parsed = parse_server_response(&packet, &UID, CLIENT_TX, &s2c)
            .expect("oversized cookie must not fail the packet");
        assert_eq!(parsed.oversized_cookies_dropped, 1);
        assert_eq!(parsed.undersized_cookies_dropped, 0);
        assert_eq!(parsed.fresh_cookies.len(), 2);
        assert_eq!(*parsed.fresh_cookies[0], cookies[0]);
        assert_eq!(*parsed.fresh_cookies[1], at_cap);
        assert_eq!(parsed.header.origin_timestamp, CLIENT_TX);
    }

    /// A response carrying only conforming cookies must report a zero
    /// drop count, so the counter is a usable signal rather than noise.
    #[test]
    fn parse_response_reports_zero_drops_for_conforming_cookies() {
        let (_, s2c) = fresh_keys();
        let packet = craft_response(&UID, &[&[0xAB; 64]], &s2c);
        let parsed = parse_server_response(&packet, &UID, CLIENT_TX, &s2c).unwrap();
        assert_eq!(parsed.oversized_cookies_dropped, 0);
        assert_eq!(parsed.undersized_cookies_dropped, 0);
    }

    /// Compile-time pin that `ServerResponse::fresh_cookies` carries
    /// `Zeroizing<Vec<u8>>` elements so the harvested cookies are
    /// wiped from RAM wherever the response drops — including the
    /// `deposit_cookies` discard paths (stale generation, evicted
    /// session) that never reach the `CookieJar`. A regression that
    /// reverted the element type to `Vec<u8>` would re-open the
    /// residual-memory-scrape surface bd nts-wpvd / NTS-61 closed;
    /// the helper accepts only `&Zeroizing<Vec<u8>>` so this test
    /// fails at compile time on that regression. Mirrors the pin on
    /// `CookieJar::take` in `cookies.rs`.
    ///
    /// Also pins the redacted `Debug`: the rendered form must expose
    /// the cookie *count* but never the cookie *bytes*.
    #[test]
    fn fresh_cookies_are_zeroizing_wrapped_and_debug_redacted() {
        fn assert_zeroizing_vec(_: &Zeroizing<Vec<u8>>) {}
        let (_, s2c) = fresh_keys();
        let packet = craft_response(&UID, &[&[0xAB; 64]], &s2c);
        let parsed = parse_server_response(&packet, &UID, CLIENT_TX, &s2c).unwrap();
        assert_zeroizing_vec(&parsed.fresh_cookies[0]);

        let rendered = format!("{parsed:?}");
        assert!(
            rendered.contains("<redacted; 1 cookies>"),
            "Debug output must render the redaction placeholder \
             (full output: {rendered})",
        );
        // A leaked cookie would render as `[171, 171, 171, ...]`
        // (0xAB = 171). Match on three consecutive elements rather
        // than a bare "171" so a header timestamp whose decimal
        // rendering happens to contain that substring cannot
        // false-positive the pin.
        assert!(
            !rendered.contains("171, 171, 171"),
            "Debug output must not leak cookie bytes \
             (full output: {rendered})",
        );
    }

    /// `nts-3eu` acceptance criterion (RFC 8915 §5.5): new cookies
    /// must be sourced **only** from the AEAD-decrypted body of the
    /// server response. A `NewCookie`-shaped extension placed in the
    /// AAD slot (between the canonical UID extension and the
    /// Authenticator) is authenticated against tampering but is not
    /// encrypted, so an off-path observer who sees one valid response
    /// could rewrite that slot to swap a client's cookie pool for
    /// attacker-minted bytes. The cookie-extraction sweep in
    /// `parse_server_response` is scoped to the plaintext returned
    /// by `s2c_key.open_packet(...)` for exactly this reason; this
    /// test pins the invariant so a future refactor that widens
    /// the sweep to the full extension chain (cleartext + AAD +
    /// decrypted) breaks loudly rather than silently.
    ///
    /// Mirrors the property pinned by ntpd-rs's
    /// `test_new_cookies_only_from_encrypted` (v1.7.2 lines
    /// 2284-2301), adapted to our `Vec<RawExt>` model where the
    /// Authenticator extension is the AAD/ciphertext boundary
    /// rather than ntpd-rs's flat `ExtensionFieldData` slot model.
    ///
    /// Scoped to the source-of-cookies invariant across all three
    /// positions a cookie extension can occupy on the wire: in the
    /// cleartext AAD before the Authenticator, encrypted inside the
    /// Authenticator plaintext, and unauthenticated after the
    /// Authenticator (which RFC 8915 §5.7 requires clients to ignore).
    /// Only the encrypted cookie may enter `fresh_cookies`, and an
    /// oversized unauthenticated trailing cookie must not increment
    /// `oversized_cookies_dropped`.
    #[test]
    fn parse_response_only_returns_cookies_from_decrypted_body() {
        let (_, s2c) = fresh_keys();
        let aead_cookie = [1u8; 16];
        let aad_cookie = [2u8; 16];
        let trailing_cookie = [3u8; 16];
        let oversized_trailing_cookie = [4u8; crate::nts::cookies::MAX_COOKIE_LEN + 4];
        let mut packet = craft_response_with(
            &UID,
            &[&aead_cookie],
            &s2c,
            &[(ext_type::NTS_COOKIE, &aad_cookie)],
            |_| {},
        );
        packet.extend_from_slice(&encode_extension(ext_type::NTS_COOKIE, &trailing_cookie));
        packet.extend_from_slice(&encode_extension(
            ext_type::NTS_COOKIE,
            &oversized_trailing_cookie,
        ));
        let parsed = parse_server_response(&packet, &UID, CLIENT_TX, &s2c).unwrap();
        assert_eq!(
            parsed.fresh_cookies.len(),
            1,
            "unencrypted NTS_COOKIE leaked into the fresh-cookie list (got {:?})",
            parsed.fresh_cookies,
        );
        assert_eq!(
            *parsed.fresh_cookies[0],
            aead_cookie.to_vec(),
            "fresh cookie is not the AEAD-internal one; \
             observed {:?}, expected the AEAD body and never AAD/trailing values",
            parsed.fresh_cookies[0],
        );
        assert_eq!(
            parsed.oversized_cookies_dropped, 0,
            "trailing unauthenticated cookie must not count as oversized_cookies_dropped",
        );
        assert_eq!(
            parsed.undersized_cookies_dropped, 0,
            "trailing unauthenticated cookie must not count as undersized_cookies_dropped",
        );
    }

    #[test]
    fn parse_response_rejects_tampered_authenticator() {
        let (_, s2c) = fresh_keys();
        let mut packet = craft_response(&UID, &[&[0xAA; 64]], &s2c);
        // Flip the last ciphertext byte (well past the nonce).
        let last = packet.len() - 1;
        packet[last] ^= 0x01;
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::Aead(_)) => {}
            other => panic!("expected Aead error, got {other:?}"),
        }
    }

    #[test]
    fn parse_response_rejects_tampered_aad() {
        let (_, s2c) = fresh_keys();
        let mut packet = craft_response(&UID, &[&[0xAA; 64]], &s2c);
        // Flip a byte in the NTP header (covered by the AEAD's AD).
        packet[8] ^= 0x80;
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::Aead(_)) => {}
            other => panic!("expected Aead error from AAD tamper, got {other:?}"),
        }
    }

    #[test]
    fn parse_response_rejects_wrong_unique_id() {
        let (_, s2c) = fresh_keys();
        let other_uid = [0x99u8; 32];
        let packet = craft_response(&other_uid, &[&[0xAA; 64]], &s2c);
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::UniqueIdentifierMismatch) => {}
            other => panic!("expected UniqueIdentifierMismatch, got {other:?}"),
        }
    }

    #[test]
    fn parse_response_rejects_client_mode_packet() {
        let (_, s2c) = fresh_keys();
        let mut packet = craft_response(&UID, &[&[0xAA; 64]], &s2c);
        packet[0] = (VERSION_4 << 3) | mode::CLIENT;
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::UnexpectedMode { actual }) if actual == mode::CLIENT => {}
            other => panic!("expected UnexpectedMode, got {other:?}"),
        }
    }

    /// RFC 8915 §5.7 (`nts-lge4.9`): unauthenticated extension fields
    /// appearing after the NTS Authenticator must be ignored rather than
    /// rejecting the authenticated reply, and must never affect `header`,
    /// `unique_id`, `fresh_cookies`, or `oversized_cookies_dropped`.
    #[test]
    fn parse_response_ignores_unauthenticated_extensions_after_authenticator() {
        let (_, s2c) = fresh_keys();
        let cookie = [0xAAu8; 64];
        let base = craft_response(&UID, &[&cookie], &s2c);
        let baseline = parse_server_response(&base, &UID, CLIENT_TX, &s2c).unwrap();

        // 1. 28-octet unknown extension after the Authenticator (exact repro).
        let mut with_unknown = base.clone();
        with_unknown.extend_from_slice(&encode_extension(0x0904, &[0x77; 24]));
        assert_eq!(with_unknown.len() - base.len(), 28);
        let parsed_unknown = parse_server_response(&with_unknown, &UID, CLIENT_TX, &s2c)
            .expect("28-octet trailing extension after Authenticator must be ignored");
        assert_eq!(parsed_unknown.header, baseline.header);
        assert_eq!(parsed_unknown.unique_id, baseline.unique_id);
        assert_eq!(parsed_unknown.fresh_cookies, baseline.fresh_cookies);
        assert_eq!(parsed_unknown.oversized_cookies_dropped, 0);
        assert_eq!(parsed_unknown.undersized_cookies_dropped, 0);

        // 2. Trailing UID, cookie, oversized cookie, and second Authenticator
        //    after a valid Authenticator are all unauthenticated and ignored.
        let mut with_many = base;
        with_many.extend_from_slice(&encode_extension(ext_type::UNIQUE_IDENTIFIER, &[0xEE; 32]));
        with_many.extend_from_slice(&encode_extension(ext_type::NTS_COOKIE, &[0xBB; 32]));
        with_many.extend_from_slice(&encode_extension(
            ext_type::NTS_COOKIE,
            &[0xCC; crate::nts::cookies::MAX_COOKIE_LEN + 8],
        ));
        with_many.extend_from_slice(&encode_extension(ext_type::NTS_AUTHENTICATOR, &[0xDD; 24]));
        let parsed_many = parse_server_response(&with_many, &UID, CLIENT_TX, &s2c)
            .expect("multiple trailing extensions after Authenticator must be ignored");
        assert_eq!(parsed_many.header, baseline.header);
        assert_eq!(parsed_many.unique_id, UID.to_vec());
        assert_eq!(parsed_many.fresh_cookies, baseline.fresh_cookies);
        assert_eq!(parsed_many.oversized_cookies_dropped, 0);
        assert_eq!(parsed_many.undersized_cookies_dropped, 0);
    }

    /// RFC 8915 §5.7 security boundary: an unauthenticated `UNIQUE_IDENTIFIER`
    /// placed *after* the Authenticator must never satisfy the required
    /// authenticated Unique Identifier check when no UID precedes the
    /// Authenticator.
    #[test]
    fn parse_response_rejects_missing_authenticated_uid_even_with_trailing_uid() {
        let (_, s2c) = fresh_keys();
        let mut header = NtpHeader::client_request(0);
        header.li_vn_mode = (VERSION_4 << 3) | mode::SERVER;
        header.stratum = 1;
        header.origin_timestamp = CLIENT_TX;
        let mut pkt = header.to_bytes().to_vec();
        let mut nonce = vec![0u8; s2c.nonce_len()];
        getrandom::fill(&mut nonce).expect("generate test nonce");
        let plaintext = encode_extension(ext_type::NTS_COOKIE, &[0xAA; 24]);
        let ct = s2c
            .seal_packet(&pkt, &nonce, &plaintext)
            .expect("seal reply without UID in AAD");
        let auth = encode_authenticator_body(&nonce, &ct, 0).expect("encode auth");
        pkt.extend_from_slice(&encode_extension(ext_type::NTS_AUTHENTICATOR, &auth));
        // Splice a matching UID only *after* the Authenticator.
        pkt.extend_from_slice(&encode_extension(ext_type::UNIQUE_IDENTIFIER, &UID));

        assert!(matches!(
            parse_server_response(&pkt, &UID, CLIENT_TX, &s2c),
            Err(NtpError::MissingUniqueIdentifier),
        ));
    }

    /// Outer cleartext extension fields after the Authenticator are still
    /// framed per RFC 7822 §7.5 (minimum 16 octets, multiple of 4, complete):
    /// truncated or sub-16-octet trailing bytes fail as unauthenticated wire
    /// framing errors (never rekey signals).
    #[test]
    fn parse_response_rejects_malformed_trailing_extension_after_authenticator() {
        let (_, s2c) = fresh_keys();
        let base = craft_response(&UID, &[&[0xAA; 32]], &s2c);

        let mut truncated = base.clone();
        truncated.extend_from_slice(&[0x09, 0x04]);
        let err = parse_server_response(&truncated, &UID, CLIENT_TX, &s2c)
            .expect_err("truncated trailing extension must fail");
        assert!(matches!(err, NtpError::TruncatedExtension));
        assert!(!err.is_authenticated() && !err.is_rekey_signal());

        let mut short_cleartext = base;
        short_cleartext.extend_from_slice(&[0x09, 0x04, 0x00, 0x08, 1, 2, 3, 4]);
        let err = parse_server_response(&short_cleartext, &UID, CLIENT_TX, &s2c)
            .expect_err("8-octet cleartext trailing extension violates RFC 7822");
        assert!(matches!(err, NtpError::InvalidExtensionLength));
        assert!(!err.is_authenticated() && !err.is_rekey_signal());
    }

    fn seal_reply_with_plaintext(s2c: &AeadKey, plaintext: &[u8]) -> Vec<u8> {
        let mut header = NtpHeader::client_request(0);
        header.li_vn_mode = (VERSION_4 << 3) | mode::SERVER;
        header.stratum = 1;
        header.origin_timestamp = CLIENT_TX;
        let mut pkt = header.to_bytes().to_vec();
        pkt.extend_from_slice(&encode_extension(ext_type::UNIQUE_IDENTIFIER, &UID));
        let mut nonce = vec![0u8; s2c.nonce_len()];
        getrandom::fill(&mut nonce).expect("generate test nonce");
        let ct = s2c
            .seal_packet(&pkt, &nonce, plaintext)
            .expect("seal reply");
        let auth = encode_authenticator_body(&nonce, &ct, 0).expect("encode auth");
        pkt.extend_from_slice(&encode_extension(ext_type::NTS_AUTHENTICATOR, &auth));
        pkt
    }

    /// RFC 8915 §5.6 (`nts-lge4.9`): encrypted extension fields inside the
    /// Authenticator plaintext may be arbitrarily short (minimum 4 octets,
    /// multiple of 4), whereas cleartext outer extensions still require the
    /// 16-octet RFC 7822 minimum. Invalid lengths (0, unaligned, overflow,
    /// truncated) inside the plaintext must still fail cleanly without looping.
    #[test]
    fn parse_response_accepts_short_encrypted_extensions_and_rejects_invalid_lengths() {
        let (c2s, s2c) = fresh_keys();

        // 1. Valid reply holding valid cookies (24-byte and exact 12-byte
        //    minimum) plus 4-, 8-, and 12-octet unknown encrypted extensions
        //    and undersized 0-, 4-, and 8-byte encrypted cookies. The short
        //    encrypted extensions must be accepted, undersized cookies (< 12
        //    bytes) skipped without failing the sample or bumping
        //    `oversized_cookies_dropped`, and every accepted cookie must
        //    round-trip verbatim through `build_client_request` without
        //    outer RFC 7822 padding mutating its bytes.
        let cookie = [0xAAu8; 24];
        let min_cookie = [0x55u8; 12];
        let mut plaintext = encode_extension(ext_type::NTS_COOKIE, &cookie);
        // 8-octet encrypted extension (exact repro).
        plaintext.extend_from_slice(&[0x09, 0x04, 0x00, 0x08, 1, 2, 3, 4]);
        // 4-octet empty encrypted extension.
        plaintext.extend_from_slice(&[0x09, 0x05, 0x00, 0x04]);
        // 12-octet encrypted extension.
        plaintext.extend_from_slice(&[0x09, 0x06, 0x00, 0x0C, 5, 6, 7, 8, 9, 10, 11, 12]);
        // Undersized encrypted NTS_COOKIEs (0-, 4-, and 8-byte bodies):
        // valid RFC 8915 §5.6 framing, but skipped because an unencrypted
        // RFC 7822 client request would zero-pad them to 12 bytes.
        plaintext.extend_from_slice(&[0x02, 0x04, 0x00, 0x04]);
        plaintext.extend_from_slice(&[0x02, 0x04, 0x00, 0x08, 0x11, 0x22, 0x33, 0x44]);
        plaintext.extend_from_slice(&[0x02, 0x04, 0x00, 0x0C, 1, 2, 3, 4, 5, 6, 7, 8]);
        // Exact 12-byte minimum cookie (16-octet EF) must be accepted.
        plaintext.extend_from_slice(&encode_extension(ext_type::NTS_COOKIE, &min_cookie));

        let pkt = seal_reply_with_plaintext(&s2c, &plaintext);
        let parsed = parse_server_response(&pkt, &UID, CLIENT_TX, &s2c)
            .expect("4-, 8-, and 12-octet encrypted extensions must be accepted");
        assert_eq!(parsed.fresh_cookies.len(), 2);
        assert_eq!(&*parsed.fresh_cookies[0], &cookie);
        assert_eq!(&*parsed.fresh_cookies[1], &min_cookie);
        assert_eq!(parsed.oversized_cookies_dropped, 0);
        assert_eq!(parsed.undersized_cookies_dropped, 3);
        let debug_repr = format!("{parsed:?}");
        assert!(
            debug_repr.contains("undersized_cookies_dropped: 3"),
            "Debug must report undersized_cookies_dropped: {debug_repr}",
        );
        assert!(
            debug_repr.contains("<redacted; 2 cookies>"),
            "Debug must keep fresh_cookies redacted: {debug_repr}",
        );

        // Receive-to-request regression: every harvested cookie (including the
        // 12-byte minimum boundary) must appear verbatim in `build_client_request`
        // without outer RFC 7822 zero-padding altering its bytes.
        for harvested in parsed.fresh_cookies {
            let expected_bytes = harvested.to_vec();
            let mut req_nonce = vec![0u8; c2s.nonce_len()];
            getrandom::fill(&mut req_nonce).expect("generate test nonce");
            let req = ClientRequest {
                unique_id: UID.to_vec(),
                cookie: harvested,
                placeholder_count: 0,
                nonce: req_nonce,
                transmit_timestamp: CLIENT_TX,
            };
            let wire_req = build_client_request(&req, &c2s).expect("build request with cookie");
            let req_exts = parse_extensions(&wire_req[HEADER_LEN..]).expect("parse req exts");
            let wire_cookie = req_exts
                .iter()
                .find(|ext| ext.field_type == ext_type::NTS_COOKIE)
                .expect("request must include NTS_COOKIE");
            assert_eq!(
                wire_cookie.body, expected_bytes,
                "harvested cookie bytes must survive client-request encoding unchanged",
            );
        }

        // 2. Cleartext `parse_extensions` must still enforce RFC 7822 >= 16.
        for short_cleartext in [
            &[0x09u8, 0x04, 0x00, 0x04][..],
            &[0x09, 0x04, 0x00, 0x08, 1, 2, 3, 4][..],
            &[0x09, 0x04, 0x00, 0x0C, 1, 2, 3, 4, 5, 6, 7, 8][..],
        ] {
            assert!(matches!(
                parse_extensions(short_cleartext),
                Err(NtpError::InvalidExtensionLength),
            ));
        }

        // 3. Invalid encrypted extension lengths must still be rejected
        //    (including len == 0 so the loop can never spin).
        for bad_pt in [
            &[0x09u8, 0x04, 0x00, 0x00][..],           // len == 0
            &[0x09, 0x04, 0x00, 0x02][..],             // len < 4
            &[0x09, 0x04, 0x00, 0x06, 1, 2][..],       // unaligned
            &[0x09, 0x04, 0x00, 0x0C, 1, 2, 3, 4][..], // overflow
        ] {
            let bad_pkt = seal_reply_with_plaintext(&s2c, bad_pt);
            assert!(
                matches!(
                    parse_server_response(&bad_pkt, &UID, CLIENT_TX, &s2c),
                    Err(NtpError::InvalidExtensionLength),
                ),
                "bad encrypted plaintext {bad_pt:?} must fail with InvalidExtensionLength",
            );
        }
        let trunc_pkt = seal_reply_with_plaintext(&s2c, &[0x09, 0x04]);
        assert!(matches!(
            parse_server_response(&trunc_pkt, &UID, CLIENT_TX, &s2c),
            Err(NtpError::TruncatedExtension),
        ));
    }

    /// Mixed undersized (< 12 octets) and oversized (> `MAX_COOKIE_LEN`)
    /// encrypted cookies in one reply increment their respective drop
    /// counters independently while conforming cookies still land.
    #[test]
    fn parse_response_counts_undersized_and_oversized_cookies_independently() {
        let (_, s2c) = fresh_keys();
        let min_cookie = [0x55u8; MIN_REQUEST_COOKIE_LEN];
        let over_cookie = vec![0xDDu8; crate::nts::cookies::MAX_COOKIE_LEN + 1];
        let mut plaintext = encode_extension(ext_type::NTS_COOKIE, &min_cookie);
        plaintext.extend_from_slice(&[0x02, 0x04, 0x00, 0x08, 0x11, 0x22, 0x33, 0x44]);
        plaintext.extend_from_slice(&encode_extension(ext_type::NTS_COOKIE, &over_cookie));
        let pkt = seal_reply_with_plaintext(&s2c, &plaintext);
        let parsed = parse_server_response(&pkt, &UID, CLIENT_TX, &s2c)
            .expect("mixed undersized and oversized cookies must keep sample");
        assert_eq!(parsed.fresh_cookies.len(), 1);
        assert_eq!(&*parsed.fresh_cookies[0], &min_cookie);
        assert_eq!(parsed.undersized_cookies_dropped, 1);
        assert_eq!(parsed.oversized_cookies_dropped, 1);
    }

    /// RFC 8915 §5.3 says "the Unique Identifier extension field"
    /// (singular) appears in every NTS-protected NTP packet. A
    /// response with two distinct UIDs in the AAD (cleartext-but-
    /// authenticated portion before the Authenticator) is malformed
    /// and must surface
    /// [`NtpError::DuplicateUniqueIdentifier`] outright — *not*
    /// implicitly resolve to "the first match and ignore the extra"
    /// (which is what `iter().find()` would do without an explicit
    /// count check) and *not* fall through to the AEAD verify (which
    /// would still pass, because both UIDs are inside the seal's
    /// AAD).
    ///
    /// Attack-shape this guards against: a poisoned response where
    /// the legitimate UID matches the outstanding request's UID
    /// (passing the existing `UniqueIdentifierMismatch` check) but a
    /// second UID is spliced in to confuse downstream UID-correlation
    /// logic into associating the response with a different
    /// outstanding request. Mirrors `ntpd-rs ntp-proto/src/packet/mod.rs::test_nts_response_validation`
    /// (v1.7.2, lines 1679-1732), which exercises the same shape via
    /// the "extra UID in the wrong slot" sub-case.
    #[test]
    fn parse_response_rejects_duplicate_uid_extension_in_aad() {
        let (_, s2c) = fresh_keys();
        // Plant a second UID with a *different* body before the
        // Authenticator. Both extensions are inside the seal's AAD,
        // so the AEAD verify still passes — the rejection must
        // happen at the parser layer, before the AEAD step.
        let extra_uid = [0xEE; 32];
        let packet = craft_response_with(
            &UID,
            &[&[0xAA; 64]],
            &s2c,
            &[(ext_type::UNIQUE_IDENTIFIER, &extra_uid)],
            |_| {},
        );
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::DuplicateUniqueIdentifier) => {}
            other => panic!("expected DuplicateUniqueIdentifier, got {other:?}"),
        }
    }

    /// Same shape as `parse_response_rejects_duplicate_uid_extension_in_aad`
    /// but with the duplicate UID matching the legitimate one byte-
    /// for-byte. A naive implementation that deduplicates UIDs by
    /// equality before counting would silently accept this packet;
    /// the rejection must be based on the count of UID extensions
    /// alone, regardless of whether the bodies are equal.
    #[test]
    fn parse_response_rejects_duplicate_uid_even_when_bodies_match() {
        let (_, s2c) = fresh_keys();
        let packet = craft_response_with(
            &UID,
            &[&[0xAA; 64]],
            &s2c,
            &[(ext_type::UNIQUE_IDENTIFIER, &UID)],
            |_| {},
        );
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::DuplicateUniqueIdentifier) => {}
            other => panic!("expected DuplicateUniqueIdentifier, got {other:?}"),
        }
    }

    #[test]
    fn parse_response_rejects_short_packet() {
        let (_, s2c) = fresh_keys();
        match parse_server_response(&[0u8; 8], &UID, CLIENT_TX, &s2c) {
            Err(NtpError::PacketTooShort) => {}
            other => panic!("expected PacketTooShort, got {other:?}"),
        }
    }

    #[test]
    fn parse_response_rejects_missing_authenticator() {
        let (_, s2c) = fresh_keys();
        let mut header = NtpHeader::client_request(0);
        header.li_vn_mode = (VERSION_4 << 3) | mode::SERVER;
        let mut packet = header.to_bytes().to_vec();
        packet.extend_from_slice(&encode_extension(ext_type::UNIQUE_IDENTIFIER, &UID));
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::MissingAuthenticator) => {}
            other => panic!("expected MissingAuthenticator, got {other:?}"),
        }
    }

    #[test]
    fn parse_response_rejects_mismatched_origin_timestamp() {
        let (_, s2c) = fresh_keys();
        let packet = craft_response(&UID, &[&[0xAA; 64]], &s2c);
        // Same well-formed, AEAD-valid packet, but the caller expected a
        // different transmit timestamp than the server echoed back. This is
        // the replay/splice scenario the new check guards against.
        let stale_expected = CLIENT_TX ^ 0x0000_0000_0001_0000;
        match parse_server_response(&packet, &UID, stale_expected, &s2c) {
            Err(NtpError::OriginTimestampMismatch { expected, actual }) => {
                assert_eq!(expected, stale_expected);
                assert_eq!(actual, CLIENT_TX);
            }
            other => panic!("expected OriginTimestampMismatch, got {other:?}"),
        }
    }
}

mod ntsn_kod {
    use super::*;

    /// RFC 8915 §5.7 NTSN reply with the request's UID echoed back and
    /// no Authenticator. The matching UID is the only authenticity
    /// signal available (the server cannot AEAD-authenticate the
    /// response without the cookie it just rejected), so the parser
    /// must surface the dedicated `StaleCookie` variant rather than
    /// collapsing to the generic `MissingAuthenticator` arm. The
    /// `nts_query` caller relies on this distinction to evict the
    /// now-stale cached session and force a fresh KE handshake.
    #[test]
    fn parse_response_classifies_unauthenticated_ntsn_with_matching_uid() {
        let (_, s2c) = fresh_keys();
        let packet = craft_unauthenticated_ntsn(Some(&UID));
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::StaleCookie) => {}
            other => panic!("expected StaleCookie for UID-matching NTSN, got {other:?}"),
        }
    }

    /// Off-path-attacker guard: an NTSN-shaped reply that fails to
    /// echo the client's Unique Identifier carries no trust signal.
    /// Without UID matching, an attacker who never observed the
    /// request could spam a host with forged NTSNs to force endless
    /// re-handshakes. The parser must fall through to
    /// `MissingAuthenticator` so the caller treats it as malformed
    /// and leaves the cached session intact.
    #[test]
    fn parse_response_rejects_unauthenticated_ntsn_with_wrong_uid() {
        let (_, s2c) = fresh_keys();
        let other_uid = [0x99u8; 32];
        let packet = craft_unauthenticated_ntsn(Some(&other_uid));
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::MissingAuthenticator) => {}
            other => panic!(
                "expected MissingAuthenticator for wrong-UID NTSN (no eviction trust), got {other:?}"
            ),
        }
    }

    /// Companion to the wrong-UID test: an NTSN-shaped reply with no
    /// UID extension at all is also untrustworthy and must NOT
    /// surface as `StaleCookie`. RFC 8915 §5.7 mandates the UID echo
    /// precisely so clients have something to authenticate the NAK
    /// against; a server that omits it (or an attacker forging a
    /// stripped packet) gives us nothing to trust.
    #[test]
    fn parse_response_rejects_unauthenticated_ntsn_without_uid() {
        let (_, s2c) = fresh_keys();
        let packet = craft_unauthenticated_ntsn(None);
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::MissingAuthenticator) => {}
            other => panic!(
                "expected MissingAuthenticator for UID-less NTSN (no eviction trust), got {other:?}"
            ),
        }
    }

    /// Precedence pin: a non-NTSN kiss code (e.g. `RATE`) without an
    /// Authenticator is NOT a §5.7 NAK shape — RFC 8915 only assigns
    /// "no-auth response is acceptable" semantics to NTSN. Such a
    /// reply must surface as `MissingAuthenticator` so an authentic
    /// `RATE`/`DENY` (which a correctly-configured server *would*
    /// AEAD-sign, since those don't require dropping the keys) cannot
    /// be spoofed off-path into a session eviction.
    #[test]
    fn parse_response_rejects_unauthenticated_non_ntsn_kod() {
        let (_, s2c) = fresh_keys();
        let mut header = NtpHeader::client_request(0);
        header.li_vn_mode = (VERSION_4 << 3) | mode::SERVER;
        header.stratum = STRATUM_KISS_OF_DEATH;
        header.reference_id = *b"RATE";
        let mut packet = header.to_bytes().to_vec();
        packet.extend_from_slice(&encode_extension(ext_type::UNIQUE_IDENTIFIER, &UID));
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::MissingAuthenticator) => {}
            other => panic!(
                "expected MissingAuthenticator for unauthenticated non-NTSN kiss code, got {other:?}"
            ),
        }
    }

    /// LI=3 (alarm / unsynchronized) on an otherwise wire-correct,
    /// AEAD-authentic reply must short-circuit to `Unsynchronized`
    /// before any `NtsTimeSample` could be constructed. The mutation
    /// happens *before* sealing so the AAD covers the bad LI; this
    /// proves the post-AEAD ordering of the new check.
    #[test]
    fn parse_response_rejects_unsynchronized_alarm() {
        let (_, s2c) = fresh_keys();
        let packet = craft_response_with(&UID, &[&[0xAA; 64]], &s2c, &[], |h| {
            // LL=11, VVV=100 (v4), MMM=100 (server) → 0xE4.
            h.li_vn_mode = (LI_UNSYNCHRONIZED << 6) | (VERSION_4 << 3) | mode::SERVER;
        });
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::Unsynchronized) => {}
            other => panic!("expected Unsynchronized, got {other:?}"),
        }
    }

    /// Stratum 16 is RFC 5905 §7.3's explicit "unsynchronized" marker;
    /// `17`–`255` are reserved. An authenticated reply carrying any
    /// such value conveys no usable time and must surface as
    /// `Unsynchronized` even when the Leap Indicator is clean (LI=0).
    /// The mutation happens pre-seal so the AAD covers the stratum
    /// byte; this pins the post-AEAD ordering of the new check
    /// against off-path stratum spoofing.
    #[test]
    fn parse_response_rejects_invalid_high_stratum() {
        let (_, s2c) = fresh_keys();
        let packet = craft_response_with(&UID, &[&[0xAA; 64]], &s2c, &[], |h| {
            h.stratum = STRATUM_UNSYNCHRONIZED_FLOOR;
            // Leave LI=0 so the rejection is attributable purely to
            // the stratum ceiling, not a bleed-through from the
            // sibling LI=3 check.
            assert_eq!(h.leap(), 0, "test setup must keep LI clean");
        });
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::Unsynchronized) => {}
            other => panic!("expected Unsynchronized for stratum=16, got {other:?}"),
        }
    }

    /// Stratum-0 reply with the well-known `RATE` kiss code (RFC 5905
    /// §7.4) must surface as `KissOfDeath("RATE")`. Mutated pre-seal
    /// so the AEAD authenticates the kiss state; verifies the
    /// reference-id-to-ASCII conversion preserves standard codes
    /// byte-for-byte.
    #[test]
    fn parse_response_rejects_kiss_of_death_with_ascii_code() {
        let (_, s2c) = fresh_keys();
        let packet = craft_response_with(&UID, &[&[0xAA; 64]], &s2c, &[], |h| {
            h.stratum = STRATUM_KISS_OF_DEATH;
            h.reference_id = *b"RATE";
        });
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::KissOfDeath(code)) => assert_eq!(code, "RATE"),
            other => panic!("expected KissOfDeath(\"RATE\"), got {other:?}"),
        }
    }

    /// Defensive: a malformed Stratum-0 reply whose `reference_id`
    /// carries non-printable bytes must still be classified as KoD
    /// rather than silently slipping through. `from_utf8_lossy`
    /// substitutes the Unicode replacement character (U+FFFD) for
    /// any invalid sequence; the test only requires the variant to
    /// be `KissOfDeath` so the diagnostic is preserved without
    /// pinning the exact lossy representation.
    #[test]
    fn parse_response_rejects_kiss_of_death_with_non_ascii_refid() {
        let (_, s2c) = fresh_keys();
        let packet = craft_response_with(&UID, &[&[0xAA; 64]], &s2c, &[], |h| {
            h.stratum = STRATUM_KISS_OF_DEATH;
            h.reference_id = [0xFF, 0xFE, 0xFD, 0xFC];
        });
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::KissOfDeath(_)) => {}
            other => panic!("expected KissOfDeath, got {other:?}"),
        }
    }

    /// Off-path spoofing guard: a Stratum-0 packet whose header is
    /// mutated *after* sealing (i.e., not authenticated) must be
    /// rejected as an AEAD failure, not as KoD. This pins the
    /// post-AEAD ordering of the new check; flipping it would let an
    /// active adversary forge KoD states without holding the S2C key.
    #[test]
    fn parse_response_rejects_post_seal_kod_tamper_as_aead_failure() {
        let (_, s2c) = fresh_keys();
        let mut packet = craft_response(&UID, &[&[0xAA; 64]], &s2c);
        packet[1] = STRATUM_KISS_OF_DEATH; // stratum is byte 1 of the header
        packet[12..16].copy_from_slice(b"DENY");
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::Aead(_)) => {}
            other => panic!("expected Aead failure on post-seal tamper, got {other:?}"),
        }
    }

    /// Precedence pin: a real-world KoD reply almost always carries
    /// LI=3 alongside Stratum=0, because a server that is refusing to
    /// serve has no synchronised time to advertise (RFC 5905 §7.4).
    /// The classification must surface as `KissOfDeath` so the kiss
    /// code (`NTSN`, `RATE`, `DENY`, …) reaches the caller; collapsing
    /// it to the generic `Unsynchronized` arm would silently discard
    /// the back-off signal that distinguishes "rotate cookies" from
    /// "rate-limited" from "permission denied".
    #[test]
    fn parse_response_prefers_kod_over_unsynchronized_when_both_set() {
        let (_, s2c) = fresh_keys();
        let packet = craft_response_with(&UID, &[&[0xAA; 64]], &s2c, &[], |h| {
            h.li_vn_mode = (LI_UNSYNCHRONIZED << 6) | (VERSION_4 << 3) | mode::SERVER;
            h.stratum = STRATUM_KISS_OF_DEATH;
            // `NTSN` is the NTS-specific kiss code (RFC 8915 §5.7) the
            // client uses as the trigger to re-handshake. Pinning it
            // here documents the precise back-off path that depends on
            // the kiss code surviving the parse.
            h.reference_id = *b"NTSN";
        });
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c) {
            Err(NtpError::KissOfDeath(code)) => assert_eq!(code, "NTSN"),
            other => panic!("expected KissOfDeath(\"NTSN\"), got {other:?}"),
        }
    }
}

mod alt_aead {
    use super::*;

    /// End-to-end round trip under AES-128-GCM-SIV (AEAD ID 30): the same
    /// `build_client_request` / `parse_server_response` callers, just with a
    /// different `AeadKey` variant, must produce a packet that decrypts
    /// cleanly and yields the fresh cookies the synthetic server embedded.
    #[test]
    fn build_and_parse_round_trip_under_aes_128_gcm_siv() {
        // 16-byte keys (RFC 8452 §4 / IANA AEAD ID 30); deliberately distinct
        // from the SIV-CMAC `C2S` / `S2C` constants above.
        let c2s = AeadKey::from_keying_material(30, &[0x77; 16]).unwrap();
        let s2c = AeadKey::from_keying_material(30, &[0x88; 16]).unwrap();
        assert_eq!(c2s.algorithm_id(), 30);
        assert_eq!(s2c.nonce_len(), NONCE_LEN_GCM_SIV);

        // GCM-SIV requires a 12-byte wire nonce — the request struct carries
        // whatever the caller produced, so substitute a 12-byte one here.
        let req = ClientRequest {
            unique_id: UID.to_vec(),
            cookie: Zeroizing::new(COOKIE.to_vec()),
            placeholder_count: 0,
            nonce: IdentityAead::new(NONCE_LEN_GCM_SIV).nonce(),
            transmit_timestamp: CLIENT_TX,
        };
        let packet = build_client_request(&req, &c2s).unwrap();
        let exts = parse_extensions(&packet[HEADER_LEN..]).unwrap();
        let auth_ext = exts.last().unwrap();
        assert_eq!(auth_ext.field_type, ext_type::NTS_AUTHENTICATOR);

        // Verify the request authenticator itself: the preceding bytes
        // (NTP header + non-authenticator extensions) are the AAD, the
        // transmitted nonce must match `req.nonce`, opening with `c2s`
        // must yield empty plaintext, and tampering with AAD must fail.
        let auth_offset = packet.len() - (EXT_HEADER_LEN + auth_ext.body.len());
        let parsed_auth = parse_authenticator_body(&auth_ext.body).unwrap();
        assert_eq!(parsed_auth.nonce, req.nonce.as_slice());
        let opened_req = c2s
            .open_packet(
                &packet[..auth_offset],
                parsed_auth.nonce,
                parsed_auth.ciphertext,
            )
            .expect("request authenticator must open under C2S key");
        assert!(opened_req.is_empty());

        let mut tampered_aad = packet[..auth_offset].to_vec();
        tampered_aad[0] ^= 0x01;
        match c2s.open_packet(&tampered_aad, parsed_auth.nonce, parsed_auth.ciphertext) {
            Err(crate::nts::aead::AeadError::OpenFailed) => {}
            other => panic!("expected OpenFailed on tampered request AAD, got {other:?}"),
        }

        let cookies: &[&[u8]] = &[&[0xAA; 64], &[0xBB; 64]];
        let response = craft_response(&UID, cookies, &s2c);
        let parsed = parse_server_response(&response, &UID, CLIENT_TX, &s2c).unwrap();
        assert_eq!(parsed.fresh_cookies.len(), 2);
        assert_eq!(*parsed.fresh_cookies[0], cookies[0]);
    }

    /// End-to-end round trip under AES-256-GCM-SIV (AEAD ID 31): mirrors
    /// `build_and_parse_round_trip_under_aes_128_gcm_siv` with a 32-byte key.
    #[test]
    fn build_and_parse_round_trip_under_aes_256_gcm_siv() {
        let c2s = AeadKey::from_keying_material(31, &[0x77; 32]).unwrap();
        let s2c = AeadKey::from_keying_material(31, &[0x88; 32]).unwrap();
        assert_eq!(c2s.algorithm_id(), 31);
        assert_eq!(s2c.nonce_len(), NONCE_LEN_GCM_SIV);

        let req = ClientRequest {
            unique_id: UID.to_vec(),
            cookie: Zeroizing::new(COOKIE.to_vec()),
            placeholder_count: 0,
            nonce: IdentityAead::new(NONCE_LEN_GCM_SIV).nonce(),
            transmit_timestamp: CLIENT_TX,
        };
        let packet = build_client_request(&req, &c2s).unwrap();
        let exts = parse_extensions(&packet[HEADER_LEN..]).unwrap();
        let auth_ext = exts.last().unwrap();
        assert_eq!(auth_ext.field_type, ext_type::NTS_AUTHENTICATOR);

        // Verify the request authenticator itself: the preceding bytes
        // (NTP header + non-authenticator extensions) are the AAD, the
        // transmitted nonce must match `req.nonce`, opening with `c2s`
        // must yield empty plaintext, and tampering with AAD must fail.
        let auth_offset = packet.len() - (EXT_HEADER_LEN + auth_ext.body.len());
        let parsed_auth = parse_authenticator_body(&auth_ext.body).unwrap();
        assert_eq!(parsed_auth.nonce, req.nonce.as_slice());
        let opened_req = c2s
            .open_packet(
                &packet[..auth_offset],
                parsed_auth.nonce,
                parsed_auth.ciphertext,
            )
            .expect("request authenticator must open under C2S key");
        assert!(opened_req.is_empty());

        let mut tampered_aad = packet[..auth_offset].to_vec();
        tampered_aad[0] ^= 0x01;
        match c2s.open_packet(&tampered_aad, parsed_auth.nonce, parsed_auth.ciphertext) {
            Err(crate::nts::aead::AeadError::OpenFailed) => {}
            other => panic!("expected OpenFailed on tampered request AAD, got {other:?}"),
        }

        let cookies: &[&[u8]] = &[&[0xAA; 64], &[0xBB; 64]];
        let response = craft_response(&UID, cookies, &s2c);
        let parsed = parse_server_response(&response, &UID, CLIENT_TX, &s2c).unwrap();
        assert_eq!(parsed.fresh_cookies.len(), 2);
        assert_eq!(*parsed.fresh_cookies[0], cookies[0]);
    }

    /// Cross-algorithm key confusion must fail closed: a packet sealed under
    /// SIV-CMAC must not open under GCM-SIV (and vice-versa) even when the
    /// raw key bytes happen to share a prefix.
    #[test]
    fn parse_response_rejects_cross_algorithm_key() {
        let (_, s2c_siv) = fresh_keys();
        let s2c_gcm = AeadKey::from_keying_material(30, &S2C[..16]).unwrap();
        let packet = craft_response(&UID, &[&[0xAA; 64]], &s2c_siv);
        match parse_server_response(&packet, &UID, CLIENT_TX, &s2c_gcm) {
            Err(NtpError::Aead(_)) => {}
            other => panic!("expected Aead failure on algorithm mismatch, got {other:?}"),
        }
    }
}

/// Static regression corpus: byte sequences that previously caused
/// panics or out-of-bounds reads in ntpd-rs's NTP-extension parser
/// before they were minimised and committed as `should_not_crash`
/// guards. Each input is reproduced verbatim from
/// `ntpd-rs ntp-proto/src/packet/mod.rs` (v1.7.2) — the byte
/// sequences themselves are the load-bearing fixtures, so the
/// arrays must not be edited or "tidied up" in any future
/// refactor.
///
/// These tests target [`super::parse_extensions`] directly on the
/// post-header slice (`&PACKET[HEADER_LEN..]`), which is exactly
/// the slice [`super::parse_server_response`] feeds in at the
/// receive entry. The three inputs all encode a non-server
/// LI/VN/Mode in byte 0 (`0x23` = client, `0x20` = reserved),
/// so calling `parse_server_response` directly would short-circuit
/// at the `UnexpectedMode` check before touching the extension
/// parser; targeting `parse_extensions` keeps the byte sequences
/// unmodified and exercises the actual parser surface the corpus
/// was minimised against.
///
/// The three tests cumulatively cover both protective branches
/// in `parse_extensions`. Mutation-check verified locally:
///
/// - Replacing `return Err(NtpError::TruncatedExtension)` (the
///   `bytes.len() - pos < EXT_HEADER_LEN` arm) with `panic!()`
///   trips
///   `parse_extensions_does_not_panic_on_truncated_extension_header`.
/// - Replacing `return Err(NtpError::InvalidExtensionLength)`
///   (the `len < EXT_MIN_TOTAL || !len.is_multiple_of(4) ||
///   pos + len > bytes.len()` arm) with `panic!()` trips both
///   `parse_extensions_does_not_panic_on_undersized_nonce` and
///   `parse_extensions_does_not_panic_on_undersized_encryption_ef`.
///
/// `test_undersized_ef_in_encrypted_data` (the fourth ntpd-rs
/// fixture) is intentionally omitted: it exercises the
/// encrypted-fields decryption path which requires driving a real
/// AEAD verify with `AesSivCmac256`. Defer to a follow-up once
/// an `IdentityAead` test helper exists (tracked separately).
mod regression {
    use super::{parse_extensions, HEADER_LEN};

    /// Regression input: ntpd-rs
    /// `ntp-proto/src/packet/mod.rs::test_undersized_ef`
    /// (v1.7.2 lines 2319-2328). 50-byte packet — valid 48-byte
    /// NTP header followed by 2 bytes of a truncated
    /// extension-field header. Property: parser must not panic
    /// on the missing 2 bytes of the EF length prefix.
    #[test]
    fn parse_extensions_does_not_panic_on_truncated_extension_header() {
        const PACKET: [u8; 50] = [
            35, 2, 6, 232, 0, 0, 3, 255, 0, 0, 3, 125, 94, 198, 159, 15, 229, 246, 98, 152, 123,
            97, 185, 175, 229, 246, 99, 102, 123, 100, 153, 93, 229, 246, 99, 102, 129, 64, 85,
            144, 229, 246, 99, 168, 118, 29, 222, 72, 4, 4,
        ];
        assert!(
            parse_extensions(&PACKET[HEADER_LEN..]).is_err(),
            "extension parser must reject truncated EF header without panicking",
        );
    }

    /// Regression input: ntpd-rs
    /// `ntp-proto/src/packet/mod.rs::test_undersized_nonce`
    /// (v1.7.2 lines 2330-2340). 77-byte packet — header
    /// followed by an extension-field whose nonce-length field
    /// declares more bytes than remain in the EF body.
    /// Property: parser must not panic on the underflowing
    /// inner-length arithmetic.
    #[test]
    fn parse_extensions_does_not_panic_on_undersized_nonce() {
        const PACKET: [u8; 77] = [
            32, 206, 206, 206, 77, 206, 206, 255, 216, 216, 216, 127, 0, 0, 0, 0, 0, 0, 0, 216,
            216, 216, 216, 206, 217, 216, 216, 216, 216, 216, 216, 206, 206, 206, 1, 0, 0, 0, 206,
            206, 206, 4, 44, 4, 4, 4, 4, 4, 4, 4, 0, 4, 206, 206, 222, 206, 206, 206, 206, 0, 0, 0,
            206, 206, 206, 0, 0, 0, 206, 206, 206, 206, 206, 206, 131, 206, 206,
        ];
        assert!(
            parse_extensions(&PACKET[HEADER_LEN..]).is_err(),
            "extension parser must reject undersized-nonce EF without panicking",
        );
    }

    /// Regression input: ntpd-rs
    /// `ntp-proto/src/packet/mod.rs::test_undersized_encryption_ef`
    /// (v1.7.2 lines 2342-2351). 80-byte packet — header
    /// followed by an encrypted EF whose declared length is
    /// consistent at the outer level but whose inner padding /
    /// nonce arithmetic underflows. Property: parser must not
    /// panic on the inner-vs-outer length skew.
    #[test]
    fn parse_extensions_does_not_panic_on_undersized_encryption_ef() {
        const PACKET: [u8; 80] = [
            32, 206, 206, 206, 77, 206, 216, 216, 127, 3, 3, 3, 0, 0, 0, 0, 0, 0, 0, 216, 216, 216,
            216, 206, 217, 216, 216, 216, 216, 216, 216, 206, 206, 206, 1, 0, 0, 0, 206, 206, 206,
            4, 44, 4, 4, 4, 4, 4, 4, 4, 0, 4, 4, 0, 12, 206, 206, 222, 206, 206, 206, 206, 0, 0, 0,
            12, 206, 206, 222, 206, 206, 206, 206, 206, 206, 206, 206, 131, 206, 206,
        ];
        assert!(
            parse_extensions(&PACKET[HEADER_LEN..]).is_err(),
            "extension parser must reject undersized-encryption EF without panicking",
        );
    }
}

mod client_request {
    use super::*;

    /// Compile-time pin that [`ClientRequest::cookie`] is wrapped in
    /// [`zeroize::Zeroizing`] so the spent cookie bytes are wiped
    /// from RAM when the `ClientRequest` drops (after
    /// [`build_client_request`] has serialised them onto the wire).
    /// The function-signature trick (`assert_zeroizing_vec` accepts
    /// only `&Zeroizing<Vec<u8>>`) makes the test fail at compile
    /// time if the field is reverted to a bare `Vec<u8>`.
    #[test]
    fn cookie_field_is_zeroizing_wrapped() {
        fn assert_zeroizing_vec(_: &Zeroizing<Vec<u8>>) {}
        let req = sample_request();
        assert_zeroizing_vec(&req.cookie);
    }

    /// Pins the manual `Debug` redaction on [`ClientRequest`]: the
    /// `cookie` field must not appear in the rendered output, even
    /// though `Zeroizing<Vec<u8>>` derives `Debug` from the inner
    /// `Vec<u8>` and would otherwise emit the cookie bytes
    /// verbatim. A regression that reverted to `#[derive(Debug)]`
    /// on `ClientRequest` would re-expose live cookies in any
    /// `{:?}` formatting site (assertion-failure messages, panic
    /// payloads, accidental log lines).
    ///
    /// Mirrors the cookies-debug-redaction test pattern on
    /// [`crate::nts::ke::KeOutcome`] in `ke/tests.rs`. The
    /// sentinel cookie bytes (`0xAB`) are chosen so the hex
    /// rendering `Vec<u8>::Debug` produces (`0xab`) cannot collide
    /// with any decimal field rendering, making the negative
    /// assertion unambiguous.
    #[test]
    fn debug_redacts_cookie() {
        let req = ClientRequest {
            unique_id: vec![0x12; 32],
            cookie: Zeroizing::new(vec![0xABu8; 64]),
            placeholder_count: 3,
            nonce: vec![0x34; 16],
            transmit_timestamp: 0xDEAD_BEEF_DEAD_BEEFu64,
        };
        let rendered = format!("{req:?}");

        // The redaction marker must appear for the cookie field
        // and only for the cookie field — non-secret fields pass
        // through verbatim.
        assert_eq!(
            rendered.matches("<redacted").count(),
            1,
            "expected exactly one redacted marker (the cookie field): {rendered}",
        );
        // The literal `0xab` hex token `Vec<u8>::Debug` would emit
        // for the cookie bytes must not appear anywhere in the
        // rendered output.
        assert!(
            !rendered.contains("0xab"),
            "cookie byte token leaked into Debug output: {rendered}",
        );
        // The redacted form must surface the on-wire length for
        // diagnostics.
        assert!(
            rendered.contains("64 bytes"),
            "redacted cookie field must surface the byte count: {rendered}",
        );
        // Non-secret fields pass through verbatim.
        assert!(
            rendered.contains("placeholder_count: 3"),
            "non-secret placeholder_count must remain visible: {rendered}",
        );
    }
}

mod error_classification {
    use super::*;

    #[test]
    fn rekey_signal_excludes_pre_tag_aead_input_errors() {
        assert!(NtpError::Aead(AeadError::OpenFailed).is_rekey_signal());
        assert!(NtpError::Aead(AeadError::SealFailed).is_rekey_signal());
        assert!(NtpError::StaleCookie.is_rekey_signal());
        assert!(NtpError::KissOfDeath("NTSN".to_owned()).is_rekey_signal());

        assert!(!NtpError::Aead(AeadError::InvalidNonceLength {
            actual: 1,
            expected: 12,
        })
        .is_rekey_signal());
        assert!(!NtpError::Aead(AeadError::InvalidKeyLength {
            actual: 1,
            expected: 32,
        })
        .is_rekey_signal());
        assert!(!NtpError::Aead(AeadError::UnsupportedAlgorithm(999)).is_rekey_signal());
        assert!(!NtpError::KissOfDeath("RATE".to_owned()).is_rekey_signal());
        assert!(!NtpError::EmptyNonce.is_rekey_signal());
        assert!(!NtpError::Unsynchronized.is_rekey_signal());
    }

    #[test]
    fn parse_response_rejects_ciphertext_shorter_than_tag_as_malformed() {
        let (_, s2c) = fresh_keys();
        for ct_len in [0usize, TAG_LEN - 1] {
            let mut header = NtpHeader::client_request(0);
            header.li_vn_mode = (VERSION_4 << 3) | mode::SERVER;
            header.stratum = 1;
            header.origin_timestamp = CLIENT_TX;
            let mut pkt = header.to_bytes().to_vec();
            pkt.extend_from_slice(&encode_extension(ext_type::UNIQUE_IDENTIFIER, &UID));
            let mut nonce = vec![0u8; s2c.nonce_len()];
            getrandom::fill(&mut nonce).expect("generate test nonce");
            let ct = vec![0u8; ct_len];
            let auth = encode_authenticator_body(&nonce, &ct, 0).expect("encode auth");
            pkt.extend_from_slice(&encode_extension(ext_type::NTS_AUTHENTICATOR, &auth));

            let err = parse_server_response(&pkt, &UID, CLIENT_TX, &s2c)
                .expect_err("short ciphertext must be rejected");
            assert!(
                matches!(err, NtpError::MalformedAuthenticator),
                "ct_len={ct_len}: expected MalformedAuthenticator, got {err:?}",
            );
            assert!(!err.is_rekey_signal());
        }
    }
}

mod encrypted_extension_zeroization {
    use super::*;

    /// `nts-lge4.8`: `parse_extension_slices` borrows directly into the
    /// caller's `Zeroizing` plaintext buffer (zero copies of extension bodies)
    /// and rejects a truncated or invalid-length trailing extension after a
    /// valid cookie without having copied that cookie out of `plaintext`.
    #[test]
    fn parse_extension_slices_borrows_plaintext_and_rejects_partial_trailing_errors() {
        let cookie_body = [0xC0u8; 24];
        let other_body = [0xEEu8; 16];
        let mut valid = encode_extension(ext_type::NTS_COOKIE, &cookie_body);
        valid.extend_from_slice(&encode_extension(0x0904, &other_body));

        let range = valid.as_ptr_range();
        let slices = parse_extension_slices(&valid, ENCRYPTED_EXT_MIN_TOTAL)
            .expect("valid extensions must parse");
        assert_eq!(slices.len(), 2);
        assert_eq!(slices[0].0, ext_type::NTS_COOKIE);
        assert_eq!(slices[0].1, &cookie_body);
        assert_eq!(slices[1].0, 0x0904);
        assert_eq!(slices[1].1, &other_body);
        for (_, slice) in slices {
            let slice_range = slice.as_ptr_range();
            assert!(
                slice_range.start >= range.start && slice_range.end <= range.end,
                "borrowed extension slice must point inside input plaintext buffer",
            );
        }

        // Valid cookie followed by a 2-byte truncated extension header.
        let mut truncated = encode_extension(ext_type::NTS_COOKIE, &cookie_body);
        truncated.extend_from_slice(&[0x02, 0x04]);
        assert!(matches!(
            parse_extension_slices(&truncated, ENCRYPTED_EXT_MIN_TOTAL),
            Err(NtpError::TruncatedExtension)
        ));

        // Valid cookie followed by an unaligned-length encrypted extension.
        let mut bad_len = encode_extension(ext_type::NTS_COOKIE, &cookie_body);
        bad_len.extend_from_slice(&[0x02, 0x04, 0x00, 0x06, 0, 0]);
        assert!(matches!(
            parse_extension_slices(&bad_len, ENCRYPTED_EXT_MIN_TOTAL),
            Err(NtpError::InvalidExtensionLength)
        ));

        // Cleartext minimum (16) still rejects an 8-octet trailing extension.
        let mut short_cleartext = encode_extension(ext_type::NTS_COOKIE, &cookie_body);
        short_cleartext.extend_from_slice(&[0x02, 0x04, 0x00, 0x08, 0, 0, 0, 0]);
        assert!(matches!(
            parse_extension_slices(&short_cleartext, EXT_MIN_TOTAL),
            Err(NtpError::InvalidExtensionLength)
        ));
    }

    /// `nts-lge4.8`: end-to-end `parse_server_response` regression for an
    /// AEAD-authenticated reply whose decrypted plaintext carries a valid
    /// cookie followed by a malformed trailing extension.
    #[test]
    fn parse_response_rejects_partial_encrypted_extensions_after_valid_cookie() {
        let (_, s2c) = fresh_keys();
        let cookie_ext = encode_extension(ext_type::NTS_COOKIE, &[0xAB; 24]);

        let mut truncated_pt = cookie_ext.clone();
        truncated_pt.extend_from_slice(&[0x02, 0x04]);

        let mut bad_len_pt = cookie_ext;
        // Length 6 is not a multiple of 4 (RFC 8915 §5.6).
        bad_len_pt.extend_from_slice(&[0x02, 0x04, 0x00, 0x06, 0, 0]);

        for (plaintext, is_truncated) in [(truncated_pt, true), (bad_len_pt, false)] {
            let mut header = NtpHeader::client_request(0);
            header.li_vn_mode = (VERSION_4 << 3) | mode::SERVER;
            header.stratum = 1;
            header.origin_timestamp = CLIENT_TX;
            let mut pkt = header.to_bytes().to_vec();
            pkt.extend_from_slice(&encode_extension(ext_type::UNIQUE_IDENTIFIER, &UID));
            let mut nonce = vec![0u8; s2c.nonce_len()];
            getrandom::fill(&mut nonce).expect("generate test nonce");
            let ct = s2c
                .seal_packet(&pkt, &nonce, &plaintext)
                .expect("seal reply");
            let auth = encode_authenticator_body(&nonce, &ct, 0).expect("encode auth");
            pkt.extend_from_slice(&encode_extension(ext_type::NTS_AUTHENTICATOR, &auth));

            let err = parse_server_response(&pkt, &UID, CLIENT_TX, &s2c)
                .expect_err("malformed trailing encrypted extension must fail");
            if is_truncated {
                assert!(
                    matches!(err, NtpError::TruncatedExtension),
                    "expected TruncatedExtension, got {err:?}",
                );
            } else {
                assert!(
                    matches!(err, NtpError::InvalidExtensionLength),
                    "expected InvalidExtensionLength, got {err:?}",
                );
            }
        }
    }
}
