use super::*;
use crate::nts::records::record_type;
use crate::nts::test_helpers::rec;

mod tls_config {
    use super::*;

    /// RFC 8915 §3 forbids negotiating any TLS version below 1.3. The
    /// configuration constant must contain exactly one element pointing
    /// at `rustls::version::TLS13`. If a future edit slips `TLS12` back
    /// into this slice (or empties it, which would also be a downgrade
    /// vector since rustls would then fall through to the safe-default
    /// version set), this test fails before the change can land.
    #[test]
    fn tls_protocol_versions_are_tls13_only() {
        assert_eq!(
            TLS_PROTOCOL_VERSIONS.len(),
            1,
            "expected exactly one allowed TLS version"
        );
        let v = TLS_PROTOCOL_VERSIONS[0];
        assert_eq!(
            v.version,
            rustls::ProtocolVersion::TLSv1_3,
            "RFC 8915 §3 requires TLS 1.3 only; got {:?}",
            v.version,
        );
    }

    /// `build_tls_config` is the single funnel through which every
    /// handshake-bound `ClientConfig` flows. The integration property we
    /// can assert from outside the rustls crate (whose `versions` field
    /// is `pub(crate)`) is that the config builds without error and
    /// advertises the `ntske/1` ALPN identifier required by RFC 8915 §4.
    /// The TLS 1.3-only invariant is enforced by two upstream guards:
    /// the omission of the `rustls/tls12` Cargo feature in
    /// `rust/Cargo.toml` (build-time, removes TLS 1.2 code
    /// from the binary entirely) and the `TLS_PROTOCOL_VERSIONS`
    /// constant pinned by `tls_protocol_versions_are_tls13_only` above
    /// (in-code, refuses to negotiate TLS 1.2 even if a future edit
    /// re-adds the feature). Together those two checks make a runtime
    /// version probe redundant at this layer.
    #[test]
    fn build_tls_config_advertises_ntske_alpn() {
        let build =
            build_tls_config(KeTrustMode::PlatformWithFallback, None).expect("config builds");
        assert_eq!(build.config.alpn_protocols, vec![ALPN_NTSKE.to_vec()]);
    }

    /// `PlatformOnly` and `PlatformWithFallback` differ only on the
    /// `build_with_native_verifier` failure path: when the verifier
    /// constructs successfully (the non-Android host's normal case), both
    /// modes must produce a config that advertises the `ntske/1` ALPN and
    /// reports `KeTrustBackend::Platform`. On Android, a standalone test
    /// binary (`cargo dinghy test --lib`) runs without JNI bootstrap, so
    /// `PlatformOnly` intentionally returns `KeError::TrustBackendUnavailable`
    /// there (verified by `android_build_tls_config_without_jni_init_falls_back_or_refuses`
    /// and `android_uninitialized_jni_returns_trust_backend_unavailable_under_platform_only`).
    #[cfg(not(target_os = "android"))]
    #[test]
    fn build_tls_config_platform_only_succeeds_when_verifier_constructs() {
        let build = build_tls_config(KeTrustMode::PlatformOnly, None).expect("config builds");
        assert_eq!(build.config.alpn_protocols, vec![ALPN_NTSKE.to_vec()]);
        assert_eq!(build.initial_backend, KeTrustBackend::Platform);
    }

    #[test]
    fn build_tls_config_bundled_only_succeeds() {
        let build = build_tls_config(KeTrustMode::BundledOnly, None).expect("config builds");
        assert_eq!(build.config.alpn_protocols, vec![ALPN_NTSKE.to_vec()]);
        assert_eq!(build.initial_backend, KeTrustBackend::WebpkiRoots);
    }

    /// A `Some(_)` `verificationTimeMs` override drives the `Some` arm of
    /// `maybe_wrap_time_override`, which the `None`-only tests above leave
    /// uncovered. The override path must build a working config through
    /// the same funnel — same ALPN and trust backend as the no-override
    /// `build_tls_config_bundled_only_succeeds`.
    #[test]
    fn build_tls_config_bundled_only_with_time_override_succeeds() {
        let override_time =
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_500_000_000));
        for policy in [
            VerificationTimePolicy::Exact(override_time),
            VerificationTimePolicy::AtLeast(override_time),
        ] {
            let build = build_tls_config(KeTrustMode::BundledOnly, Some(policy))
                .expect("config builds with verification time policy");
            assert_eq!(build.config.alpn_protocols, vec![ALPN_NTSKE.to_vec()]);
            assert_eq!(build.initial_backend, KeTrustBackend::WebpkiRoots);
        }
    }

    #[test]
    fn build_tls_config_bundled_only_matches_webpki_only_protocol_options() {
        let build_bundled =
            build_tls_config(KeTrustMode::BundledOnly, None).expect("config builds");
        let expected_cfg =
            build_webpki_only_config(KeCryptoPolicy::Standard, None).expect("webpki config builds");
        assert_eq!(
            build_bundled.config.alpn_protocols,
            expected_cfg.alpn_protocols
        );
        assert_eq!(
            build_bundled.config.enable_early_data,
            expected_cfg.enable_early_data
        );
        assert_eq!(build_bundled.config.enable_sni, expected_cfg.enable_sni);
    }

    const TEST_CERT_DER: &[u8] = &[
        0x30, 0x82, 0x03, 0x09, 0x30, 0x82, 0x01, 0xf1, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14,
        0x12, 0x7d, 0x2a, 0x02, 0xb0, 0xd5, 0x22, 0xe8, 0x68, 0x41, 0x59, 0x94, 0x03, 0xa4, 0xe6,
        0xb2, 0x3a, 0x12, 0x92, 0xdc, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04,
        0x03, 0x0c, 0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x1e, 0x17,
        0x0d, 0x32, 0x36, 0x30, 0x35, 0x32, 0x34, 0x31, 0x39, 0x34, 0x31, 0x33, 0x37, 0x5a, 0x17,
        0x0d, 0x32, 0x37, 0x30, 0x35, 0x32, 0x34, 0x31, 0x39, 0x34, 0x31, 0x33, 0x37, 0x5a, 0x30,
        0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x6c, 0x6f, 0x63,
        0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00,
        0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xe7, 0x3f, 0x42, 0x5f, 0x31, 0x09,
        0x30, 0x7a, 0x6a, 0x07, 0xdd, 0xa9, 0x52, 0xa1, 0x5d, 0xc8, 0x72, 0x27, 0xf2, 0x98, 0x92,
        0x9a, 0x8f, 0xcb, 0xfa, 0xea, 0xdd, 0x53, 0xe0, 0x14, 0x91, 0xb8, 0x14, 0xc1, 0xfc, 0xd0,
        0xfb, 0x24, 0xff, 0xc7, 0xce, 0xc5, 0x56, 0x24, 0xe4, 0xc8, 0x32, 0xf3, 0x78, 0xb5, 0x56,
        0x99, 0xca, 0x05, 0xb7, 0x4d, 0x3a, 0x1f, 0x20, 0x2d, 0x56, 0xdf, 0x7c, 0x4e, 0x86, 0x81,
        0x46, 0xf2, 0xe6, 0x9e, 0xa8, 0xfb, 0x30, 0xa4, 0xed, 0x5f, 0x81, 0xfe, 0x6d, 0x74, 0xa1,
        0xea, 0x6e, 0x03, 0x2d, 0xd1, 0x19, 0x71, 0x3b, 0xe4, 0xa1, 0x0f, 0x61, 0x7a, 0x53, 0x6a,
        0x33, 0xc1, 0xbb, 0x61, 0x1a, 0x50, 0xab, 0x6b, 0xcc, 0x67, 0x56, 0xca, 0xd6, 0x19, 0xfe,
        0x55, 0x78, 0xc2, 0x24, 0x2b, 0xe1, 0xcf, 0xd4, 0xea, 0x7f, 0x3e, 0xe3, 0x76, 0xc2, 0xaa,
        0x9f, 0xb2, 0x37, 0xe3, 0x38, 0xbe, 0x3d, 0xc8, 0x5b, 0xe3, 0xa3, 0x87, 0x12, 0xb5, 0x60,
        0xaf, 0x95, 0x02, 0xc2, 0x72, 0x1b, 0x21, 0x20, 0x93, 0xd7, 0x4b, 0xc8, 0xcf, 0x67, 0x32,
        0xe6, 0xd2, 0x7e, 0x9a, 0xdb, 0x33, 0x5e, 0xe8, 0x18, 0x28, 0x21, 0xf2, 0xba, 0x6f, 0x4c,
        0x5b, 0x56, 0xab, 0xa8, 0x27, 0x7c, 0x55, 0x37, 0x31, 0x7b, 0xea, 0x06, 0x02, 0xdd, 0xc7,
        0x0b, 0xef, 0x2d, 0x93, 0xca, 0x46, 0x5e, 0x42, 0xba, 0x59, 0xcb, 0xa4, 0x82, 0x9e, 0xa1,
        0x40, 0x8d, 0x66, 0x31, 0x0d, 0x7f, 0xc0, 0x56, 0xda, 0x3d, 0x25, 0xfe, 0xa0, 0x6e, 0xc9,
        0xb7, 0x72, 0x27, 0xe0, 0x3c, 0xdf, 0x36, 0xae, 0x16, 0xc7, 0x32, 0x6e, 0x0c, 0xe5, 0x65,
        0x15, 0xc7, 0x59, 0x58, 0x51, 0x79, 0xbd, 0x68, 0xa0, 0x21, 0xff, 0x6b, 0x2e, 0x48, 0x1c,
        0x74, 0xf9, 0x2b, 0x14, 0xbf, 0x07, 0x06, 0x41, 0x24, 0x7f, 0x02, 0x03, 0x01, 0x00, 0x01,
        0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14,
        0x98, 0xf2, 0xa5, 0x6e, 0x96, 0x93, 0xb1, 0x67, 0xa3, 0xd4, 0xfe, 0xc0, 0x94, 0x8a, 0x21,
        0xa3, 0x34, 0x98, 0x21, 0x65, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30,
        0x16, 0x80, 0x14, 0x98, 0xf2, 0xa5, 0x6e, 0x96, 0x93, 0xb1, 0x67, 0xa3, 0xd4, 0xfe, 0xc0,
        0x94, 0x8a, 0x21, 0xa3, 0x34, 0x98, 0x21, 0x65, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13,
        0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0d, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00,
        0x65, 0xb8, 0x9f, 0x95, 0x6a, 0x9d, 0x39, 0x0b, 0x7b, 0x1e, 0x69, 0x59, 0x59, 0xca, 0x16,
        0x68, 0x01, 0x91, 0xa0, 0x21, 0xba, 0xd0, 0xee, 0x8a, 0xef, 0x60, 0xbe, 0xf4, 0x3e, 0xb8,
        0x34, 0xc2, 0x9d, 0x45, 0x16, 0xcc, 0x92, 0x79, 0xd6, 0x1f, 0xcf, 0x64, 0xfd, 0x2a, 0x73,
        0x8a, 0xbc, 0xf6, 0x6a, 0x3a, 0xf4, 0x8a, 0xbd, 0xbd, 0xc2, 0x0c, 0x01, 0x8c, 0x00, 0x17,
        0x20, 0xf3, 0xaa, 0x13, 0xf8, 0xfc, 0xaf, 0xf4, 0x9d, 0x79, 0xe5, 0x0d, 0x03, 0xe3, 0xe6,
        0x1b, 0xe4, 0xbe, 0x4b, 0x91, 0x1a, 0x30, 0x6b, 0x92, 0x40, 0x40, 0xe4, 0x3c, 0xd9, 0x13,
        0x76, 0x3f, 0xa3, 0xdb, 0xb1, 0x98, 0x62, 0xc6, 0xca, 0xd1, 0x81, 0x4b, 0xaf, 0xd2, 0xad,
        0x95, 0xe0, 0x97, 0x92, 0x99, 0xbc, 0x0e, 0xcf, 0x1c, 0x2f, 0x39, 0x76, 0x25, 0x81, 0x36,
        0x1f, 0xb5, 0x5c, 0xd6, 0x51, 0x45, 0x8c, 0x01, 0xce, 0xd0, 0xe9, 0xd7, 0x9f, 0xe6, 0x00,
        0x08, 0xca, 0xd1, 0x52, 0xaf, 0x44, 0xa3, 0xfc, 0x3a, 0x88, 0x50, 0x6a, 0x66, 0xf1, 0x2a,
        0xaf, 0x34, 0x77, 0x39, 0x33, 0x4c, 0x17, 0x90, 0x28, 0xe6, 0x84, 0x86, 0x8e, 0xc6, 0xe3,
        0xf5, 0xfc, 0xd8, 0x16, 0xa6, 0xdb, 0xd6, 0x60, 0xa6, 0x21, 0x9e, 0x33, 0x7e, 0x45, 0xa5,
        0x95, 0x91, 0x85, 0x7d, 0x9f, 0x22, 0x47, 0x35, 0x36, 0x0d, 0x28, 0x4e, 0x64, 0xd5, 0xf2,
        0x89, 0x47, 0x27, 0xca, 0xe1, 0x29, 0x1c, 0xc5, 0x2d, 0xce, 0x73, 0x6a, 0x68, 0x55, 0x46,
        0xd1, 0xed, 0x59, 0xcb, 0x07, 0x95, 0x61, 0x8d, 0x61, 0x10, 0x33, 0x35, 0x21, 0x25, 0x79,
        0xde, 0xda, 0x84, 0x99, 0x14, 0x6b, 0x11, 0xf3, 0x0a, 0x9d, 0x85, 0xaa, 0xf0, 0xf2, 0x7c,
        0x9b, 0x62, 0x44, 0xab, 0xc3, 0xfd, 0xba, 0x19, 0xe8, 0xf7, 0xec, 0xc3, 0x30, 0xa2, 0xa9,
        0x9d,
    ];

    const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIDCTCCAfGgAwIBAgIUEn0qArDVIuhoQVmUA6TmsjoSktwwDQYJKoZIhvcNAQEL\n\
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDUyNDE5NDEzN1oXDTI3MDUy\n\
NDE5NDEzN1owFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF\n\
AAOCAQ8AMIIBCgKCAQEA5z9CXzEJMHpqB92pUqFdyHIn8piSmo/L+urdU+AUkbgU\n\
wfzQ+yT/x87FViTkyDLzeLVWmcoFt006HyAtVt98ToaBRvLmnqj7MKTtX4H+bXSh\n\
6m4DLdEZcTvkoQ9helNqM8G7YRpQq2vMZ1bK1hn+VXjCJCvhz9Tqfz7jdsKqn7I3\n\
4zi+Pchb46OHErVgr5UCwnIbISCT10vIz2cy5tJ+mtszXugYKCHyum9MW1arqCd8\n\
VTcxe+oGAt3HC+8tk8pGXkK6Wcukgp6hQI1mMQ1/wFbaPSX+oG7Jt3In4DzfNq4W\n\
xzJuDOVlFcdZWFF5vWigIf9rLkgcdPkrFL8HBkEkfwIDAQABo1MwUTAdBgNVHQ4E\n\
FgQUmPKlbpaTsWej1P7AlIohozSYIWUwHwYDVR0jBBgwFoAUmPKlbpaTsWej1P7A\n\
lIohozSYIWUwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAZbif\n\
lWqdOQt7HmlZWcoWaAGRoCG60O6K72C+9D64NMKdRRbMknnWH89k/Spzirz2ajr0\n\
ir29wgwBjAAXIPOqE/j8r/SdeeUNA+PmG+S+S5EaMGuSQEDkPNkTdj+j27GYYsbK\n\
0YFLr9KtleCXkpm8Ds8cLzl2JYE2H7Vc1lFFjAHO0OnXn+YACMrRUq9Eo/w6iFBq\n\
ZvEqrzR3OTNMF5Ao5oSGjsbj9fzYFqbb1mCmIZ4zfkWllZGFfZ8iRzU2DShOZNXy\n\
iUcnyuEpHMUtznNqaFVG0e1ZyweVYY1hEDM1ISV53tqEmRRrEfMKnYWq8PJ8m2JE\n\
q8P9uhno9+zDMKKpnQ==\n\
-----END CERTIFICATE-----";

    #[test]
    fn build_tls_config_custom_pem_succeeds() {
        let mode = KeTrustMode::Custom(CustomRootsBytes::new(TEST_CERT_PEM.as_bytes().to_vec()));
        let build = build_tls_config(mode, None).expect("custom PEM config builds");
        assert_eq!(build.config.alpn_protocols, vec![ALPN_NTSKE.to_vec()]);
        assert_eq!(build.initial_backend, KeTrustBackend::Custom);
    }

    #[test]
    fn build_tls_config_custom_der_succeeds() {
        let mode = KeTrustMode::Custom(CustomRootsBytes::new(TEST_CERT_DER.to_vec()));
        let build = build_tls_config(mode, None).expect("custom DER config builds");
        assert_eq!(build.config.alpn_protocols, vec![ALPN_NTSKE.to_vec()]);
        assert_eq!(build.initial_backend, KeTrustBackend::Custom);
    }

    #[test]
    fn build_tls_config_custom_malformed_pem_surfaces_diagnostic_substring() {
        let malformed_pem = "-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----";
        let mode = KeTrustMode::Custom(CustomRootsBytes::new(malformed_pem.as_bytes().to_vec()));
        let build = build_tls_config(mode, None);
        // Manual error extraction because TlsConfigBuild is not Debug
        let err = match build {
            Err(e) => e,
            Ok(_) => panic!("malformed PEM must fail"),
        };
        let msg = format!("{}", err);
        // Pin the stable substring required by nts-o88
        assert!(
            msg.contains("PEM certificate"),
            "expected 'PEM certificate' in error, got: {}",
            msg
        );
    }

    #[test]
    fn build_tls_config_custom_malformed_der_surfaces_diagnostic_substring() {
        // Not a PEM, so it falls through to DER parsing which fails in `roots.add(cert)`
        let mode = KeTrustMode::Custom(CustomRootsBytes::new(b"not-a-valid-cert-bytes".to_vec()));
        let build = build_tls_config(mode, None);
        let err = match build {
            Err(e) => e,
            Ok(_) => panic!("malformed DER must fail"),
        };
        let msg = format!("{}", err);
        // Pin the stable substring required by nts-o88
        assert!(
            msg.contains("custom root certificate"),
            "expected 'custom root certificate' in error, got: {}",
            msg
        );
    }

    #[test]
    fn build_tls_config_custom_empty_pem_surfaces_diagnostic_substring() {
        // Contains the marker so `is_pem` is true, but `pem_slice_iter` will
        // find no valid certificate blocks.
        let empty_pem = "text that contains -----BEGIN CERTIFICATE----- but no actual cert";
        let mode = KeTrustMode::Custom(CustomRootsBytes::new(empty_pem.as_bytes().to_vec()));
        let build = build_tls_config(mode, None);
        let err = match build {
            Err(e) => e,
            Ok(_) => panic!("empty PEM must fail"),
        };
        let msg = format!("{}", err);
        // Pin the stable substring required by nts-o88
        assert!(
            msg.contains("No custom certificates"),
            "expected 'No custom certificates' in error, got: {}",
            msg
        );
    }

    #[test]
    fn build_tls_config_custom_pem_with_pkcs7_preamble_succeeds() {
        // PKCS7-style preamble as `openssl pkcs7 -print_certs` would
        // emit it: attribute lines before the first BEGIN marker.
        // `pem_slice_iter` ignores bytes before the first recognised
        // PEM section, so detection only needs to notice the BEGIN
        // marker is present anywhere in the input — not at the start.
        let pem_with_preamble = format!(
            "subject=CN = localhost\nissuer=CN = localhost\n{}",
            TEST_CERT_PEM,
        );
        let mode =
            KeTrustMode::Custom(CustomRootsBytes::new(pem_with_preamble.as_bytes().to_vec()));
        let build = build_tls_config(mode, None).expect("custom PEM-with-preamble config builds");
        assert_eq!(build.config.alpn_protocols, vec![ALPN_NTSKE.to_vec()]);
        assert_eq!(build.initial_backend, KeTrustBackend::Custom);
    }

    #[test]
    fn build_tls_config_custom_pem_with_bag_attributes_preamble_succeeds() {
        // OpenSSL-style "Bag Attributes" preamble (common in PKCS12
        // exports), same shape as the PKCS7 case above.
        let pem_with_preamble = format!(
            "Bag Attributes\n    friendlyName: localhost\n    localKeyID: 01 02 03 04\n{}",
            TEST_CERT_PEM,
        );
        let mode =
            KeTrustMode::Custom(CustomRootsBytes::new(pem_with_preamble.as_bytes().to_vec()));
        let build = build_tls_config(mode, None).expect("custom PEM-with-bag-attrs config builds");
        assert_eq!(build.config.alpn_protocols, vec![ALPN_NTSKE.to_vec()]);
        assert_eq!(build.initial_backend, KeTrustBackend::Custom);
    }

    #[test]
    fn build_tls_config_custom_multi_cert_pem_bundle_parses_all_anchors() {
        // A valid certificate followed by a malformed one.
        // If the iterator incorrectly stopped after the first certificate,
        // `build_tls_config` would succeed. Success requires processing both blocks,
        // so the malformed second one must trigger an error. This verifies that
        // the iterator is fully consumed.
        let invalid_cert = "-----BEGIN CERTIFICATE-----\nINVALID-BASE64\n-----END CERTIFICATE-----";
        let bundle = format!("{}\n\n{}", TEST_CERT_PEM, invalid_cert);
        let mode = KeTrustMode::Custom(CustomRootsBytes::new(bundle.as_bytes().to_vec()));

        let err = build_tls_config(mode, None)
            .expect_err("multi-cert bundle with malformed second cert should fail");
        let msg = format!("{}", err);
        assert!(
            msg.contains("Failed to parse PEM certificate"),
            "error should mention PEM failure: {}",
            msg
        );
    }

    /// Build a TLS config from `bytes` as custom roots and return the
    /// rendered failure, or panic if the roots were accepted.
    fn custom_roots_failure(bytes: Vec<u8>) -> (KeError, String) {
        let mode = KeTrustMode::Custom(CustomRootsBytes::new(bytes));
        let err = build_tls_config(mode, None).expect_err("these custom roots must be rejected");
        // The diagnostic itself, without the `trust backend unavailable: `
        // prefix `Display` adds, which is what reaches Dart's `message`.
        let KeError::TrustBackendUnavailable(message) = &err else {
            panic!("expected TrustBackendUnavailable, got {err:?}");
        };
        let message = message.clone();
        (err, message)
    }

    /// A PEM file cut off before its END line used to report the missing
    /// label as a byte vector (`[67, 69, 82, ...]`). It must name the
    /// line that is missing, and say the file looks truncated.
    #[test]
    fn custom_roots_truncated_pem_names_the_missing_end_line() {
        let truncated = TEST_CERT_PEM.lines().take(5).collect::<Vec<_>>().join("\n");
        let (error, msg) = custom_roots_failure(truncated.into_bytes());

        assert!(
            matches!(error, KeError::TrustBackendUnavailable(_)),
            "{error:?}"
        );
        assert!(
            msg.starts_with("Failed to parse PEM certificate: "),
            "prefix callers may match on must survive: {msg}"
        );
        assert!(msg.contains("-----END CERTIFICATE-----"), "{msg}");
        assert!(msg.contains("looks truncated"), "{msg}");
        assert!(
            !msg.contains("[67,"),
            "the label must not be printed as a byte vector: {msg}"
        );
    }

    #[test]
    fn custom_roots_pem_with_bad_base64_says_so() {
        let bundle = format!(
            "{TEST_CERT_PEM}\n-----BEGIN CERTIFICATE-----\nINVALID-BASE64\n-----END CERTIFICATE-----\n"
        );
        let (_, msg) = custom_roots_failure(bundle.into_bytes());

        assert!(
            msg.starts_with("Failed to parse PEM certificate: "),
            "{msg}"
        );
        assert!(msg.contains("not valid base64"), "{msg}");
    }

    /// A PEM block whose body is valid base64 but not a certificate
    /// failed as "invalid peer certificate: BadEncoding", which names a
    /// peer that does not exist. It must name the roots file, and which
    /// block is at fault.
    #[test]
    fn custom_roots_pem_block_that_is_not_a_certificate_names_the_block() {
        // "hello world" in base64: well-formed, not DER.
        let not_a_cert =
            "-----BEGIN CERTIFICATE-----\naGVsbG8gd29ybGQ=\n-----END CERTIFICATE-----\n";

        let (_, first) = custom_roots_failure(not_a_cert.as_bytes().to_vec());
        assert!(
            first.starts_with("Failed to add custom root certificate #1: "),
            "{first}"
        );

        // A good certificate first, so the failing block is the second.
        let bundle = format!("{TEST_CERT_PEM}\n{not_a_cert}");
        let (_, second) = custom_roots_failure(bundle.into_bytes());
        assert!(
            second.starts_with("Failed to add custom root certificate #2: "),
            "{second}"
        );
        for msg in [&first, &second] {
            assert!(
                msg.contains("PEM block does not hold a valid DER-encoded"),
                "{msg}"
            );
            assert!(
                msg.contains("(BadEncoding)"),
                "keep the library's tag: {msg}"
            );
            assert!(
                !msg.contains("invalid peer certificate"),
                "a root file has no peer: {msg}"
            );
        }
    }

    /// Input that is not UTF-8 text with a PEM BEGIN line is read as one
    /// DER certificate. When that fails the message must say what was
    /// assumed, or a text file or a PEM with a stray non-UTF-8 byte looks
    /// like a mystery encoding error.
    #[test]
    fn custom_roots_der_path_failure_states_the_assumption() {
        let inputs: [(&str, Vec<u8>); 3] = [
            (
                "text",
                b"this is just some text, not a certificate\n".to_vec(),
            ),
            ("random bytes", (0u8..=255).collect()),
            (
                "PEM with a non-UTF-8 preamble",
                [
                    b"\xff\xfe legacy preamble\n".as_slice(),
                    TEST_CERT_PEM.as_bytes(),
                ]
                .concat(),
            ),
        ];
        for (label, bytes) in inputs {
            let (error, msg) = custom_roots_failure(bytes);
            assert!(
                matches!(error, KeError::TrustBackendUnavailable(_)),
                "{label}"
            );
            assert!(
                msg.starts_with("Failed to add custom root certificate: "),
                "{label}: no block number on the DER path: {msg}"
            );
            assert!(
                msg.contains("read as a single DER certificate"),
                "{label}: {msg}"
            );
            assert!(
                msg.contains("-----BEGIN CERTIFICATE-----"),
                "{label}: {msg}"
            );
            assert!(msg.contains("(BadEncoding)"), "{label}: {msg}");
            assert!(!msg.contains("invalid peer certificate"), "{label}: {msg}");
        }
    }

    /// A PEM label and a malformed header line come from the caller's
    /// file, and library callers log these messages. Control characters
    /// in them must reach the message as escapes, not as the characters.
    #[test]
    fn custom_roots_messages_never_carry_raw_control_characters() {
        let is_clean = |msg: &str| msg.chars().all(|c| !c.is_control());

        // An unterminated section with a hostile label (ESC, BEL, and a
        // non-ASCII letter), after a good certificate so the file is PEM.
        let unterminated =
            format!("{TEST_CERT_PEM}\n-----BEGIN \u{1b}[31mEVIL\u{7}\u{e9}\u{1b}[0m-----\nAAAA\n");
        let (_, msg) = custom_roots_failure(unterminated.into_bytes());
        assert!(is_clean(&msg), "raw control character in: {msg:?}");
        assert!(
            msg.contains("\\x1b[31mEVIL"),
            "label must stay readable: {msg}"
        );
        assert!(msg.contains("\\x07"), "{msg}");
        assert!(
            msg.contains("\\xc3\\xa9"),
            "non-ASCII is escaped bytewise: {msg}"
        );
        assert!(msg.contains("looks truncated"), "{msg}");

        // A malformed header line (four dashes) carrying an escape.
        let malformed = format!("{TEST_CERT_PEM}\n-----BEGIN \u{1b}[31m----\n");
        let (_, msg) = custom_roots_failure(malformed.into_bytes());
        assert!(is_clean(&msg), "raw control character in: {msg:?}");
        assert!(msg.contains("malformed line"), "{msg}");
        assert!(msg.contains("\\x1b[31m"), "{msg}");
    }

    #[test]
    fn custom_roots_label_text_is_capped() {
        let long = "A".repeat(500);
        let bundle = format!("{TEST_CERT_PEM}\n-----BEGIN {long}-----\nAAAA\n");
        let (_, msg) = custom_roots_failure(bundle.into_bytes());
        assert!(
            msg.len() < 300,
            "an over-long label must be cut: {} bytes",
            msg.len()
        );
        assert!(msg.contains('\u{2026}'), "the cut is marked: {msg}");
    }

    /// The `#N` in a message numbers the certificates in the file, the
    /// way the reader yields them: a section that is not a certificate
    /// does not count, so a bad certificate behind a private key is
    /// still `#1`.
    #[test]
    fn custom_roots_certificate_ordinal_skips_other_sections() {
        let not_a_cert =
            "-----BEGIN CERTIFICATE-----\naGVsbG8gd29ybGQ=\n-----END CERTIFICATE-----\n";
        let key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";

        let (_, behind_key) = custom_roots_failure(format!("{key}{not_a_cert}").into_bytes());
        assert!(
            behind_key.starts_with("Failed to add custom root certificate #1: "),
            "{behind_key}"
        );

        // With a good certificate and a key ahead of it, it is #2.
        let (_, second) =
            custom_roots_failure(format!("{TEST_CERT_PEM}\n{key}{not_a_cert}").into_bytes());
        assert!(
            second.starts_with("Failed to add custom root certificate #2: "),
            "{second}"
        );
    }

    /// Rows of `testdata/custom_roots/manifest.tsv` (beside this file): `(file, engine, validator)`.
    ///
    /// The corpus is shared with the Dart pre-check for `--custom-roots`
    /// (`customRootsFileError`), which is a port of the reader `rustls-pki-types`
    /// uses. This side pins what the engine does with each file, so a dependency
    /// bump that changes how PEM or DER is read fails here instead of leaving the
    /// port quietly out of step.
    fn custom_roots_corpus() -> (std::path::PathBuf, Vec<(String, String, String)>) {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("nts")
            .join("ke")
            .join("testdata")
            .join("custom_roots");
        let manifest = std::fs::read_to_string(dir.join("manifest.tsv"))
            .expect("the corpus manifest must be readable");
        let rows = manifest
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| {
                let cols: Vec<&str> = l.split('\t').collect();
                assert_eq!(
                    cols.len(),
                    4,
                    "manifest row needs 4 tab-separated columns: {l:?}"
                );
                for verdict in [cols[1], cols[2]] {
                    assert!(
                        matches!(verdict, "accept" | "reject"),
                        "verdict must be accept or reject: {l:?}"
                    );
                }
                (cols[0].to_owned(), cols[1].to_owned(), cols[2].to_owned())
            })
            .collect();
        (dir, rows)
    }

    /// The engine's verdict on every file in the shared corpus. `accept` means a
    /// trust store was built from the bytes; `reject` is `TrustBackendUnavailable`.
    /// Any other failure is a test error, not a verdict.
    #[test]
    fn custom_roots_engine_verdicts_match_the_shared_corpus() {
        let (dir, rows) = custom_roots_corpus();
        assert!(
            rows.len() >= 50,
            "the corpus looks truncated: {} rows",
            rows.len()
        );

        let mut wrong = Vec::new();
        for (file, engine, _) in &rows {
            let bytes = std::fs::read(dir.join(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
            let mode = KeTrustMode::Custom(CustomRootsBytes::new(bytes));
            let observed = match build_tls_config(mode, None) {
                Ok(_) => "accept",
                Err(KeError::TrustBackendUnavailable(_)) => "reject",
                Err(other) => panic!("{file}: unexpected failure, not a verdict: {other:?}"),
            };
            if observed != engine {
                wrong.push(format!(
                    "{file}: manifest says {engine}, engine does {observed}"
                ));
            }
        }
        assert!(
            wrong.is_empty(),
            "the engine no longer agrees with the corpus (did rustls-pki-types change? \
             update the Dart port in nts_format.dart, then manifest.tsv):\n  {}",
            wrong.join("\n  ")
        );
    }

    /// The corpus and its manifest list exactly the same files, and the rule the
    /// pre-check relies on holds in every row: it never rejects what the engine
    /// accepts. (Rows where it accepts and the engine rejects are allowed: that is
    /// "structure, not X.509".)
    #[test]
    fn custom_roots_shared_corpus_is_complete_and_the_validator_is_never_stricter() {
        let (dir, rows) = custom_roots_corpus();

        let listed: std::collections::BTreeSet<&str> =
            rows.iter().map(|(f, _, _)| f.as_str()).collect();
        assert_eq!(listed.len(), rows.len(), "a file is listed twice");
        let on_disk: std::collections::BTreeSet<String> = std::fs::read_dir(&dir)
            .expect("corpus directory")
            .map(|e| {
                e.expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|n| n != "manifest.tsv")
            .collect();
        let on_disk: std::collections::BTreeSet<&str> =
            on_disk.iter().map(String::as_str).collect();
        assert_eq!(
            listed, on_disk,
            "every file needs a manifest row, and every row a file"
        );

        for (file, engine, validator) in &rows {
            assert!(
                !(engine == "accept" && validator == "reject"),
                "{file}: the validator rejects a file the engine accepts"
            );
        }
        // The corpus must exercise both sides of every distinction it exists for.
        for (engine, validator) in [
            ("accept", "accept"),
            ("reject", "reject"),
            ("reject", "accept"),
        ] {
            assert!(
                rows.iter().any(|(_, e, v)| e == engine && v == validator),
                "no corpus row with engine={engine} validator={validator}"
            );
        }
    }

    /// The new wording still surfaces as the same public variant.
    #[test]
    fn custom_roots_failures_still_map_to_trust_backend_unavailable() {
        let (error, msg) = custom_roots_failure(b"not a certificate".to_vec());
        match crate::api::nts::NtsError::from(error) {
            crate::api::nts::NtsError::TrustBackendUnavailable(m) => assert_eq!(m, msg),
            other => panic!("expected TrustBackendUnavailable, got {other:?}"),
        }
    }

    #[test]
    fn test_custom_roots_bytes_redaction() {
        let bytes = b"secret-certificate-data".to_vec();
        let len = bytes.len();
        let custom = CustomRootsBytes::new(bytes);
        let debug = format!("{:?}", custom);
        assert!(debug.contains(&format!("<REDACTED: {} bytes>", len)));
        assert!(!debug.contains("secret-certificate-data"));
    }

    #[test]
    fn test_custom_roots_bytes_as_slice() {
        let bytes = b"cert-data".to_vec();
        let custom = CustomRootsBytes::new(bytes.clone());
        assert_eq!(custom.as_slice(), bytes.as_slice());
    }

    #[test]
    fn android_uninitialized_jni_falls_back_to_webpki_under_platform_with_fallback() {
        let mut native_builder_called = false;
        let (cfg, backend, hybrid, fallback_uninit) = build_tls_config_android_with::<_, ()>(
            KeTrustMode::PlatformWithFallback,
            KeCryptoPolicy::StrictPostQuantum,
            None,
            false,
            |_mode, _policy, _time| {
                native_builder_called = true;
                unreachable!("must not construct Android platform verifier before JNI init");
            },
        )
        .expect("PlatformWithFallback must fall back to webpki-roots when JNI init did not run");

        assert!(!native_builder_called);
        assert_eq!(backend, KeTrustBackend::WebpkiRoots);
        assert!(hybrid.is_none());
        assert!(fallback_uninit);
        // Verify the fallback config preserves the caller's CryptoPolicy
        // (StrictPostQuantum omits classical X25519).
        let groups: Vec<rustls::NamedGroup> = cfg
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert!(!groups.contains(&rustls::NamedGroup::X25519));
    }

    #[test]
    fn android_uninitialized_jni_returns_trust_backend_unavailable_under_platform_only() {
        let mut native_builder_called = false;
        let failure = build_tls_config_android_with::<_, ()>(
            KeTrustMode::PlatformOnly,
            KeCryptoPolicy::Standard,
            None,
            false,
            |_mode, _policy, _time| {
                native_builder_called = true;
                unreachable!("must not construct Android platform verifier before JNI init");
            },
        )
        .expect_err("PlatformOnly must refuse when Android JNI init did not run");

        assert!(!native_builder_called);
        assert!(failure.due_to_uninit_android_jni);
        match failure.error {
            KeError::TrustBackendUnavailable(msg) => {
                assert_eq!(
                    msg,
                    format!("PlatformOnly mode: {ANDROID_JNI_UNINITIALIZED_REASON}"),
                );
            }
            other => panic!("expected KeError::TrustBackendUnavailable, got {other:?}"),
        }
    }

    #[test]
    fn android_uninitialized_jni_leaves_bundled_and_custom_modes_unaffected() {
        let (_, bundled_backend, bundled_hybrid, bundled_uninit) =
            build_tls_config_android_with::<_, ()>(
                KeTrustMode::BundledOnly,
                KeCryptoPolicy::Standard,
                None,
                false,
                |_mode, _policy, _time| unreachable!("BundledOnly never touches platform verifier"),
            )
            .expect("BundledOnly must succeed regardless of Android JNI init");
        assert_eq!(bundled_backend, KeTrustBackend::WebpkiRoots);
        assert!(bundled_hybrid.is_none());
        assert!(!bundled_uninit);

        let (_, custom_backend, custom_hybrid, custom_uninit) =
            build_tls_config_android_with::<_, ()>(
                KeTrustMode::Custom(CustomRootsBytes::new(TEST_CERT_DER.to_vec())),
                KeCryptoPolicy::Standard,
                None,
                false,
                |_mode, _policy, _time| unreachable!("Custom never touches platform verifier"),
            )
            .expect("Custom must succeed regardless of Android JNI init");
        assert_eq!(custom_backend, KeTrustBackend::Custom);
        assert!(custom_hybrid.is_none());
        assert!(!custom_uninit);
    }

    /// Android's `X509TrustManagerExtensions.checkServerTrusted` cannot accept
    /// a custom verification timestamp for intermediates or trust anchors.
    /// Whenever an explicit `VerificationTimePolicy` (`Exact` or `AtLeast`) is
    /// requested on Android:
    /// - `PlatformOnly` MUST fail closed with `TrustBackendUnavailable` even
    ///   when JNI init has succeeded (`due_to_uninit_android_jni == false`).
    /// - `PlatformWithFallback` MUST route to `WebPkiServerVerifier`
    ///   (`KeTrustBackend::WebpkiRoots`, `fallback_due_to_uninit_android_jni == false`)
    ///   without invoking the native verifier builder, so full-chain
    ///   verification honours `effective_now`.
    #[test]
    fn android_verification_time_fails_closed_on_platform_only_and_uses_webpki_on_fallback() {
        let ts = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_780_000_000));
        for policy in [
            VerificationTimePolicy::Exact(ts),
            VerificationTimePolicy::AtLeast(ts),
        ] {
            for init_ready in [false, true] {
                let mut native_called = false;
                let failure = build_tls_config_android_with::<_, ()>(
                    KeTrustMode::PlatformOnly,
                    KeCryptoPolicy::Standard,
                    Some(policy),
                    init_ready,
                    |_mode, _crypto, _vt| {
                        native_called = true;
                        unreachable!("Android native verifier must not be built for PlatformOnly + VerificationTime");
                    },
                )
                .expect_err("Android PlatformOnly + VerificationTime must fail closed");
                assert!(!native_called);
                assert!(!failure.due_to_uninit_android_jni);
                match failure.error {
                    KeError::TrustBackendUnavailable(msg) => assert!(
                        msg.contains(ANDROID_VERIFICATION_TIME_UNSUPPORTED_REASON),
                        "unexpected message: {msg}",
                    ),
                    other => panic!("expected TrustBackendUnavailable, got {other:?}"),
                }

                let mut fallback_native_called = false;
                let (cfg, backend, hybrid, fallback_uninit) =
                    build_tls_config_android_with::<_, ()>(
                        KeTrustMode::PlatformWithFallback,
                        KeCryptoPolicy::StrictPostQuantum,
                        Some(policy),
                        init_ready,
                        |_mode, _crypto, _vt| {
                            fallback_native_called = true;
                            unreachable!("Android native verifier must not be built for PlatformWithFallback + VerificationTime");
                        },
                    )
                    .expect("Android PlatformWithFallback + VerificationTime must route to webpki-roots");
                assert!(!fallback_native_called);
                assert_eq!(backend, KeTrustBackend::WebpkiRoots);
                assert!(hybrid.is_none());
                assert!(!fallback_uninit);
                assert_eq!(cfg.alpn_protocols, vec![ALPN_NTSKE.to_vec()]);
            }
        }
    }

    #[test]
    fn android_initialized_jni_delegates_to_native_builder() {
        let mut native_builder_called = false;
        let (cfg, backend, hybrid, fallback_uninit) = build_tls_config_android_with(
            KeTrustMode::PlatformWithFallback,
            KeCryptoPolicy::Standard,
            None,
            true,
            |_mode, policy, time| {
                native_builder_called = true;
                // `build_with_webpki_roots` leaves `alpn_protocols` empty,
                // matching `build_with_native_verifier_android`, so the
                // post-call assertion genuinely verifies the helper assigns
                // `ALPN_NTSKE`.
                let inner =
                    build_with_webpki_roots(policy, time).expect("test ClientConfig stand-in");
                assert!(inner.alpn_protocols.is_empty());
                Ok((inner, 42u8))
            },
        )
        .expect("initialized JNI must invoke the native builder");

        assert!(native_builder_called);
        assert_eq!(backend, KeTrustBackend::Platform);
        assert_eq!(hybrid, Some(42u8));
        assert!(!fallback_uninit);
        assert_eq!(cfg.alpn_protocols, vec![ALPN_NTSKE.to_vec()]);
    }

    #[test]
    fn android_initialized_jni_native_error_falls_back_to_webpki_under_platform_with_fallback() {
        let mut native_builder_called = false;
        let (cfg, backend, hybrid, fallback_uninit) = build_tls_config_android_with::<_, ()>(
            KeTrustMode::PlatformWithFallback,
            KeCryptoPolicy::StrictPostQuantum,
            None,
            true,
            |_mode, _policy, _time| {
                native_builder_called = true;
                Err(rustls::Error::General(
                    "simulated native verifier failure".to_owned(),
                ))
            },
        )
        .expect("PlatformWithFallback must fall back to webpki-roots on native builder error");

        assert!(native_builder_called);
        assert_eq!(backend, KeTrustBackend::WebpkiRoots);
        assert!(hybrid.is_none());
        assert!(!fallback_uninit);
        assert_eq!(cfg.alpn_protocols, vec![ALPN_NTSKE.to_vec()]);
        let groups: Vec<rustls::NamedGroup> = cfg
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert!(!groups.contains(&rustls::NamedGroup::X25519));
    }

    #[test]
    fn android_initialized_jni_native_error_returns_trust_backend_unavailable_under_platform_only()
    {
        let mut native_builder_called = false;
        let failure = build_tls_config_android_with::<_, ()>(
            KeTrustMode::PlatformOnly,
            KeCryptoPolicy::Standard,
            None,
            true,
            |_mode, _policy, _time| {
                native_builder_called = true;
                Err(rustls::Error::General(
                    "simulated native verifier failure".to_owned(),
                ))
            },
        )
        .expect_err("PlatformOnly must surface TrustBackendUnavailable on native builder error");

        assert!(native_builder_called);
        assert!(!failure.due_to_uninit_android_jni);
        match failure.error {
            KeError::TrustBackendUnavailable(msg) => {
                assert!(
                    msg.starts_with("PlatformOnly mode: "),
                    "expected PlatformOnly tag, got {msg:?}",
                );
                assert!(
                    msg.contains("simulated native verifier failure"),
                    "expected underlying builder error, got {msg:?}",
                );
            }
            other => panic!("expected KeError::TrustBackendUnavailable, got {other:?}"),
        }
    }

    #[cfg(target_os = "android")]
    #[test]
    fn android_build_tls_config_without_jni_init_falls_back_or_refuses() {
        if crate::nts::trust_state::TRUST_STATE.android_platform_init_succeeded() {
            return;
        }
        let fallback = build_tls_config_with_policy(
            KeTrustMode::PlatformWithFallback,
            KeCryptoPolicy::Standard,
            None,
        )
        .expect("PlatformWithFallback must fall back to webpki-roots on Android without JNI init");
        assert_eq!(fallback.initial_backend, KeTrustBackend::WebpkiRoots);
        assert!(fallback.hybrid.is_none());
        assert!(fallback.fallback_due_to_uninit_android_jni);

        let strict =
            build_tls_config_with_policy(KeTrustMode::PlatformOnly, KeCryptoPolicy::Standard, None)
                .expect_err("PlatformOnly must fail with TrustBackendUnavailable without JNI init");
        assert!(strict.due_to_uninit_android_jni);
        assert!(matches!(strict.error, KeError::TrustBackendUnavailable(_)));
    }
}

mod request_build {
    use super::*;

    #[test]
    fn build_request_emits_expected_bytes() {
        // NextProtocol(NTPv4) crit + AeadAlgorithm(SIV-256) crit + EOM crit.
        // 4-byte hdr + 2 (proto) | 4 + 2 (aead) | 4 (eom) = 16 octets.
        let bytes = build_request(&[aead::AES_SIV_CMAC_256]);
        let expected = vec![
            0x80,
            record_type::NEXT_PROTOCOL as u8,
            0x00,
            0x02,
            0x00,
            0x00, // type 1, NTPv4
            0x80,
            record_type::AEAD_ALGORITHM as u8,
            0x00,
            0x02,
            0x00,
            0x0F, // type 4, SIV-256
            0x80,
            record_type::END_OF_MESSAGE as u8,
            0x00,
            0x00, // type 0
        ];
        assert_eq!(bytes, expected);
    }

    /// `build_request` must serialise multi-AEAD offers in the order the
    /// caller specified — the AeadAlgorithm record is a `Vec<u16>` whose
    /// position-zero element is the client's most-preferred algorithm
    /// (RFC 8915 §4.1.5). This test pins that ordering as a regression guard
    /// since the KE driver's preference is set by `establish_session` in
    /// `api/nts.rs` and we don't want a future refactor to silently flip it.
    #[test]
    fn build_request_preserves_aead_preference_order() {
        let bytes = build_request(&[aead::AES_SIV_CMAC_256, aead::AES_128_GCM_SIV]);
        // Body of the AeadAlgorithm record is at offset 10 (4 hdr + 2 body for
        // NextProtocol + 4 hdr) — easier to parse it back than count by hand.
        let records = parse_message(&bytes).unwrap();
        let aead_record = records
            .iter()
            .find_map(|r| match &r.kind {
                RecordKind::AeadAlgorithm(v) => Some(v.clone()),
                _ => None,
            })
            .expect("AeadAlgorithm record present");
        assert_eq!(
            aead_record,
            vec![aead::AES_SIV_CMAC_256, aead::AES_128_GCM_SIV]
        );
    }
}

mod aead_negotiation {
    use super::*;

    #[test]
    fn exporter_context_matches_rfc_8915() {
        // RFC 8915 §5.1: 5 octets — proto (NTPv4=0), AEAD ID, direction byte.
        assert_eq!(
            exporter_context(aead::AES_SIV_CMAC_256, false),
            [0, 0, 0, 15, 0]
        );
        assert_eq!(
            exporter_context(aead::AES_SIV_CMAC_256, true),
            [0, 0, 0, 15, 1]
        );
        assert_eq!(
            exporter_context(aead::AES_SIV_CMAC_384, false),
            [0, 0, 0, 16, 0]
        );
        assert_eq!(
            exporter_context(aead::AES_SIV_CMAC_512, true),
            [0, 0, 0, 17, 1]
        );
        assert_eq!(
            exporter_context(aead::AES_256_GCM_SIV, false),
            [0, 0, 0, 31, 0]
        );
        assert_eq!(
            exporter_context(aead::AES_256_GCM_SIV, true),
            [0, 0, 0, 31, 1]
        );
    }

    #[test]
    fn aead_key_lengths_match_rfc_8915() {
        assert_eq!(aead_key_len(aead::AES_SIV_CMAC_256), Some(32));
        // RFC 8915 §5.1 — AES-SIV-CMAC-512 (AEAD ID 17) splits a
        // 64-byte key into a 32-byte CMAC-AES-256 subkey and a
        // 32-byte AES-256 encryption key.
        assert_eq!(aead_key_len(aead::AES_SIV_CMAC_512), Some(64));
        // RFC 8452 §4 — AES-128-GCM-SIV uses a 128-bit key;
        // AES-256-GCM-SIV uses a 256-bit key.
        assert_eq!(aead_key_len(aead::AES_128_GCM_SIV), Some(16));
        assert_eq!(aead_key_len(aead::AES_256_GCM_SIV), Some(32));
        // SIV-CMAC-384 is a valid IANA registry entry (RFC 8915
        // §5.1) but is not in the supported set: the AEAD
        // constructor in `crate::nts::aead` does not implement it,
        // so listing it here would let `validate_response` accept
        // an offered AEAD that exporter-key derivation immediately
        // fails on. The `aead_key_len_agrees_with_constructor`
        // test below pins the cross-surface invariant.
        assert_eq!(aead_key_len(aead::AES_SIV_CMAC_384), None);
        assert_eq!(aead_key_len(0xFFFF), None);
        assert_eq!(aead_key_len(14), None);
    }

    /// Pin the cross-surface invariant documented on
    /// [`super::OFFERED_AEAD_IDS`]: every IANA AEAD ID that
    /// [`super::aead_key_len`] reports as supported must also be
    /// constructible by `AeadKey::from_keying_material` in
    /// `crate::nts::aead`, and every ID that the constructor
    /// rejects must also be absent from the lookup table. Drift
    /// between the two surfaces would let `validate_response`
    /// accept a server-picked AEAD that `establish_session` (in
    /// `rust/src/api/nts.rs`) then `map_err`s into
    /// `NtsError::Internal("KE produced unusable … key: …")` —
    /// confusing for the caller because the handshake itself
    /// succeeded — instead of the correct
    /// `KeError::UnsupportedAead(id)`.
    ///
    /// The walked set covers the full IANA SIV-CMAC family (15-17)
    /// plus both RFC 8452 GCM-SIV variants (30, 31) plus a handful
    /// of out-of-registry / unsupported IDs (0, 14, 32, 0xFFFF) so
    /// both arms of the invariant (positive and negative) are pinned.
    #[test]
    fn aead_key_len_agrees_with_constructor() {
        use crate::nts::aead::{AeadError, AeadKey};
        for id in [
            aead::AES_SIV_CMAC_256, // 15 — both Some / Ok
            aead::AES_SIV_CMAC_384, // 16 — both None / UnsupportedAlgorithm
            aead::AES_SIV_CMAC_512, // 17 — both Some / Ok
            aead::AES_128_GCM_SIV,  // 30 — both Some / Ok
            aead::AES_256_GCM_SIV,  // 31 — both Some / Ok
            0,
            14,
            32,
            0xFFFF,
        ] {
            match aead_key_len(id) {
                Some(len) => {
                    // Positive arm: the table reports a length, so
                    // the constructor must accept a buffer of that
                    // exact length.
                    let key_buf = vec![0u8; len];
                    AeadKey::from_keying_material(id, &key_buf).unwrap_or_else(|e| {
                        panic!(
                            "aead_key_len({id}) = Some({len}) but constructor rejected \
                             a {len}-byte buffer with {e:?} — the lookup table and the \
                             AEAD constructor must agree on the supported set",
                        )
                    });
                }
                None => {
                    // Negative arm: the table rejects the ID, so the
                    // constructor must also reject it — *specifically*
                    // with `UnsupportedAlgorithm(id)`, not any other
                    // error. Asserting the variant (rather than just
                    // `is_err()`) closes the drift Copilot flagged on
                    // PR #46: a hypothetical future arm in
                    // `from_keying_material` that requires a
                    // non-64-byte key would return
                    // `Err(InvalidKeyLength { .. })` against any 64-
                    // byte probe buffer, satisfying a loose `is_err()`
                    // check while leaving the table-vs-constructor
                    // drift unobserved.
                    let probe = vec![0u8; 64];
                    match AeadKey::from_keying_material(id, &probe) {
                        Err(AeadError::UnsupportedAlgorithm(reported)) => {
                            assert_eq!(
                                reported, id,
                                "constructor rejected ID {id} but reported \
                                 UnsupportedAlgorithm({reported}) — variant payload \
                                 must echo the ID under test",
                            );
                        }
                        other => panic!(
                            "aead_key_len({id}) = None but constructor returned {other:?} \
                             — expected Err(UnsupportedAlgorithm({id})); a different error \
                             variant means the constructor does recognise the ID, so the \
                             lookup table is missing an entry",
                        ),
                    }
                }
            }
        }
    }

    /// Stronger pin specifically for the offered-list surface:
    /// every AEAD ID that `establish_session` is currently
    /// configured to offer to the server (via
    /// [`super::OFFERED_AEAD_IDS`]) must round-trip cleanly through
    /// both [`super::aead_key_len`] and the AEAD constructor, so
    /// the actual handshake path can never reach the
    /// `NtsError::Internal("KE produced unusable … key")` branch
    /// (in `rust/src/api/nts.rs::establish_session`) on a server
    /// pick from the offered list.
    #[test]
    fn offered_aead_ids_are_supported_end_to_end() {
        use crate::nts::aead::AeadKey;
        for &id in OFFERED_AEAD_IDS {
            let len = aead_key_len(id)
                .unwrap_or_else(|| panic!("offered AEAD {id} has no aead_key_len entry"));
            let key_buf = vec![0u8; len];
            AeadKey::from_keying_material(id, &key_buf)
                .unwrap_or_else(|e| panic!("offered AEAD {id} is not constructible: {e:?}"));
        }
    }

    /// Pin the post-quantum preference order of [`super::OFFERED_AEAD_IDS`]:
    /// AES-256-keyed algorithms (AES-SIV-CMAC-512 and AES-256-GCM-SIV;
    /// 256-bit AES keys for ~128-bit Grover key-search margin, 128-bit
    /// authentication tags) must precede AES-128-keyed ones
    /// (AES-SIV-CMAC-256 and AES-128-GCM-SIV), while keeping the RFC 8915
    /// mandatory baseline (ID 15) in the offered set for universal
    /// interoperability.
    #[test]
    fn offered_aead_ids_prefer_256_bit_before_128_bit() {
        assert_eq!(
            OFFERED_AEAD_IDS,
            &[
                aead::AES_SIV_CMAC_512,
                aead::AES_256_GCM_SIV,
                aead::AES_SIV_CMAC_256,
                aead::AES_128_GCM_SIV,
            ],
        );
    }
}

mod validate_response {
    use super::*;

    fn well_formed_response() -> Vec<Record> {
        vec![
            rec(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            rec(
                true,
                RecordKind::AeadAlgorithm(vec![aead::AES_SIV_CMAC_256]),
            ),
            rec(
                false,
                RecordKind::NewCookie(Zeroizing::new(vec![1, 2, 3, 4, 5, 6, 7, 8])),
            ),
            rec(
                false,
                RecordKind::NewCookie(Zeroizing::new(vec![9, 10, 11, 12, 13, 14, 15, 16])),
            ),
            rec(true, RecordKind::EndOfMessage),
        ]
    }

    #[test]
    fn validate_response_accepts_minimal_well_formed() {
        let records = well_formed_response();
        let p = validate_response("time.example.com", &[aead::AES_SIV_CMAC_256], &records).unwrap();
        assert_eq!(p.aead_id, aead::AES_SIV_CMAC_256);
        assert_eq!(p.cookies.len(), 2);
        assert_eq!(p.ntpv4_host, "time.example.com");
        assert_eq!(p.ntpv4_port, 123);
        assert!(
            !p.ntpv4_server_record,
            "no Server record: the NTP server is at the KE server's IP (RFC 8915 §4.1.7)",
        );
        assert!(p.warnings.is_empty());
    }

    #[test]
    fn validate_response_honors_server_and_port_override() {
        let mut records = well_formed_response();
        records.insert(
            2,
            rec(false, RecordKind::Server("ntp.alt.example".to_owned())),
        );
        records.insert(3, rec(false, RecordKind::Port(4123)));
        let p = validate_response("ke.example.com", &[aead::AES_SIV_CMAC_256], &records).unwrap();
        assert_eq!(p.ntpv4_host, "ntp.alt.example");
        assert_eq!(p.ntpv4_port, 4123);
        assert!(p.ntpv4_server_record);
    }

    /// Deliberate deviation from RFC 8915 §4.1.4 — Warning records are
    /// collected rather than treated as fatal errors: the handshake
    /// still succeeds, and the codes must reach the caller rather than
    /// being dropped by the record walk. The response also carries a
    /// Server record, so the two host values this function produces
    /// diverge: `ntpv4_host` is the redirect target, which emitted
    /// nothing, while the warnings came from the KE endpoint named by
    /// `request_host`. That divergence is what the `nts::ke` warning
    /// log in `api/nts.rs::establish_session` has to distinguish, and
    /// misattributing it was caught only by review (52d9cb7).
    ///
    /// Two codes are inserted so collection order is pinned alongside
    /// presence — a set-backed refactor would reorder them.
    #[test]
    fn validate_response_collects_warnings_and_keeps_redirect_host_distinct() {
        let mut records = well_formed_response();
        records.insert(
            2,
            rec(false, RecordKind::Warning(WarningCode::Unknown(0x1234))),
        );
        records.insert(
            3,
            rec(false, RecordKind::Server("ntp.alt.example".to_owned())),
        );
        records.insert(
            4,
            rec(false, RecordKind::Warning(WarningCode::Unknown(0x5678))),
        );
        let p = validate_response("ke.example.com", &[aead::AES_SIV_CMAC_256], &records).unwrap();
        assert_eq!(
            p.warnings,
            vec![WarningCode::Unknown(0x1234), WarningCode::Unknown(0x5678)],
            "both Warning records must survive the walk, in wire order",
        );
        assert_eq!(
            p.ntpv4_host, "ntp.alt.example",
            "the Server record still redirects the NTP phase",
        );
        assert_eq!(p.cookies.len(), 2, "warnings must not disturb the harvest");
    }

    #[test]
    fn validate_response_propagates_server_error() {
        let records = vec![
            rec(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            rec(true, RecordKind::Error(ErrorCode::InternalServerError)),
            rec(true, RecordKind::EndOfMessage),
        ];
        match validate_response("h", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::ServerError(ErrorCode::InternalServerError)) => {}
            other => panic!("expected ServerError(InternalServerError), got {other:?}"),
        }
    }

    #[test]
    fn validate_response_rejects_unknown_critical() {
        let records = vec![
            rec(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            rec(
                true,
                RecordKind::Unknown {
                    record_type: 0x4242,
                    body: vec![],
                },
            ),
            rec(true, RecordKind::EndOfMessage),
        ];
        match validate_response("h", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::UnknownCritical(0x4242)) => {}
            other => panic!("expected UnknownCritical, got {other:?}"),
        }
    }

    #[test]
    fn validate_response_rejects_extra_protocol_ids_in_one_record() {
        for ids in [
            vec![NEXT_PROTO_NTPV4, 1],
            vec![1, NEXT_PROTO_NTPV4],
            vec![NEXT_PROTO_NTPV4, NEXT_PROTO_NTPV4],
        ] {
            let mut records = well_formed_response();
            records[0] = rec(true, RecordKind::NextProtocol(ids));
            let parsed = parse_message(&serialize_message(&records)).unwrap();
            assert!(matches!(
                validate_response("h", OFFERED_AEAD_IDS, &parsed),
                Err(KeError::MultipleProtocolIds)
            ));
        }
    }

    #[test]
    fn validate_response_rejects_extra_aead_ids_in_one_record() {
        let first = aead::AES_SIV_CMAC_256;
        for ids in [
            vec![first, aead::AES_128_GCM_SIV],
            vec![first, first],
            vec![first, 999],
            vec![999, first],
        ] {
            let mut records = well_formed_response();
            records[1] = rec(false, RecordKind::AeadAlgorithm(ids));
            let parsed = parse_message(&serialize_message(&records)).unwrap();
            assert!(matches!(
                validate_response("h", OFFERED_AEAD_IDS, &parsed),
                Err(KeError::MultipleAeadIds)
            ));
        }
    }

    #[test]
    fn validate_response_distinguishes_empty_protocol_from_missing() {
        // No AEAD record is required if the server declines NTPv4.
        let mut records = vec![
            rec(true, RecordKind::NextProtocol(vec![])),
            rec(true, RecordKind::EndOfMessage),
        ];
        assert!(matches!(
            validate_response("h", OFFERED_AEAD_IDS, &records),
            Err(KeError::NoCommonProtocol)
        ));
        records.remove(0);
        assert!(matches!(
            validate_response("h", OFFERED_AEAD_IDS, &records),
            Err(KeError::MissingNextProtocol)
        ));
    }

    #[test]
    fn validate_response_checks_the_actual_offer_not_just_implementation_support() {
        // The same ID is supported in standard mode but absent in strict mode.
        let records = well_formed_response();
        assert!(validate_response("h", OFFERED_AEAD_IDS, &records).is_ok());
        assert!(matches!(
            validate_response("h", STRICT_256BIT_AEAD_IDS, &records),
            Err(KeError::UnsupportedAead(aead::AES_SIV_CMAC_256))
        ));
    }

    #[test]
    fn validate_response_rejects_unoffered_protocol() {
        let records = vec![
            rec(true, RecordKind::NextProtocol(vec![0xFFFF])),
            rec(
                true,
                RecordKind::AeadAlgorithm(vec![aead::AES_SIV_CMAC_256]),
            ),
            rec(false, RecordKind::NewCookie(Zeroizing::new(vec![0; 8]))),
            rec(true, RecordKind::EndOfMessage),
        ];
        match validate_response("h", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::UnofferedProtocol(0xFFFF)) => {}
            other => panic!("expected UnofferedProtocol(0xFFFF), got {other:?}"),
        }
    }

    #[test]
    fn validate_response_rejects_unsupported_aead() {
        let records = vec![
            rec(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            rec(true, RecordKind::AeadAlgorithm(vec![999])),
            rec(false, RecordKind::NewCookie(Zeroizing::new(vec![0; 8]))),
            rec(true, RecordKind::EndOfMessage),
        ];
        match validate_response("h", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::UnsupportedAead(999)) => {}
            other => panic!("expected UnsupportedAead(999), got {other:?}"),
        }
    }

    #[test]
    fn validate_response_rejects_no_cookies() {
        let records = vec![
            rec(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            rec(
                true,
                RecordKind::AeadAlgorithm(vec![aead::AES_SIV_CMAC_256]),
            ),
            rec(true, RecordKind::EndOfMessage),
        ];
        match validate_response("h", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::NoCookies) => {}
            other => panic!("expected NoCookies, got {other:?}"),
        }
    }

    /// RFC 8915 §4.1.5 — the AEAD Algorithm Negotiation record MUST
    /// appear exactly once. The codec layer (`parse_message`) is
    /// happy to return two AeadAlgorithm records in the same
    /// message; the validator must refuse them, otherwise `find_map`
    /// would silently take the first occurrence and an on-path tamper
    /// could inject a duplicate to mask a genuine downgrade. Mirrors
    /// the request-side guard ntpd-rs ships in
    /// `ntp-proto/src/nts/messages.rs::test_request_basic_reject_multiple`
    /// (v1.7.2).
    #[test]
    fn validate_response_rejects_duplicate_aead_algorithm() {
        let mut records = well_formed_response();
        // Insert a second critical AeadAlgorithm record before the EOM
        // (which lives at the tail in `well_formed_response`). The
        // duplicate is materially equivalent to the first, so the only
        // signal driving the rejection is the duplicate-record count.
        let eom_pos = records.len() - 1;
        records.insert(
            eom_pos,
            rec(
                true,
                RecordKind::AeadAlgorithm(vec![aead::AES_SIV_CMAC_256]),
            ),
        );
        match validate_response("h", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::DuplicateAeadAlgorithm) => {}
            other => panic!("expected DuplicateAeadAlgorithm, got {other:?}"),
        }
    }

    /// RFC 8915 §4.1.2 — symmetric to the AeadAlgorithm case above;
    /// duplicate NextProtocol records must short-circuit the
    /// handshake before either NextProtocol value is honoured.
    /// Mirrors the request-side guard ntpd-rs ships in
    /// `ntp-proto/src/nts/messages.rs::test_request_basic_reject_multiple`
    /// (v1.7.2).
    #[test]
    fn validate_response_rejects_duplicate_next_protocol() {
        let mut records = well_formed_response();
        let eom_pos = records.len() - 1;
        records.insert(
            eom_pos,
            rec(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
        );
        match validate_response("h", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::DuplicateNextProtocol) => {}
            other => panic!("expected DuplicateNextProtocol, got {other:?}"),
        }
    }

    /// RFC 8915 §4.1.7 — a Server record with an empty body names no
    /// host. Taken raw it would reach the resolver as an empty string
    /// and fail there, so the violation must surface as a KE protocol
    /// error before any post-handshake I/O. The `request_host` passed
    /// here is deliberately non-empty: the fallback is not what is
    /// under test, the redirect is.
    #[test]
    fn validate_response_rejects_empty_server_record() {
        let mut records = well_formed_response();
        records.insert(2, rec(false, RecordKind::Server(String::new())));
        match validate_response("ke.example.com", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::EmptyServer) => {}
            other => panic!("expected EmptyServer, got {other:?}"),
        }
    }

    /// RFC 8915 §4.1.7 — a non-empty Server record that is not a valid
    /// ASCII domain name, IPv4 dotted-decimal address, or IPv6 text
    /// address (without brackets or zone ID) must be rejected as
    /// `KeError::InvalidServer`, with no raw server bytes echoed into
    /// the rendered diagnostic.
    #[test]
    fn validate_response_rejects_invalid_server_records() {
        let long_label = format!("{}.example.com", "a".repeat(64));
        let invalid_hosts = [
            "ntp.example.com\nforged=1",
            "ntp.example.com\r\nforged=1",
            "ntp.example.com\0",
            "ntp\texample.com",
            "ntp.example.com\x1b[31m",
            "bad host",
            " ntp.example.com",
            "[::1]",
            "fe80::1%eth0",
            "http://ntp.example.com",
            "ntp.example.com:123",
            "ntp.example.com/path",
            "b\u{fc}cher.de",
            "a..b.example.com",
            "-lead.example.com",
            "trail-.example.com",
            ".",
            "999.1.1.1",
            "1.2.3",
            long_label.as_str(),
        ];
        for bad in invalid_hosts {
            let mut records = well_formed_response();
            records.insert(2, rec(false, RecordKind::Server(bad.to_owned())));
            match validate_response("ke.example.com", &[aead::AES_SIV_CMAC_256], &records) {
                Err(err @ KeError::InvalidServer) => {
                    let rendered = err.to_string();
                    assert!(
                        !rendered.contains('\n')
                            && !rendered.contains('\r')
                            && !rendered.contains('\0')
                            && !rendered.contains("forged"),
                        "InvalidServer Display must not echo attacker-controlled payload: {rendered:?}"
                    );
                }
                other => panic!("host {bad:?}: expected InvalidServer, got {other:?}"),
            }
        }
    }

    /// RFC 8915 §4.1.7 — valid ASCII domain names, punycode A-labels,
    /// IPv4 addresses, and unbracketed IPv6 addresses are accepted, and
    /// `validate_response` agrees with `ServerName::try_from` across
    /// non-empty inputs (matching caller-host validation in `api::nts`,
    /// aside from the intentional 254-byte absolute-FQDN trailing-dot
    /// exception covered separately below).
    #[test]
    fn validate_response_server_record_agrees_with_server_name_parser() {
        let longest_label = format!("{}.example.com", "a".repeat(63));
        let long_label = format!("{}.example.com", "a".repeat(64));
        let cases = [
            ("ntp.alt.example", true),
            ("ntp.alt.example.", true),
            ("xn--bcher-kva.de", true),
            ("UPPER.Example.COM", true),
            ("192.0.2.1", true),
            ("::1", true),
            ("2001:db8::1", true),
            (longest_label.as_str(), true),
            ("[::1]", false),
            ("fe80::1%eth0", false),
            ("ntp.example.com\nforged=1", false),
            ("bad host", false),
            ("ntp.example.com:123", false),
            ("b\u{fc}cher.de", false),
            (long_label.as_str(), false),
        ];
        for (host, expected_ok) in cases {
            assert_eq!(
                ServerName::try_from(host).is_ok(),
                expected_ok,
                "ServerName::try_from expectation mismatch for {host:?}",
            );
            let mut records = well_formed_response();
            records.insert(2, rec(false, RecordKind::Server(host.to_owned())));
            let res = validate_response("ke.example.com", &[aead::AES_SIV_CMAC_256], &records);
            assert_eq!(
                res.is_ok(),
                expected_ok,
                "validate_response disagreed with ServerName::try_from for {host:?}: {res:?}",
            );
            if let Ok(partial) = res {
                assert_eq!(partial.ntpv4_host, host);
                assert!(partial.ntpv4_server_record);
            }
        }
    }

    /// RFC 8915 §4.1.7 / RFC 1035 §2.3.4 — a maximum-length absolute DNS
    /// name (label lengths 63, 63, 63, 61 plus trailing root dot) is 255
    /// DNS wire octets and 254 text bytes. `validate_response` must accept
    /// it and preserve the trailing dot verbatim, while rejecting 255-byte
    /// names, 254-byte names ending in `..`, and trailing-dot IP literals.
    #[test]
    fn validate_response_handles_max_length_absolute_dns_boundary() {
        let max_abs_fqdn = format!(
            "{}.{}.{}.{}.",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        );
        assert_eq!(max_abs_fqdn.len(), 254);
        assert!(
            ServerName::try_from(max_abs_fqdn.as_str()).is_err(),
            "upstream rustls-pki-types now accepts 254-byte absolute FQDNs natively; \
             remove the 254-byte fallback in is_valid_server_record and this upstream-behavior guard",
        );

        let mut records = well_formed_response();
        records.insert(2, rec(false, RecordKind::Server(max_abs_fqdn.clone())));
        let partial = validate_response("ke.example.com", &[aead::AES_SIV_CMAC_256], &records)
            .expect("254-byte absolute FQDN (255 wire bytes) must be accepted");
        assert_eq!(partial.ntpv4_host, max_abs_fqdn);
        assert!(partial.ntpv4_server_record);

        let no_trailing_dot_254 = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62),
        );
        assert_eq!(no_trailing_dot_254.len(), 254);

        let double_trailing_dot_254 = format!(
            "{}.{}.{}.{}..",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(60),
        );
        assert_eq!(double_trailing_dot_254.len(), 254);

        let too_long_255 = format!(
            "{}.{}.{}.{}.",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62),
        );
        assert_eq!(too_long_255.len(), 255);

        for rejected in [
            no_trailing_dot_254.as_str(),
            double_trailing_dot_254.as_str(),
            too_long_255.as_str(),
            "127.0.0.1.",
            "::1.",
        ] {
            let mut records = well_formed_response();
            records.insert(2, rec(false, RecordKind::Server(rejected.to_owned())));
            match validate_response("ke.example.com", &[aead::AES_SIV_CMAC_256], &records) {
                Err(KeError::InvalidServer) => {}
                other => panic!("host {rejected:?}: expected InvalidServer, got {other:?}"),
            }
        }
    }

    /// RFC 8915 §4.1.8 — port 0 is not a routable UDP destination.
    /// Distinct from an absent Port record, which falls back to
    /// [`DEFAULT_NTPV4_PORT`]; the explicit zero is a malformation.
    #[test]
    fn validate_response_rejects_zero_port_record() {
        let mut records = well_formed_response();
        records.insert(2, rec(false, RecordKind::Port(0)));
        match validate_response("ke.example.com", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::ZeroPort) => {}
            other => panic!("expected ZeroPort, got {other:?}"),
        }
    }

    /// RFC 8915 §4.1.7 — two Server records leave the NTP endpoint
    /// ambiguous. The duplicate carries a *different* host so a
    /// regression that silently took the first occurrence would still
    /// produce a plausible outcome rather than an obvious one; only
    /// the record count drives the rejection.
    #[test]
    fn validate_response_rejects_duplicate_server() {
        let mut records = well_formed_response();
        records.insert(
            2,
            rec(false, RecordKind::Server("ntp.alt.example".to_owned())),
        );
        records.insert(
            3,
            rec(false, RecordKind::Server("ntp.other.example".to_owned())),
        );
        match validate_response("ke.example.com", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::DuplicateServer) => {}
            other => panic!("expected DuplicateServer, got {other:?}"),
        }
    }

    /// RFC 8915 §4.1.8 — symmetric to the Server case above.
    #[test]
    fn validate_response_rejects_duplicate_port() {
        let mut records = well_formed_response();
        records.insert(2, rec(false, RecordKind::Port(4123)));
        records.insert(3, rec(false, RecordKind::Port(4124)));
        match validate_response("ke.example.com", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::DuplicatePort) => {}
            other => panic!("expected DuplicatePort, got {other:?}"),
        }
    }

    /// An Error record appearing alongside otherwise-valid response
    /// records must short-circuit the handshake. RFC 8915 is silent
    /// on the precise interaction (the spec treats Error as the
    /// server's signal to decline the request, not as a record that
    /// can co-occur with a successful negotiation), but the safe
    /// behaviour is to surface the server's error code rather than
    /// silently completing key export against a response the server
    /// has explicitly disclaimed. Pinned here as `ServerError(code)`
    /// (the existing arm in the per-record loop already catches it
    /// regardless of position or critical bit) — the choice is to
    /// preserve the server's diagnostic code rather than collapse
    /// onto a generic `MalformedResponse` so the Dart side can
    /// surface "server said error N" verbatim. Mirrors the
    /// request-side guard ntpd-rs ships in
    /// `ntp-proto/src/nts/messages.rs::test_request_basic_reject_problematic`
    /// (v1.7.2).
    #[test]
    fn validate_response_rejects_extra_error_record_after_handshake() {
        let mut records = well_formed_response();
        // Inject a non-critical Error record immediately before the
        // EOM. The Error variant is RFC 8915 §4.1.3 record type 2
        // with a u16 payload; using `0xBEEF` as an arbitrary
        // server-defined code so the test pins both the rejection
        // *and* the round-trip of the code through `ServerError`.
        let eom_pos = records.len() - 1;
        records.insert(
            eom_pos,
            rec(false, RecordKind::Error(ErrorCode::Unknown(0xBEEF))),
        );
        match validate_response("h", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::ServerError(ErrorCode::Unknown(0xBEEF))) => {}
            other => panic!("expected ServerError(Unknown(0xBEEF)), got {other:?}"),
        }
    }

    /// RFC 8915 §4.1.2 — a NextProtocol record without the Critical bit
    /// is a protocol violation and must be rejected before any further
    /// processing of the response. Crafted response is otherwise
    /// well-formed (correct kind, NTPv4 protocol ID, valid AEAD, present
    /// cookies) so the only signal driving the rejection is the cleared
    /// C bit on the first record.
    #[test]
    fn validate_response_rejects_non_critical_next_protocol() {
        let mut records = well_formed_response();
        records[0] = rec(false, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4]));
        match validate_response("h", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::NonCriticalNextProtocol) => {}
            other => panic!("expected NonCriticalNextProtocol, got {other:?}"),
        }
    }

    /// RFC 8915 §4.1.5 — deliberately *not* symmetric to the
    /// NextProtocol case above. §4.1.2 says the NextProtocol record MUST
    /// carry the Critical bit; §4.1.5 says the AeadAlgorithm record's
    /// Critical bit MAY be set. A cleared bit is therefore conforming
    /// and must not fail the handshake — servers in the `ntp.br` pool
    /// clear it, and rejecting them is a hard interop failure.
    #[test]
    fn validate_response_accepts_non_critical_aead_algorithm() {
        let mut records = well_formed_response();
        records[1] = rec(
            false,
            RecordKind::AeadAlgorithm(vec![aead::AES_SIV_CMAC_256]),
        );
        let partial = validate_response("h", &[aead::AES_SIV_CMAC_256], &records)
            .expect("non-critical AeadAlgorithm is permitted by RFC 8915 §4.1.5");
        assert_eq!(partial.aead_id, aead::AES_SIV_CMAC_256);
    }

    /// Regression pin for the shape observed on the wire from
    /// `a.st1.ntp.br` (bd nts-wfj3 / NTS-138): critical NextProtocol
    /// with NTPv4, **non-critical** AeadAlgorithm carrying
    /// AES-SIV-CMAC-256, eight non-critical NewCookie records, critical
    /// EndOfMessage. This response must validate cleanly.
    #[test]
    fn validate_response_accepts_ntp_br_record_shape() {
        let mut records = vec![
            rec(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            rec(
                false,
                RecordKind::AeadAlgorithm(vec![aead::AES_SIV_CMAC_256]),
            ),
        ];
        for i in 0..8u8 {
            records.push(rec(
                false,
                RecordKind::NewCookie(Zeroizing::new(vec![i; 104])),
            ));
        }
        records.push(rec(true, RecordKind::EndOfMessage));

        let partial = validate_response("a.st1.ntp.br", &[aead::AES_SIV_CMAC_256], &records)
            .expect("ntp.br record shape is RFC 8915 conforming");
        assert_eq!(partial.aead_id, aead::AES_SIV_CMAC_256);
        assert_eq!(partial.cookies.len(), 8);
    }

    /// When both the NextProtocol and AeadAlgorithm records lack the
    /// Critical bit, the NextProtocol violation still surfaces — it is
    /// the only one of the two that is a violation at all (§4.1.2 MUST
    /// vs §4.1.5 MAY), so the cleared AEAD bit contributes nothing to
    /// the outcome.
    #[test]
    fn validate_response_rejects_non_critical_next_protocol_first() {
        let mut records = well_formed_response();
        records[0] = rec(false, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4]));
        records[1] = rec(
            false,
            RecordKind::AeadAlgorithm(vec![aead::AES_SIV_CMAC_256]),
        );
        match validate_response("h", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::NonCriticalNextProtocol) => {}
            other => panic!("expected NonCriticalNextProtocol, got {other:?}"),
        }
    }

    /// When the client offers `[SIV-CMAC-256, AES-128-GCM-SIV]` and the server
    /// echoes a single AeadAlgorithm record, `validate_response` must accept
    /// whichever ID the server actually picked. The KE driver itself does not
    /// re-prioritise — that's the server's prerogative per RFC 8915 §4.1.5 —
    /// but it must not reject either of the offered IDs.
    #[test]
    fn validate_response_accepts_either_offered_aead() {
        let offered = [aead::AES_SIV_CMAC_256, aead::AES_128_GCM_SIV];

        let mut server_picks_siv = well_formed_response();
        if let RecordKind::AeadAlgorithm(v) = &mut server_picks_siv[1].kind {
            *v = vec![aead::AES_SIV_CMAC_256];
        }
        let p1 = validate_response("h", &offered, &server_picks_siv).unwrap();
        assert_eq!(p1.aead_id, aead::AES_SIV_CMAC_256);

        let mut server_picks_gcm = well_formed_response();
        if let RecordKind::AeadAlgorithm(v) = &mut server_picks_gcm[1].kind {
            *v = vec![aead::AES_128_GCM_SIV];
        }
        let p2 = validate_response("h", &offered, &server_picks_gcm).unwrap();
        assert_eq!(p2.aead_id, aead::AES_128_GCM_SIV);
    }

    /// An empty record is a refusal, not an omission. Even when the
    /// offer includes mandatory ID 15 (so RFC 8915 §4.1.5 forbids an
    /// empty response for NTPv4), preserve that diagnostic.
    #[test]
    fn validate_response_distinguishes_empty_aead_from_missing() {
        let mut records = well_formed_response();
        if let RecordKind::AeadAlgorithm(v) = &mut records[1].kind {
            v.clear();
        }
        match validate_response("h", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::AeadNegotiationRefused) => {}
            other => panic!("expected AeadNegotiationRefused, got {other:?}"),
        }

        // Sanity arm: fully removing the record still yields the
        // pre-existing `MissingAead` variant — the two shapes do not
        // collide.
        let mut without_aead = well_formed_response();
        without_aead.remove(1);
        match validate_response("h", &[aead::AES_SIV_CMAC_256], &without_aead) {
            Err(KeError::MissingAead) => {}
            other => panic!("expected MissingAead, got {other:?}"),
        }
    }

    /// The Critical bit is orthogonal to the empty-body refusal signal.
    /// Because §4.1.5 permits a cleared bit, an `AeadAlgorithm` record
    /// that is both non-critical *and* empty must still surface the
    /// content-level diagnostic — `AeadNegotiationRefused` — rather than
    /// being masked by a shape-level rejection that no longer exists.
    #[test]
    fn validate_response_non_critical_empty_aead_is_negotiation_refusal() {
        let mut records = well_formed_response();
        records[1] = rec(false, RecordKind::AeadAlgorithm(vec![]));
        match validate_response("h", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::AeadNegotiationRefused) => {}
            other => panic!("expected AeadNegotiationRefused, got {other:?}"),
        }
    }

    /// RFC 8915 §4 — unknown non-critical records MUST be ignored
    /// (the response remains valid). The diagnostic-logging change in
    /// nts-b8x must not alter that behaviour: a well-formed response
    /// carrying a single unknown non-critical record must still parse
    /// to the same `KeOutcomePartial` it would produce without the
    /// extra record present.
    #[test]
    fn validate_response_ignores_unknown_non_critical_record() {
        let mut records = well_formed_response();
        // Insert just before the EOM (last element).
        let eom_pos = records.len() - 1;
        records.insert(
            eom_pos,
            rec(
                false,
                RecordKind::Unknown {
                    record_type: 0x4242,
                    body: vec![0xAA, 0xBB, 0xCC],
                },
            ),
        );
        let p =
            validate_response("h", &[aead::AES_SIV_CMAC_256], &records).expect("response valid");
        assert_eq!(p.aead_id, aead::AES_SIV_CMAC_256);
        assert_eq!(p.cookies.len(), 2);
    }

    /// RFC 8915 §4.1.3 requires the Critical bit on the `Error`
    /// record. A non-critical `Error` record is a protocol violation,
    /// but the fail-safe contract is preserved — the server is still
    /// telling us something went wrong, so the response is still
    /// failed with `ServerError(code)`. The deviation is reported via
    /// the log channel rather than promoted into a distinct error
    /// variant; this test pins the fail-safe contract.
    #[test]
    fn validate_response_honors_non_critical_error_record() {
        let records = vec![
            rec(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            rec(false, RecordKind::Error(ErrorCode::BadRequest)),
            rec(true, RecordKind::EndOfMessage),
        ];
        match validate_response("h", &[aead::AES_SIV_CMAC_256], &records) {
            Err(KeError::ServerError(ErrorCode::BadRequest)) => {}
            other => panic!("expected ServerError(BadRequest), got {other:?}"),
        }
    }
}

mod connect {
    use super::*;

    /// `connect_with_timeout` must honour the caller's deadline when the
    /// destination is blackholed. RFC 5737 reserves `192.0.2.0/24`
    /// (TEST-NET-1) for documentation; no public network advertises a
    /// route for it, so a SYN to `192.0.2.1:4460` either gets dropped on
    /// the wire (deadline fires mid-SYN) or rejected locally with a
    /// routing error (`EHOSTUNREACH` / `ENETUNREACH`). Both outcomes
    /// satisfy the contract — what we assert is that the call returns
    /// well inside the OS-default ~75 s connect window, which is the
    /// regression this helper exists to prevent. When the deadline
    /// itself fires, the result must be
    /// `KeError::PhaseTimeout(KeTimeoutPhase::Connect)` so the
    /// `From<KeError> for NtsError` mapping produces
    /// `NtsError::Timeout(TimeoutPhase::Connect)` rather than a
    /// generic `Network` error.
    #[test]
    fn connect_with_timeout_respects_budget_for_unroutable_ip() {
        let budget = Duration::from_millis(500);
        let started = Instant::now();
        let result = connect_with_timeout("192.0.2.1", 4460, Some(budget));
        let elapsed = started.elapsed();

        let err = result.expect_err("connecting to 192.0.2.1:4460 must fail");

        // The cap is generous enough to absorb scheduling jitter on slow
        // CI runners while still being orders of magnitude tighter than
        // the OS-default connect timeout this code path replaces.
        let cap = Duration::from_secs(5);
        assert!(
            elapsed < cap,
            "connect took {elapsed:?} (> {cap:?}); OS-default connect \
             timeout is leaking through (err = {err:?})",
        );

        // When the deadline elapsed (rather than the OS rejecting
        // immediately), the variant must be PhaseTimeout(Connect) so
        // downstream error mapping produces NtsError::Timeout(Connect).
        if elapsed >= budget {
            assert!(
                matches!(err, KeError::PhaseTimeout(KeTimeoutPhase::Connect)),
                "deadline elapsed after {elapsed:?} but error was \
                 {err:?}; would not surface as NtsError::Timeout(Connect)",
            );
        }
    }

    /// Slow-DNS regression guard for [`connect_with_timeout`]. Injects a
    /// resolver that blocks past the budget and asserts the call returns
    /// `KeError::PhaseTimeout(DnsTimeout)` well inside the cap.
    /// Pinning the variant here is what the `From<KeError> for
    /// NtsError` mapping in `api/nts.rs` relies on to surface stalled
    /// `getaddrinfo` as `NtsError::Timeout(DnsTimeout)` rather than as
    /// a generic network error. Companion to `dns::tests::slow_resolver_*`
    /// and `api::nts::tests::bind_connected_udp_surfaces_slow_dns_*`;
    /// see `nts-6ka` for the full set of injection points.
    #[test]
    fn connect_with_timeout_surfaces_slow_dns_as_timed_out() {
        let budget = Duration::from_millis(50);
        let started = Instant::now();
        // Generous cap so this test stays isolated from any other
        // test in the suite that holds slots in the global resolver
        // pool. The test is pinning the slow-DNS → DnsTimeout mapping,
        // not the cap-exhaustion path (which has dedicated coverage in
        // `dns::tests::cap_reached_returns_would_block`).
        let result =
            connect_with_timeout_using("ignored.invalid", 0, Some(budget), 64, |_host, _port| {
                std::thread::sleep(Duration::from_secs(2));
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], 0))])
            });
        let elapsed = started.elapsed();

        let err = result.expect_err("slow resolver must trip the deadline");
        assert!(
            matches!(err, KeError::PhaseTimeout(KeTimeoutPhase::DnsTimeout)),
            "slow-DNS path must surface as PhaseTimeout(DnsTimeout), got {err:?}",
        );
        let cap = budget * 5;
        assert!(
            elapsed < cap,
            "connect_with_timeout took {elapsed:?} (> {cap:?}); \
             resolver budget did not propagate",
        );
    }

    /// Companion to the `Deadline` unit tests: drives the same
    /// blackholed-IP scenario as
    /// `connect_with_timeout_respects_budget_for_unroutable_ip`,
    /// but through `connect_with_deadline_using` directly to prove the
    /// new entry point honours an externally-supplied deadline (the
    /// shape `perform_handshake` passes in). Without this, a future
    /// edit could accidentally regress the connect helper to use the
    /// caller's original duration on each iteration.
    #[test]
    fn connect_with_deadline_respects_external_deadline_for_unroutable_ip() {
        let clock = SequentialReader::bind();
        let budget = Duration::from_millis(500);
        let deadline = Deadline::new(&clock, budget).expect("strict clock");
        let started = Instant::now();
        let result = connect_with_deadline_using(
            "192.0.2.1",
            4460,
            Some(&deadline),
            crate::nts::dns::DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS,
            None,
            system_lookup,
        );
        let elapsed = started.elapsed();
        assert!(result.is_err(), "connecting to TEST-NET-1 must fail");
        let cap = Duration::from_secs(5);
        assert!(
            elapsed < cap,
            "connect_with_deadline_using took {elapsed:?} (> {cap:?}); \
             OS-default connect timeout is leaking through",
        );
    }

    fn v6(last: u16, port: u16) -> SocketAddr {
        SocketAddr::from((
            std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last),
            port,
        ))
    }

    fn v4(last: u8, port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, last], port))
    }

    /// RFC 8305 §4 ordering: the families alternate, starting with the
    /// resolver's first family, and each family keeps the resolver's
    /// order. A lone family, or no addresses at all, pass through.
    #[test]
    fn interleave_families_alternates_starting_with_the_first_family() {
        assert_eq!(
            interleave_families(vec![v6(1, 0), v6(2, 0), v4(1, 0), v4(2, 0), v6(3, 0)]),
            vec![v6(1, 0), v4(1, 0), v6(2, 0), v4(2, 0), v6(3, 0)],
        );
        assert_eq!(
            interleave_families(vec![v4(1, 0), v6(1, 0), v6(2, 0)]),
            vec![v4(1, 0), v6(1, 0), v6(2, 0)],
        );
        assert_eq!(
            interleave_families(vec![v4(1, 0), v4(2, 0)]),
            vec![v4(1, 0), v4(2, 0)],
        );
        assert!(interleave_families(Vec::new()).is_empty());
    }

    /// The NTS-198 regression: the first address never answers, as a
    /// server's IPv6 address does on a path that drops IPv6, and the
    /// second accepts. Before the fix the first attempt was handed the
    /// whole budget and the second was never made; now the first gets
    /// half, and the call connects to the second well inside the
    /// budget. The dead address is simulated by a connector that waits
    /// out its timeout, so the test does not depend on how the host's
    /// network treats an unroutable address.
    #[test]
    fn connect_resolved_falls_back_when_the_first_address_never_answers() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let live = listener.local_addr().expect("listener addr");
        let dead = v6(1, live.port());
        let budget = Duration::from_millis(600);
        let clock = SequentialReader::bind();
        let deadline = Deadline::new(&clock, budget).expect("strict clock");
        let mut attempts: Vec<(SocketAddr, Duration)> = Vec::new();
        let started = Instant::now();
        let stream = connect_resolved("dual.test", 4460, vec![dead, live], &deadline, |addr, t| {
            attempts.push((*addr, t));
            if *addr == dead {
                std::thread::sleep(t);
                Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
            } else {
                TcpStream::connect_timeout(addr, t)
            }
        })
        .expect("must fall back to the address that answers");
        let elapsed = started.elapsed();

        assert_eq!(stream.peer_addr().expect("peer"), live);
        assert_eq!(
            attempts.iter().map(|(a, _)| *a).collect::<Vec<_>>(),
            vec![dead, live],
        );
        let (_, dead_share) = attempts[0];
        assert!(
            dead_share <= budget / 2,
            "the dead address got {dead_share:?} of a {budget:?} budget; \
             it must get at most an even share so the next one is tried",
        );
        assert!(
            elapsed < budget,
            "connected after {elapsed:?}, outside the {budget:?} budget",
        );
    }

    /// Each attempt gets `remaining / addresses_left`: with four
    /// addresses that all fail at once, the shares grow towards the
    /// last attempt, which gets everything left. The error is the last
    /// attempt's, so a refused connection still reaches Dart as
    /// `NtsError::Network` rather than as a timeout.
    #[test]
    fn connect_resolved_splits_the_time_left_across_the_remaining_addresses() {
        let budget = Duration::from_secs(4);
        let clock = SequentialReader::bind();
        let deadline = Deadline::new(&clock, budget).expect("strict clock");
        let mut shares: Vec<Duration> = Vec::new();
        let addrs = vec![v6(1, 4460), v6(2, 4460), v4(1, 4460), v4(2, 4460)];
        let err = connect_resolved("refused.test", 4460, addrs, &deadline, |_, t| {
            shares.push(t);
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
        })
        .expect_err("every address refuses");

        assert!(
            matches!(&err, KeError::Io(e) if e.kind() == std::io::ErrorKind::ConnectionRefused),
            "expected the last attempt's ConnectionRefused, got {err:?}",
        );
        assert_eq!(shares.len(), 4);
        assert!(shares[0] <= budget / 4, "first share {:?}", shares[0]);
        assert!(
            shares.windows(2).all(|w| w[0] < w[1]),
            "shares must grow as addresses run out: {shares:?}",
        );
        assert!(
            shares[3] > budget / 2,
            "the last attempt must get what is left, got {:?}",
            shares[3],
        );
    }

    /// When every address waits out its share, the last attempt has
    /// used up the deadline, so the call still ends in
    /// `PhaseTimeout(Connect)` — and only once the budget is spent.
    #[test]
    fn connect_resolved_reports_a_connect_timeout_when_every_address_times_out() {
        let budget = Duration::from_millis(200);
        let clock = SequentialReader::bind();
        let deadline = Deadline::new(&clock, budget).expect("strict clock");
        let started = Instant::now();
        let err = connect_resolved(
            "blackholed.test",
            4460,
            vec![v6(1, 4460), v4(1, 4460)],
            &deadline,
            |_, t| {
                std::thread::sleep(t);
                Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
            },
        )
        .expect_err("every address times out");
        let elapsed = started.elapsed();

        assert!(
            matches!(err, KeError::PhaseTimeout(KeTimeoutPhase::Connect)),
            "expected PhaseTimeout(Connect), got {err:?}",
        );
        assert!(
            elapsed >= budget * 9 / 10,
            "gave up after {elapsed:?}, before the {budget:?} budget was spent",
        );
        assert!(
            elapsed < budget * 5,
            "took {elapsed:?}; the shares overran the budget"
        );
    }
}

mod deadline {
    use super::*;

    /// Pins the `Deadline::remaining` expiry contract: once the
    /// anchored instant has passed, `remaining()` reports `Ok(zero)`
    /// rather than a fault or a panic on the underlying `Duration`
    /// subtraction. Expiry is legal; only a regressed or foreign
    /// reading is a `ClockFault`. `apply_to` and the connect/read
    /// paths in `perform_handshake` rely on `is_zero()` as the
    /// "deadline elapsed" signal, so regressing this would silently
    /// re-enable budget overshoot.
    #[test]
    fn deadline_remaining_saturates_at_zero_after_expiry() {
        let clock = SequentialReader::bind();
        let d = Deadline::new(&clock, Duration::from_micros(1)).expect("strict clock");
        std::thread::sleep(Duration::from_millis(10));
        let remaining = d.remaining().expect("expiry is not a fault");
        assert!(
            remaining.is_zero(),
            "expired deadline must report zero, got {remaining:?}",
        );
    }

    /// `Deadline::apply_to` is the funnel that translates "budget
    /// elapsed" into the `io::Error` shape the `From<KeError> for
    /// NtsError` mapping in `api/nts.rs` recognises as
    /// `NtsError::Timeout`. Any other `ErrorKind` would surface as
    /// `NtsError::Network`, which is exactly the regression this
    /// helper exists to prevent.
    #[test]
    fn deadline_apply_to_returns_timed_out_when_expired() {
        let clock = SequentialReader::bind();
        let d = Deadline::new(&clock, Duration::from_micros(1)).expect("strict clock");
        std::thread::sleep(Duration::from_millis(10));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let err = d.apply_to(&tcp).expect_err("expired deadline must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    fn with_socket_budget(
        test: impl FnOnce(&Deadline<'_>, TcpStream, TcpStream, &std::cell::Cell<i64>),
    ) {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};
        let _exclusive = test_sync::exclusive();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        let elapsed = std::rc::Rc::new(std::cell::Cell::new(0));
        let read = elapsed.clone();
        with_raw_override(
            move || {
                Ok(RawSample::Linux {
                    sec: 100,
                    nsec: read.get() * 1_000_000,
                })
            },
            || {
                let clock = SequentialReader::bind();
                let d = Deadline::new(&clock, Duration::from_millis(500)).unwrap();
                elapsed.set(200);
                test(&d, tcp, peer, &elapsed);
            },
        );
    }

    fn assert_socket_budget(tcp: &TcpStream, expected_ms: u64) {
        for t in [tcp.read_timeout(), tcp.write_timeout()] {
            let t = t.unwrap().expect("timeout set");
            // Allow a coarse OS timer tick, not the original 500 ms.
            assert!(
                t.abs_diff(Duration::from_millis(expected_ms)) <= Duration::from_millis(16),
                "{t:?}"
            );
        }
    }

    #[test]
    fn deadline_apply_to_sets_socket_timeouts_within_remaining_budget() {
        with_socket_budget(|d, tcp, _, _| {
            d.apply_to(&tcp).unwrap();
            assert_socket_budget(&tcp, 300);
        });
    }

    #[test]
    fn fragmented_transport_rearms_inside_one_read_exact() {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};
        let _exclusive = test_sync::exclusive();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_nodelay(true).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        // Supply a new byte only at each transport read. read_exact must
        // therefore perform at least two reads to complete a pair.
        let mut script = [0, 200, 350, 500].into_iter();
        with_raw_override(
            move || {
                let ms = script.next().unwrap();
                if ms != 0 {
                    peer.write_all(b"x").unwrap();
                }
                Ok(RawSample::Linux {
                    sec: 100,
                    nsec: ms * 1_000_000,
                })
            },
            || {
                let clock = SequentialReader::bind();
                let d = Deadline::new(&clock, Duration::from_millis(500)).unwrap();
                let mut transport = DeadlineTransport::new(tcp, Some(&d));
                let mut pair = [0; 2];
                transport.read_exact(&mut pair).unwrap();
                assert_eq!(&pair, b"xx");
                assert_socket_budget(&transport.tcp, 150);
                let err = transport.read_exact(&mut [0]).unwrap_err();
                assert!(matches!(
                    phase_io_to_ke(err, KeTimeoutPhase::KeRecordIo),
                    KeError::PhaseTimeout(KeTimeoutPhase::KeRecordIo)
                ));
                // The expired read never touched the socket.
                transport.tcp.read_exact(&mut [0]).unwrap();
            },
        );
    }

    #[test]
    fn transport_refreshes_writes_and_stops_at_expiry() {
        with_socket_budget(|d, tcp, mut peer, elapsed| {
            let mut transport = DeadlineTransport::new(tcp, Some(d));
            peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            transport.write_all(b"a").unwrap();
            assert_socket_budget(&transport.tcp, 300);
            elapsed.set(400);
            transport.write_all(b"b").unwrap();
            assert_socket_budget(&transport.tcp, 100);
            elapsed.set(500);
            let err = transport.write_all(b"c").unwrap_err();
            assert!(matches!(
                phase_io_to_ke(err, KeTimeoutPhase::Tls),
                KeError::PhaseTimeout(KeTimeoutPhase::Tls)
            ));
            transport.tcp.shutdown(std::net::Shutdown::Write).unwrap();
            let mut received = Vec::new();
            peer.read_to_end(&mut received).unwrap();
            assert_eq!(received, b"ab");
        });
    }

    #[test]
    fn phase_io_to_ke_maps_verifier_timed_out_to_phase_timeout() {
        let make_err = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                rustls::Error::Other(rustls::OtherError(Arc::new(VerifierTimedOut))),
            )
        };
        assert!(matches!(
            phase_io_to_ke(make_err(), KeTimeoutPhase::Tls),
            KeError::PhaseTimeout(KeTimeoutPhase::Tls)
        ));
        assert!(matches!(
            tls_phase_io_to_ke(make_err(), KeCryptoPolicy::Standard, true),
            KeError::PhaseTimeout(KeTimeoutPhase::Tls)
        ));
        assert!(matches!(
            tls_phase_io_to_ke(make_err(), KeCryptoPolicy::StrictPostQuantum, true),
            KeError::PhaseTimeout(KeTimeoutPhase::Tls)
        ));
    }

    #[test]
    fn transport_updates_verifier_budget_before_and_after_read() {
        use crate::nts::hybrid_verifier::{DEADLINE_EXPIRED_MS, DEADLINE_UNBOUNDED_MS};
        with_socket_budget(|d, tcp, mut peer, elapsed| {
            let budget = Arc::new(DeadlineBudget::unbounded());
            assert_eq!(budget.deadline_boottime_ms(), DEADLINE_UNBOUNDED_MS);
            let mut transport =
                DeadlineTransport::new(tcp, Some(d)).with_verifier_budget(Some(budget.clone()));
            peer.write_all(b"x").unwrap();
            let mut byte = [0u8; 1];
            transport.read_exact(&mut byte).unwrap();
            assert_eq!(&byte, b"x");
            // Anchored at 100 s + 500 ms = 100_500 ms absolute CLOCK_BOOTTIME.
            assert_eq!(budget.deadline_boottime_ms(), 100_500);

            elapsed.set(450);
            peer.write_all(b"y").unwrap();
            transport.read_exact(&mut byte).unwrap();
            assert_eq!(&byte, b"y");
            // Still the same absolute deadline, never a re-anchored duration.
            assert_eq!(budget.deadline_boottime_ms(), 100_500);

            elapsed.set(500);
            let err = transport.read_exact(&mut byte).unwrap_err();
            assert_eq!(budget.deadline_boottime_ms(), DEADLINE_EXPIRED_MS);
            assert!(matches!(
                phase_io_to_ke(err, KeTimeoutPhase::Tls),
                KeError::PhaseTimeout(KeTimeoutPhase::Tls)
            ));
        });
    }

    #[test]
    fn transport_post_read_refresh_detects_expiry_and_clock_fault() {
        use crate::nts::boottime::{test_sync, with_raw_override, ClockFault, RawSample};
        use crate::nts::hybrid_verifier::DEADLINE_EXPIRED_MS;
        let _exclusive = test_sync::exclusive();

        // Case 1: budget expires between `arm()` and `refresh_verifier_budget_after_read()`.
        {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            peer.write_all(b"z").unwrap();
            let mut script = [0i64, 100, 500].into_iter();
            with_raw_override(
                move || {
                    let ms = script.next().unwrap();
                    Ok(RawSample::Linux {
                        sec: 100,
                        nsec: ms * 1_000_000,
                    })
                },
                || {
                    let clock = SequentialReader::bind();
                    let d = Deadline::new(&clock, Duration::from_millis(500)).unwrap();
                    let budget = Arc::new(DeadlineBudget::unbounded());
                    let mut transport = DeadlineTransport::new(tcp, Some(&d))
                        .with_verifier_budget(Some(budget.clone()));
                    let mut byte = [0u8; 1];
                    let err = transport.read(&mut byte).unwrap_err();
                    assert_eq!(budget.deadline_boottime_ms(), DEADLINE_EXPIRED_MS);
                    assert!(matches!(
                        phase_io_to_ke(err, KeTimeoutPhase::Tls),
                        KeError::PhaseTimeout(KeTimeoutPhase::Tls)
                    ));
                },
            );
        }

        // Case 2: strict clock faults during `refresh_verifier_budget_after_read()`.
        {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            peer.write_all(b"q").unwrap();
            let mut script = [
                Ok(RawSample::Linux { sec: 200, nsec: 0 }),
                Ok(RawSample::Linux {
                    sec: 200,
                    nsec: 100_000_000,
                }),
                Err(ClockFault::SyscallFailed { errno: 22 }),
            ]
            .into_iter();
            with_raw_override(
                move || script.next().unwrap(),
                || {
                    let clock = SequentialReader::bind();
                    let expected_gen = clock.generation();
                    let d = Deadline::new(&clock, Duration::from_millis(500)).unwrap();
                    let budget = Arc::new(DeadlineBudget::unbounded());
                    let mut transport =
                        DeadlineTransport::new(tcp, Some(&d)).with_verifier_budget(Some(budget));
                    let mut byte = [0u8; 1];
                    let err = transport.read(&mut byte).unwrap_err();
                    assert!(matches!(
                        phase_io_to_ke(err, KeTimeoutPhase::Tls),
                        KeError::ClockFault {
                            fault: ClockFault::SyscallFailed { errno: 22 },
                            generation,
                        } if generation == expected_gen
                    ));
                },
            );
        }
    }

    /// Run `test` against a `DeadlineTransport` whose strict clock steps back
    /// right after the deadline is anchored, so the first transport operation
    /// fails with a typed `KeError::ClockFault` wrapped in an `io::Error`.
    /// `test` returns the translated error. The helper then asserts that the
    /// translation kept the typed fault and the reader's bound generation
    /// (which the fault has since retired), and that no byte reached the peer.
    fn assert_transport_fault_translation(
        test: impl FnOnce(&mut DeadlineTransport<'_>) -> KeError,
    ) {
        use crate::nts::boottime::{generation, test_sync, with_raw_override, RawSample};
        let _exclusive = test_sync::exclusive();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        let reads = std::cell::Cell::new(0);
        with_raw_override(
            move || {
                reads.set(reads.get() + 1);
                // The first reading anchors the deadline; later ones regress.
                let sec = if reads.get() == 1 { 100 } else { 90 };
                Ok(RawSample::Linux { sec, nsec: 0 })
            },
            || {
                let clock = SequentialReader::bind();
                let bound = clock.generation();
                let d = Deadline::new(&clock, Duration::from_millis(500)).unwrap();
                let mut transport = DeadlineTransport::new(tcp, Some(&d));
                match test(&mut transport) {
                    KeError::ClockFault {
                        fault: ClockFault::Regression { previous, observed },
                        generation: carried,
                    } => {
                        assert_eq!((previous, observed), (100_000_000, 90_000_000));
                        assert_eq!(carried, bound);
                        assert_ne!(generation(), bound, "the fault retired the generation");
                    }
                    other => panic!("clock fault lost its type across the transport: {other:?}"),
                }
                transport.tcp.shutdown(std::net::Shutdown::Write).unwrap();
            },
        );
        let mut received = Vec::new();
        peer.read_to_end(&mut received).unwrap();
        assert!(received.is_empty(), "the fault must precede any socket I/O");
    }

    fn handshaking_connection() -> ClientConnection {
        let build = build_tls_config(KeTrustMode::BundledOnly, None).unwrap();
        let name = rustls::pki_types::ServerName::try_from("example.com").unwrap();
        ClientConnection::new(build.config, name).unwrap()
    }

    /// The `downcast` in `phase_io_to_ke` is what keeps a strict clock fault
    /// typed across rustls's `io::Result` boundary. Without it the fault
    /// would reach callers as a generic `KeError::Io` (a network failure).
    /// Pins it for every `DeadlineTransport` operation, for the TLS and the
    /// record-I/O phase translators, and through a real rustls stream.
    #[test]
    fn transport_clock_fault_stays_typed_with_its_generation() {
        assert_transport_fault_translation(|t| {
            phase_io_to_ke(t.read(&mut [0u8]).unwrap_err(), KeTimeoutPhase::KeRecordIo)
        });
        assert_transport_fault_translation(|t| {
            phase_io_to_ke(t.write(b"x").unwrap_err(), KeTimeoutPhase::Tls)
        });
        assert_transport_fault_translation(|t| {
            phase_io_to_ke(t.flush().unwrap_err(), KeTimeoutPhase::Tls)
        });
        for policy in [KeCryptoPolicy::Standard, KeCryptoPolicy::StrictPostQuantum] {
            assert_transport_fault_translation(|t| {
                let mut conn = handshaking_connection();
                let mut stream = Stream::new(&mut conn, t);
                let e = stream.write_all(b"request").unwrap_err();
                tls_stream_io_to_ke(stream.conn, e, policy)
            });
            assert_transport_fault_translation(|t| {
                let mut conn = handshaking_connection();
                let mut stream = Stream::new(&mut conn, t);
                let e = stream.flush().unwrap_err();
                tls_stream_io_to_ke(stream.conn, e, policy)
            });
        }
        assert_transport_fault_translation(|t| {
            let mut conn = handshaking_connection();
            read_to_end_capped(&mut Stream::new(&mut conn, t)).unwrap_err()
        });
    }

    /// rustls's `Stream::write` discards the error of the transport write it
    /// attempts after buffering application data. A clock fault raised while
    /// the request is being sent is therefore swallowed there, and the
    /// following flush would reach a reader the fault has already retired
    /// and report only the resulting `GenerationChanged`. The transport must
    /// remember the first fault and replay it, so the original is reported.
    /// The handshake is completed on a calm clock first, so the fault lands
    /// during application-data transmission rather than the handshake.
    #[test]
    fn clock_fault_while_sending_the_request_is_replayed_on_the_next_flush() {
        use super::loopback_preferred_aeads::{
            spawn_reject_ke_server, test_ca_der, TEST_VERIFY_TIME_MS,
        };
        use crate::nts::boottime::{generation, test_sync, with_raw_override, RawSample};
        use rustls::pki_types::{ServerName, UnixTime};
        use std::sync::atomic::{AtomicBool, Ordering};

        let _exclusive = test_sync::exclusive();
        let (port, server) = spawn_reject_ke_server();
        let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let build = build_tls_config(
            KeTrustMode::Custom(CustomRootsBytes::new(test_ca_der())),
            Some(VerificationTimePolicy::Exact(UnixTime::since_unix_epoch(
                Duration::from_millis(TEST_VERIFY_TIME_MS as u64),
            ))),
        )
        .unwrap();
        let mut conn = ClientConnection::new(
            build.config,
            ServerName::try_from("127.0.0.1").unwrap().to_owned(),
        )
        .unwrap();
        let regress = std::sync::Arc::new(AtomicBool::new(false));
        let flag = regress.clone();
        with_raw_override(
            move || {
                let sec = if flag.load(Ordering::SeqCst) { 90 } else { 100 };
                Ok(RawSample::Linux { sec, nsec: 0 })
            },
            || {
                let clock = SequentialReader::bind();
                let bound = clock.generation();
                let d = Deadline::new(&clock, Duration::from_secs(5)).unwrap();
                let mut transport = DeadlineTransport::new(tcp, Some(&d));
                let mut stream = Stream::new(&mut conn, &mut transport);
                stream.flush().expect("TLS completes on a calm clock");
                assert!(!stream.conn.is_handshaking());
                regress.store(true, Ordering::SeqCst);
                stream
                    .write_all(b"request")
                    .expect("rustls drops the transport error of its post-buffer write");
                for _ in 0..2 {
                    let err = stream.flush().unwrap_err();
                    match phase_io_to_ke(err, KeTimeoutPhase::Tls) {
                        KeError::ClockFault {
                            fault: ClockFault::Regression { previous, observed },
                            generation: carried,
                        } => {
                            assert_eq!((previous, observed), (100_000_000, 90_000_000));
                            assert_eq!(carried, bound);
                        }
                        other => panic!("the original clock fault was lost: {other:?}"),
                    }
                }
                assert_ne!(generation(), bound, "the fault retired the generation");
            },
        );
        server.join().unwrap();
    }

    /// `close_notify` is sent best effort once the keys exist, but a strict
    /// clock fault raised while arming that write is not an I/O failure: it
    /// must be reported, with the reader's generation, rather than dropped
    /// and surfaced later as an unattributed generation change. An expired
    /// budget is an ordinary I/O failure and stays best effort.
    #[test]
    fn close_notify_reports_a_clock_fault_but_not_an_expired_budget() {
        assert_transport_fault_translation(|t| {
            let mut conn = handshaking_connection();
            send_close_notify_best_effort(&mut conn, t).unwrap_err()
        });
        with_socket_budget(|d, tcp, _, elapsed| {
            let mut transport = DeadlineTransport::new(tcp, Some(d));
            elapsed.set(500);
            let mut conn = handshaking_connection();
            send_close_notify_best_effort(&mut conn, &mut transport).unwrap();
        });
    }

    /// Run `connect_with_deadline_using` with a strict clock scripted by read
    /// index, so the DNS worker's startup is the only thing that costs time:
    /// reads 0 (anchor) and 1 (pre-start check) see the anchor, and every
    /// later read, starting with the post-start check, sees `late_ms`
    /// elapsed of a 5 s budget. `hold_lookup` keeps the lookup unresolved
    /// until the test ends. Returns the outcome, how long the call really
    /// took, and whether anything connected to the resolved address.
    fn dns_startup_case(late_ms: i64, hold_lookup: bool) -> (Result<(), KeError>, Duration, bool) {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};
        let _exclusive = test_sync::exclusive();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let reads = std::cell::Cell::new(0);
        let (result, elapsed) = with_raw_override(
            move || {
                reads.set(reads.get() + 1);
                let ms = if reads.get() > 2 { late_ms } else { 0 };
                Ok(RawSample::Linux {
                    sec: 100 + ms / 1_000,
                    nsec: (ms % 1_000) * 1_000_000,
                })
            },
            || {
                let clock = SequentialReader::bind();
                let d = Deadline::new(&clock, Duration::from_secs(5)).unwrap();
                let started = Instant::now();
                let result = connect_with_deadline_using(
                    "dns-startup.test",
                    addr.port(),
                    Some(&d),
                    4,
                    None,
                    move |_, _| {
                        if hold_lookup {
                            let _ = held.recv_timeout(Duration::from_secs(5));
                        }
                        Ok(vec![addr])
                    },
                );
                (result.map(|_| ()), started.elapsed())
            },
        );
        drop(release);
        (result, elapsed, listener.accept().is_ok())
    }

    /// The deadline is read again after the resolver worker has started and
    /// before the wait, so startup time is charged to the budget. Reusing
    /// the pre-start remainder would wait the full 5 s in the first case and
    /// connect after the budget was spent in the second.
    #[test]
    fn dns_wait_uses_the_budget_left_after_worker_startup() {
        // 100 ms are left once the worker has started: the held lookup must
        // time out after about that long, nowhere near the original 5 s.
        let (result, elapsed, connected) = dns_startup_case(4_900, true);
        assert!(
            matches!(
                result,
                Err(KeError::PhaseTimeout(KeTimeoutPhase::DnsTimeout))
            ),
            "{result:?}"
        );
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        assert!(!connected);
        // Startup used the whole budget: no wait, and no socket setup even
        // though the lookup would have answered at once.
        let (result, _, connected) = dns_startup_case(5_000, false);
        assert!(
            matches!(
                result,
                Err(KeError::PhaseTimeout(KeTimeoutPhase::DnsTimeout))
            ),
            "{result:?}"
        );
        assert!(!connected, "no connection may follow an exhausted budget");
    }

    /// Phase-aware variant of `apply_to`. Translates an expired
    /// budget directly to `KeError::PhaseTimeout(phase)` so the
    /// phase tag survives without round-tripping through
    /// `io::ErrorKind::TimedOut`. Pinning every supported phase here
    /// ensures a future edit that hard-codes a single phase can't
    /// silently regress the attribution.
    #[test]
    fn deadline_apply_to_with_phase_returns_phase_timeout_when_expired() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let clock = SequentialReader::bind();
        for phase in [
            KeTimeoutPhase::DnsSaturation,
            KeTimeoutPhase::DnsTimeout,
            KeTimeoutPhase::Connect,
            KeTimeoutPhase::Tls,
            KeTimeoutPhase::KeRecordIo,
        ] {
            let d = Deadline::new(&clock, Duration::from_micros(1)).expect("strict clock");
            std::thread::sleep(Duration::from_millis(10));
            let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            match d.apply_to_with_phase(&tcp, phase) {
                Err(KeError::PhaseTimeout(got)) => assert_eq!(got, phase),
                other => panic!(
                    "expired apply_to_with_phase({phase:?}) yielded {other:?}; \
                     expected KeError::PhaseTimeout({phase:?})",
                ),
            }
        }
    }

    /// Non-expired companion to the test above: when budget remains,
    /// `apply_to_with_phase` must shrink the socket's read+write
    /// timeouts to a strictly-positive value bounded above by the
    /// configured budget. Same shape as
    /// `deadline_apply_to_sets_socket_timeouts_within_remaining_budget`
    /// but exercising the phase-aware entry point.
    #[test]
    fn deadline_apply_to_with_phase_sets_socket_timeouts_within_remaining() {
        with_socket_budget(|d, tcp, _, _| {
            d.apply_to_with_phase(&tcp, KeTimeoutPhase::Tls).unwrap();
            assert_socket_budget(&tcp, 300);
        });
    }

    /// `check_or_timeout` is the funnel `connect_with_deadline_using`
    /// consults before each blocking step. An expired budget must
    /// short-circuit with the supplied phase tag; a live budget must
    /// hand back the remaining slack so the caller can pass it to
    /// `connect_timeout` / `resolve_with_global` unchanged.
    #[test]
    fn deadline_check_or_timeout_short_circuits_after_expiry() {
        let clock = SequentialReader::bind();
        let d = Deadline::new(&clock, Duration::from_micros(1)).expect("strict clock");
        std::thread::sleep(Duration::from_millis(10));
        match d.check_or_timeout(KeTimeoutPhase::DnsTimeout) {
            Err(KeError::PhaseTimeout(KeTimeoutPhase::DnsTimeout)) => {}
            other => panic!(
                "expired check_or_timeout yielded {other:?}; \
                 expected KeError::PhaseTimeout(DnsTimeout)",
            ),
        }

        let live = Deadline::new(&clock, Duration::from_millis(500)).expect("strict clock");
        let remaining = live
            .check_or_timeout(KeTimeoutPhase::Connect)
            .expect("non-zero remaining");
        assert!(
            remaining > Duration::ZERO && remaining <= Duration::from_millis(500),
            "live check_or_timeout returned {remaining:?}; \
             expected (0, 500ms]",
        );
    }

    /// The deadline reads in the caller's sequence, not one of its
    /// own. The operation reads 100 s, then the handshake anchors its
    /// deadline and the source reports 90 s. On a private reader that
    /// would be a first reading and accepted, and the step backwards
    /// across the session/handshake boundary would go unnoticed; on
    /// the caller's reader it is a regression on the anchoring read.
    #[test]
    fn deadline_anchors_in_the_callers_sequence() {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};
        use std::cell::Cell;
        let _exclusive = test_sync::exclusive();
        let idx = Cell::new(0usize);
        with_raw_override(
            move || {
                let sec = [100i64, 90][idx.get().min(1)];
                idx.set(idx.get() + 1);
                Ok(RawSample::Linux { sec, nsec: 0 })
            },
            || {
                let clock = SequentialReader::bind();
                assert_eq!(clock.read().map(|r| r.micros), Ok(100_000_000));
                match Deadline::new(&clock, Duration::from_secs(5)) {
                    Err(KeError::ClockFault {
                        fault: ClockFault::Regression { previous, observed },
                        ..
                    }) => assert_eq!((previous, observed), (100_000_000, 90_000_000)),
                    other => panic!("expected a regression on the caller's reader, got {other:?}"),
                }
            },
        );
    }
}

mod error_translation {
    use super::*;

    /// Pins the four branches of `dns_error_to_ke`. The bounded-DNS
    /// resolver surfaces distinct refusal shapes and each must route
    /// to a distinct `KeError` so the `From<KeError> for NtsError`
    /// mapping in `api/nts.rs` preserves the difference between pool
    /// saturation, worker-spawn refusal, deadline expiry, and a real
    /// lookup failure.
    ///
    /// Saturation and spawn refusal share `ErrorKind::WouldBlock`
    /// deliberately (see `resolve_with`), so the discriminator is the
    /// `SPAWN_FAILED_PREFIX` message tag — asserted here in both
    /// directions so a prefix drift on either side is caught.
    #[test]
    fn dns_error_to_ke_translates_each_io_kind() {
        match dns_error_to_ke(std::io::Error::from(std::io::ErrorKind::WouldBlock)) {
            KeError::PhaseTimeout(KeTimeoutPhase::DnsSaturation) => {}
            other => panic!("WouldBlock -> {other:?}; expected DnsSaturation"),
        }
        let spawn = std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            format!("{SPAWN_FAILED_PREFIX}host.invalid:4460: EAGAIN"),
        );
        match dns_error_to_ke(spawn) {
            KeError::PhaseTimeout(KeTimeoutPhase::DnsSpawnFailed) => {}
            other => panic!("prefixed WouldBlock -> {other:?}; expected DnsSpawnFailed"),
        }
        match dns_error_to_ke(std::io::Error::from(std::io::ErrorKind::TimedOut)) {
            KeError::PhaseTimeout(KeTimeoutPhase::DnsTimeout) => {}
            other => panic!("TimedOut -> {other:?}; expected DnsTimeout"),
        }
        let raw = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "nxdomain");
        match dns_error_to_ke(raw) {
            KeError::Io(e) => assert!(
                e.to_string().contains("nxdomain"),
                "Io passthrough lost diagnostic: {e}",
            ),
            other => panic!("AddrNotAvailable -> {other:?}; expected KeError::Io"),
        }
    }

    /// Closes the loop between the producer of the spawn-failure
    /// error shape (`nts::dns::resolve_with`) and its consumer
    /// (`dns_error_to_ke`, above).
    ///
    /// `dns_error_to_ke_translates_each_io_kind` feeds a hand-built
    /// `io::Error`, so it pins the mapping but not the claim that the
    /// resolver ever emits that shape. This drives the real
    /// spawn-failure branch through the `resolve_with_spawner` seam and
    /// asserts the whole contract that branch owes: the `WouldBlock`
    /// normalisation (both libc shapes — `EAGAIN`/`WouldBlock` and
    /// `ENOMEM`/`OutOfMemory` — arrive at the mapping layers as
    /// `WouldBlock`), the `SPAWN_FAILED_PREFIX` tag, the counter
    /// accounting, and the resulting `KeTimeoutPhase`.
    ///
    /// Without this, a refactor that dropped or reformatted the prefix
    /// would silently regress the phase to `DnsSaturation` — the exact
    /// defect NTS-126 fixed — with no test failure.
    #[test]
    fn resolve_with_spawn_failure_reaches_dns_spawn_failed_phase() {
        use crate::nts::dns::{resolve_with_spawner, snapshot_of, PoolStats, SPAWN_FAILED_PREFIX};

        static STATS: PoolStats = PoolStats::new();

        for kind in [
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::OutOfMemory,
        ] {
            let before = snapshot_of(&STATS);
            let err = resolve_with_spawner(
                &STATS,
                4,
                "host.invalid",
                4460,
                Duration::from_secs(60),
                |_host, _port| panic!("lookup must not run when the spawn fails"),
                // Takes the boxed worker by value and drops it, exactly
                // as `thread::Builder::spawn` does on failure.
                |_work| Err(std::io::Error::new(kind, "injected spawn refusal")),
            )
            .expect_err("a refused spawn must surface as an error");

            assert_eq!(
                err.kind(),
                std::io::ErrorKind::WouldBlock,
                "{kind:?} must be normalised to WouldBlock; got {:?}",
                err.kind(),
            );
            assert!(
                err.to_string().starts_with(SPAWN_FAILED_PREFIX),
                "spawn-failure error lost its prefix tag: {err}",
            );

            let after = snapshot_of(&STATS);
            assert_eq!(
                after.spawn_failed,
                before.spawn_failed + 1,
                "spawn failure must bump spawn_failed exactly once",
            );
            assert_eq!(
                after.refused, before.refused,
                "the cap was not reached, so refused must stay flat",
            );
            assert_eq!(
                after.recovered, before.recovered,
                "no worker ran, so recovered must stay flat",
            );
            assert_eq!(
                after.in_flight, before.in_flight,
                "the granted slot must be released on the failure path",
            );

            match dns_error_to_ke(err) {
                KeError::PhaseTimeout(KeTimeoutPhase::DnsSpawnFailed) => {}
                other => panic!(
                    "{kind:?} spawn refusal -> {other:?}; expected \
                     PhaseTimeout(DnsSpawnFailed)",
                ),
            }
        }
    }

    /// Companion to `dns_error_to_ke_translates_each_io_kind` for the
    /// per-address connect leg. `TimedOut` is the only deadline
    /// signal `TcpStream::connect_timeout` raises; non-timeout
    /// kinds (`ConnectionRefused`, `NetworkUnreachable`, …) must
    /// reach Dart as `NtsError::Network` with the diagnostic
    /// preserved.
    #[test]
    fn connect_error_to_ke_translates_io_kinds() {
        match connect_error_to_ke(std::io::Error::from(std::io::ErrorKind::TimedOut)) {
            KeError::PhaseTimeout(KeTimeoutPhase::Connect) => {}
            other => panic!("TimedOut -> {other:?}; expected Connect"),
        }
        let raw = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "ECONNREFUSED");
        match connect_error_to_ke(raw) {
            KeError::Io(e) => assert!(
                e.to_string().contains("ECONNREFUSED"),
                "Io passthrough lost diagnostic: {e}",
            ),
            other => panic!("ConnectionRefused -> {other:?}; expected KeError::Io"),
        }
    }

    /// Companion translator for the TLS / record I/O legs. A stalled
    /// rustls Stream surfaces `TimedOut`/`WouldBlock` from the
    /// underlying socket and must inherit the caller-supplied phase
    /// tag (`Tls` or `KeRecordIo`); other kinds stay as
    /// `KeError::Io` so a real I/O error doesn't get mislabelled as
    /// a budget exhaustion.
    #[test]
    fn phase_io_to_ke_translates_each_io_kind() {
        for phase in [KeTimeoutPhase::Tls, KeTimeoutPhase::KeRecordIo] {
            for kind in [std::io::ErrorKind::TimedOut, std::io::ErrorKind::WouldBlock] {
                let io = std::io::Error::from(kind);
                match phase_io_to_ke(io, phase) {
                    KeError::PhaseTimeout(got) => assert_eq!(got, phase),
                    other => panic!(
                        "{kind:?} for {phase:?} -> {other:?}; \
                         expected PhaseTimeout({phase:?})",
                    ),
                }
            }
            let raw = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof");
            match phase_io_to_ke(raw, phase) {
                KeError::Io(e) => assert!(e.to_string().contains("eof")),
                other => panic!("UnexpectedEof for {phase:?} -> {other:?}; expected Io"),
            }
        }
    }

    /// Every `rustls::Error` wrapped by `rustls::Stream` (certificate
    /// rejections, TLS alerts, record decryption / framing violations,
    /// `FailedToGetCurrentTime`) must unwrap into `KeError::Tls` (and
    /// reach Dart as `NtsError::KeProtocol`), while plain socket I/O
    /// failures stay `KeError::Io` (`NtsError::Network`).
    #[test]
    fn phase_io_to_ke_unwraps_rustls_errors_into_ke_error_tls() {
        use rustls::{AlertDescription, CertificateError, Error as TlsError};
        use std::io::ErrorKind;

        let tls_errors: [(&str, TlsError); 10] = [
            (
                "UnknownIssuer",
                TlsError::InvalidCertificate(CertificateError::UnknownIssuer),
            ),
            (
                "Expired",
                TlsError::InvalidCertificate(CertificateError::Expired),
            ),
            (
                "NotValidYet",
                TlsError::InvalidCertificate(CertificateError::NotValidYet),
            ),
            (
                "NotValidForName",
                TlsError::InvalidCertificate(CertificateError::NotValidForName),
            ),
            (
                "Revoked",
                TlsError::InvalidCertificate(CertificateError::Revoked),
            ),
            (
                "HandshakeFailure",
                TlsError::AlertReceived(AlertDescription::HandshakeFailure),
            ),
            (
                "ProtocolVersion",
                TlsError::AlertReceived(AlertDescription::ProtocolVersion),
            ),
            ("DecryptError", TlsError::DecryptError),
            ("NoApplicationProtocol", TlsError::NoApplicationProtocol),
            ("FailedToGetCurrentTime", TlsError::FailedToGetCurrentTime),
        ];

        for phase in [KeTimeoutPhase::Tls, KeTimeoutPhase::KeRecordIo] {
            for (label, tls_err) in &tls_errors {
                let expected = tls_err.to_string();
                let wrapped = std::io::Error::new(ErrorKind::InvalidData, tls_err.clone());
                let ke = phase_io_to_ke(wrapped, phase);
                assert!(
                    matches!(&ke, KeError::Tls(inner) if inner.to_string() == expected),
                    "{phase:?} / {label}: expected KeError::Tls",
                );
                match crate::api::nts::NtsError::from(ke) {
                    crate::api::nts::NtsError::KeProtocol { message, .. } => {
                        assert_eq!(message, format!("TLS: {expected}"));
                    }
                    _ => panic!("{phase:?} / {label}: expected NtsError::KeProtocol"),
                }
            }

            for kind in [
                ErrorKind::UnexpectedEof,
                ErrorKind::ConnectionReset,
                ErrorKind::ConnectionRefused,
                ErrorKind::BrokenPipe,
            ] {
                let raw = std::io::Error::new(kind, "socket failure");
                let ke = phase_io_to_ke(raw, phase);
                assert!(
                    matches!(&ke, KeError::Io(io) if io.kind() == kind),
                    "{phase:?} + {kind:?} -> {ke:?}; expected KeError::Io",
                );
                assert!(
                    matches!(
                        crate::api::nts::NtsError::from(ke),
                        crate::api::nts::NtsError::Network { .. }
                    ),
                    "{phase:?} + {kind:?} must map to NtsError::Network",
                );
            }
        }
    }

    /// Unwraps the `KeError::Io` message or fails the test.
    fn io_message(err: KeError) -> (std::io::ErrorKind, String) {
        match err {
            KeError::Io(e) => (e.kind(), e.to_string()),
            other => panic!("expected KeError::Io, got {other:?}"),
        }
    }

    /// Under `StrictPostQuantum` a server that cannot do ML-KEM / a
    /// 256-bit suite either hangs up after the ClientHello or sends a
    /// `handshake_failure` / `insufficient_security` alert. A bare close
    /// stays `KeError::Io` (same `ErrorKind` -> `NtsError::Network`, with
    /// hedged wording because a transient drop looks identical); an
    /// explicit alert becomes `KeError::StrictPolicyUnsupported`
    /// (`NtsError::KeProtocol`, stated plainly) and keeps the original
    /// alert text.
    #[test]
    fn tls_phase_io_to_ke_labels_strict_pq_refusals() {
        use rustls::{AlertDescription, Error as TlsError};
        use std::io::ErrorKind;

        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
        ] {
            let raw = std::io::Error::new(kind, "peer went away");
            let (got_kind, msg) = io_message(tls_phase_io_to_ke(
                raw,
                KeCryptoPolicy::StrictPostQuantum,
                true,
            ));
            assert_eq!(got_kind, kind, "io kind must be preserved");
            // A bare close is hedged: it is also what a transient drop
            // looks like, so the text must not state it as fact.
            assert!(
                msg.starts_with("server may not ") && msg.contains(STRICT_PQ_MARKER),
                "{kind:?}: expected hedged strict-PQ wording, got {msg:?}",
            );
            assert!(
                msg.contains("closed the connection")
                    && msg.contains("transient network drop")
                    && msg.ends_with("(peer went away)"),
                "{kind:?}: reason or original text missing: {msg:?}",
            );
            assert!(
                !msg.contains("does not appear to"),
                "{kind:?}: a bare close must not read as an explicit refusal: {msg:?}",
            );
        }

        // An alert is an explicit refusal: stated plainly and surfaced as
        // `KeError::StrictPolicyUnsupported` -> `NtsError::KeProtocol`.
        for alert in [
            AlertDescription::HandshakeFailure,
            AlertDescription::InsufficientSecurity,
        ] {
            let raw = std::io::Error::new(ErrorKind::InvalidData, TlsError::AlertReceived(alert));
            let ke = tls_phase_io_to_ke(raw, KeCryptoPolicy::StrictPostQuantum, true);
            let msg = match &ke {
                KeError::StrictPolicyUnsupported(m) => m.clone(),
                other => panic!("{alert:?}: expected StrictPolicyUnsupported, got {other:?}"),
            };
            assert!(
                msg.starts_with("server does not appear to ")
                    && msg.contains(STRICT_PQ_MARKER)
                    && msg.contains("rejected the TLS handshake")
                    && msg.contains("received fatal alert"),
                "{alert:?}: unexpected message {msg:?}",
            );
            assert!(
                !msg.contains("transient"),
                "{alert:?}: an alert is not a transient drop: {msg:?}",
            );
            match crate::api::nts::NtsError::from(ke) {
                crate::api::nts::NtsError::KeProtocol { message, .. } => {
                    assert_eq!(message, msg);
                }
                other => panic!("{alert:?}: expected NtsError::KeProtocol, got {other:?}"),
            }
        }
    }

    /// `write_all` / `flush` also carry the NTS-KE request once rustls has
    /// finished the TLS handshake. A reset or alert there happens after
    /// the ML-KEM group and 256-bit suite were accepted, so it must not be
    /// reported as the server not supporting the strict policy; it keeps
    /// its own variant and original text.
    #[test]
    fn tls_phase_io_to_ke_keeps_strict_failures_after_handshake_completes() {
        use rustls::{AlertDescription, Error as TlsError};
        use std::io::ErrorKind;

        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
        ] {
            let raw = std::io::Error::new(kind, "peer went away");
            let (got_kind, msg) = io_message(tls_phase_io_to_ke(
                raw,
                KeCryptoPolicy::StrictPostQuantum,
                false,
            ));
            assert_eq!(got_kind, kind);
            assert_eq!(msg, "peer went away", "{kind:?} after handshake");
        }

        let alert = std::io::Error::new(
            ErrorKind::InvalidData,
            TlsError::AlertReceived(AlertDescription::HandshakeFailure),
        );
        match tls_phase_io_to_ke(alert, KeCryptoPolicy::StrictPostQuantum, false) {
            KeError::Tls(TlsError::AlertReceived(AlertDescription::HandshakeFailure)) => {}
            other => panic!("alert after handshake must stay KeError::Tls, got {other:?}"),
        }
    }

    /// Under `StrictPostQuantum`, a server that passes the ML-KEM handshake
    /// but refuses every 256-bit NTS AEAD (empty AEAD record) or picks a
    /// 128-bit one is re-labelled with the policy named, keeps the original
    /// text, and still surfaces as `NtsError::KeProtocol`.
    #[test]
    fn strict_pq_aead_refusal_labels_empty_and_128bit_selection() {
        let cases = [
            (
                KeError::AeadNegotiationRefused,
                "offers none of the 256-bit NTS AEAD",
                "empty AEAD Algorithm record",
            ),
            (
                KeError::UnsupportedAead(aead::AES_SIV_CMAC_256),
                "chose a 128-bit NTS AEAD",
                "unsupported AEAD ID 15",
            ),
            (
                KeError::UnsupportedAead(aead::AES_128_GCM_SIV),
                "chose a 128-bit NTS AEAD",
                "unsupported AEAD ID 30",
            ),
        ];
        for (error, reason, original) in cases {
            let label = format!("{error:?}");
            let out = strict_pq_aead_refusal(error, KeCryptoPolicy::StrictPostQuantum);
            let msg = match &out {
                KeError::StrictPolicyUnsupported(m) => m.clone(),
                other => panic!("{label}: expected StrictPolicyUnsupported, got {other:?}"),
            };
            assert!(
                msg.starts_with("server does not appear to ") && msg.contains(STRICT_PQ_MARKER),
                "{label}: {msg:?}",
            );
            assert!(
                msg.contains(reason) && msg.contains("succeeded with ML-KEM"),
                "{label}: reason missing: {msg:?}",
            );
            assert!(
                msg.contains(original),
                "{label}: original text lost: {msg:?}"
            );
            match crate::api::nts::NtsError::from(out) {
                crate::api::nts::NtsError::KeProtocol { message, .. } => {
                    assert!(message.contains(STRICT_PQ_MARKER), "{message}");
                }
                other => panic!("{label}: expected NtsError::KeProtocol, got {other:?}"),
            }
        }
    }

    /// The substring callers are told to match on, pinned as a literal. The
    /// other tests compare against `STRICT_PQ_MARKER`, so editing that constant
    /// would leave them passing while breaking what the README, the CLI guide
    /// and the CHANGELOG promise. This one fails if the words change.
    #[test]
    fn strict_pq_messages_contain_the_documented_substring() {
        const DOCUMENTED: &str = "support the strict post-quantum policy";
        assert_eq!(STRICT_PQ_MARKER, DOCUMENTED);

        let cause = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof");
        for refusal in [StrictPqRefusal::Alert, StrictPqRefusal::Closed] {
            let msg = strict_pq_refusal_message(refusal, &cause);
            assert!(msg.contains(DOCUMENTED), "{refusal:?}: {msg}");
        }
        for error in [
            KeError::AeadNegotiationRefused,
            KeError::UnsupportedAead(aead::AES_SIV_CMAC_256),
        ] {
            let out = strict_pq_aead_refusal(error, KeCryptoPolicy::StrictPostQuantum);
            assert!(out.to_string().contains(DOCUMENTED), "{out:?}");
        }
    }

    /// The whole message for a server that rejects the strict ClientHello with
    /// a `handshake_failure` alert, compared to the text in
    /// `testdata/strict_pq_alert_refusal.txt`. The example app's mock bridge
    /// (`example/lib/src/mock_api.dart`) imitates this message, and its Dart
    /// test compares against the same file, so a change to the wording here
    /// fails this test, and once the file is updated fails the mock's until
    /// the mock follows. The other tests check fragments, which would let the
    /// mock go stale unnoticed.
    #[test]
    fn strict_pq_alert_refusal_matches_the_text_the_example_mock_uses() {
        let alert = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure),
        );
        let ke = tls_phase_io_to_ke(alert, KeCryptoPolicy::StrictPostQuantum, true);
        let expected = include_str!("testdata/strict_pq_alert_refusal.txt").trim_end();
        match crate::api::nts::NtsError::from(ke) {
            crate::api::nts::NtsError::KeProtocol { message, .. } => {
                assert_eq!(message, expected);
            }
            other => panic!("expected NtsError::KeProtocol, got {other:?}"),
        }
    }

    /// The AEAD re-labelling is narrow: the standard policy, an AEAD ID we
    /// cannot place, and unrelated errors all pass through untouched.
    #[test]
    fn strict_pq_aead_refusal_leaves_other_errors_alone() {
        // Standard policy: the same refusal keeps its plain text.
        for error in [
            KeError::AeadNegotiationRefused,
            KeError::UnsupportedAead(aead::AES_SIV_CMAC_256),
        ] {
            let before = error.to_string();
            let out = strict_pq_aead_refusal(error, KeCryptoPolicy::Standard);
            assert_eq!(out.to_string(), before);
            assert!(!out.to_string().contains(STRICT_PQ_MARKER));
        }
        // Strict policy: an unknown ID, a 256-bit ID the server was not
        // offered, and unrelated failures are not blamed on the policy.
        for error in [
            KeError::UnsupportedAead(999),
            KeError::UnsupportedAead(aead::AES_SIV_CMAC_512),
            KeError::MissingAead,
            KeError::NoCookies,
        ] {
            let before = error.to_string();
            let out = strict_pq_aead_refusal(error, KeCryptoPolicy::StrictPostQuantum);
            assert_eq!(out.to_string(), before, "must be unchanged");
            assert!(!matches!(out, KeError::StrictPolicyUnsupported(_)));
        }
    }

    /// The re-labelling is deliberately narrow: other policies, timeouts
    /// and failures that are not a refusal of the policy must keep their
    /// existing shape. In particular a certificate failure still has to
    /// reach `is_unknown_issuer_error` unchanged, or the trust-fallback
    /// retry would stop firing.
    #[test]
    fn tls_phase_io_to_ke_leaves_other_failures_alone() {
        use rustls::{AlertDescription, CertificateError, Error as TlsError};
        use std::io::ErrorKind;

        // Standard policy: same EOF and alert, no policy wording.
        let eof = std::io::Error::new(ErrorKind::UnexpectedEof, "eof");
        let (_, msg) = io_message(tls_phase_io_to_ke(eof, KeCryptoPolicy::Standard, true));
        assert_eq!(msg, "eof");
        let alert = std::io::Error::new(
            ErrorKind::InvalidData,
            TlsError::AlertReceived(AlertDescription::HandshakeFailure),
        );
        match tls_phase_io_to_ke(alert, KeCryptoPolicy::Standard, true) {
            KeError::Tls(TlsError::AlertReceived(AlertDescription::HandshakeFailure)) => {}
            other => panic!("Standard alert must stay KeError::Tls, got {other:?}"),
        }

        // Strict policy: timeouts keep their phase tag.
        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            match tls_phase_io_to_ke(
                std::io::Error::from(kind),
                KeCryptoPolicy::StrictPostQuantum,
                true,
            ) {
                KeError::PhaseTimeout(KeTimeoutPhase::Tls) => {}
                other => panic!("{kind:?} -> {other:?}; expected PhaseTimeout(Tls)"),
            }
        }

        // Strict policy: failures that are not a refusal stay verbatim.
        let refused = std::io::Error::new(ErrorKind::ConnectionRefused, "ECONNREFUSED");
        let (_, msg) = io_message(tls_phase_io_to_ke(
            refused,
            KeCryptoPolicy::StrictPostQuantum,
            true,
        ));
        assert_eq!(msg, "ECONNREFUSED");
        // `protocol_version` is named in the docs as an alert that keeps its
        // own message, so it is pinned here beside an unrelated one.
        for description in [
            AlertDescription::BadCertificate,
            AlertDescription::ProtocolVersion,
        ] {
            let unrelated_alert =
                std::io::Error::new(ErrorKind::InvalidData, TlsError::AlertReceived(description));
            match tls_phase_io_to_ke(unrelated_alert, KeCryptoPolicy::StrictPostQuantum, true) {
                KeError::Tls(TlsError::AlertReceived(got)) if got == description => {}
                other => panic!("{description:?}: expected KeError::Tls, got {other:?}"),
            }
        }
        let unknown_issuer = std::io::Error::new(
            ErrorKind::InvalidData,
            TlsError::InvalidCertificate(CertificateError::UnknownIssuer),
        );
        let ke = tls_phase_io_to_ke(unknown_issuer, KeCryptoPolicy::StrictPostQuantum, true);
        assert!(
            matches!(
                ke,
                KeError::Tls(TlsError::InvalidCertificate(
                    CertificateError::UnknownIssuer
                ))
            ),
            "UnknownIssuer must unwrap to KeError::Tls, got {ke:?}",
        );
        assert!(
            ke.is_unknown_issuer_error(),
            "UnknownIssuer must still be detectable, got {ke:?}",
        );
    }

    /// `Display for KeError` is the string the public API surfaces
    /// when a non-timeout shape escapes via `KeProtocol(format!("{e}"))`.
    /// The `PhaseTimeout` arm must include the phase tag verbatim
    /// so a log line still distinguishes "budget elapsed during
    /// connect" from "budget elapsed during TLS handshake".
    #[test]
    fn ke_error_display_renders_phase_timeout_with_phase_tag() {
        for phase in [
            KeTimeoutPhase::DnsSaturation,
            KeTimeoutPhase::DnsTimeout,
            KeTimeoutPhase::Connect,
            KeTimeoutPhase::Tls,
            KeTimeoutPhase::KeRecordIo,
        ] {
            let rendered = format!("{}", KeError::PhaseTimeout(phase));
            let tag = format!("{phase:?}");
            assert!(
                rendered.contains(&tag),
                "Display for PhaseTimeout({phase:?}) was {rendered:?}; \
                 expected to contain {tag:?}",
            );
        }
    }

    /// `Display for KeError::TrustBackendUnavailable` must render as
    /// `"trust backend unavailable: {m}"` with no `(PlatformOnly mode)`
    /// prefix. The variant is shared between platform-verifier failures
    /// and custom-roots failures, so the prefix was inaccurate for the
    /// latter; `PlatformOnly`-specific context is now embedded inside
    /// the inner message by the two call sites in
    /// `build_tls_config_inner`. Pins the user-facing diagnostic
    /// contract for nts-o88.
    #[test]
    fn ke_error_display_trust_backend_unavailable_omits_platform_only_prefix() {
        let rendered = format!(
            "{}",
            KeError::TrustBackendUnavailable("inner message".to_string()),
        );
        assert_eq!(rendered, "trust backend unavailable: inner message");
        assert!(
            !rendered.contains("(PlatformOnly mode)"),
            "Display must not embed the legacy `(PlatformOnly mode)` \
             prefix; got {rendered:?}",
        );

        let with_tag = format!(
            "{}",
            KeError::TrustBackendUnavailable("PlatformOnly mode: boom".to_string()),
        );
        assert_eq!(
            with_tag,
            "trust backend unavailable: PlatformOnly mode: boom",
        );
    }

    /// `platform_only_unavailable` must embed the `"PlatformOnly mode: "`
    /// tag inside the inner message so the variant's `Display` surfaces it
    /// verbatim. Calling the helper directly gives the `PlatformOnly` error
    /// path a unit-testable entry point that does not require triggering a
    /// real platform-verifier failure on CI.
    #[test]
    fn platform_only_unavailable_embeds_tag_and_inner_error() {
        let err = platform_only_unavailable("synthetic verifier error");
        let rendered = format!("{err}");
        assert!(
            rendered.contains("PlatformOnly mode:"),
            "expected `PlatformOnly mode:` tag in rendered error; got {rendered:?}",
        );
        assert!(
            rendered.contains("synthetic verifier error"),
            "expected inner error text in rendered error; got {rendered:?}",
        );
        // Confirm the variant identity is correct.
        assert!(
            matches!(err, KeError::TrustBackendUnavailable(_)),
            "expected TrustBackendUnavailable variant; got {err:?}",
        );
    }
}

mod live_integration {
    use super::*;

    /// Live integration probe against Cloudflare's public NTS-KE endpoint.
    ///
    /// Gated behind `--ignored` so the standard CI run never depends on the
    /// public network. Run manually with:
    ///   cargo test -p nts_rust nts::ke::tests::live_integration::ke_live_cloudflare \
    ///     -- --ignored --nocapture
    #[test]
    #[ignore = "requires outbound TCP/4460 to time.cloudflare.com"]
    fn ke_live_cloudflare() {
        let clock = SequentialReader::bind();
        let deadline = clock
            .instant()
            .and_then(|now| now.checked_add(Duration::from_secs(10)))
            .expect("strict reading for the handshake deadline");
        let req = KeRequest {
            host: "time.cloudflare.com".to_owned(),
            port: 4460,
            aead_algorithms: vec![aead::AES_SIV_CMAC_256],
            deadline: Some(deadline),
            dns_concurrency_cap: crate::nts::dns::DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS,
            trust_mode: KeTrustMode::PlatformWithFallback,
            crypto_policy: KeCryptoPolicy::Standard,
            verification_time_override: None,
            retain_peer_chain: false,
            phase_reporter: None,
        };
        let outcome = perform_handshake(&req, &clock).expect("handshake");
        assert_eq!(outcome.aead_id, aead::AES_SIV_CMAC_256);
        assert_eq!(outcome.c2s_key.len(), 32);
        assert_eq!(outcome.s2c_key.len(), 32);
        assert_ne!(outcome.c2s_key, outcome.s2c_key);
        assert!(
            outcome.cookies.len() >= 8,
            "expected ≥8 cookies, got {}",
            outcome.cookies.len()
        );
        assert!(outcome.ntpv4_port > 0);
    }
}

mod streaming_read {
    use super::*;

    /// Pins the streaming-budget invariant: the per-handshake read
    /// accumulator cap [`NTS_KE_READ_BUDGET`] must satisfy RFC 8915 §4's
    /// 65,536-octet (`64 KiB`) floor and match the codec ceiling
    /// [`crate::nts::records::MAX_MESSAGE_BYTES`], so every valid message up
    /// to 64 KiB passes both layers while oversized streams are rejected
    /// mid-read in [`read_to_end_capped`] before
    /// [`super::records::parse_message`] runs.
    #[test]
    fn nts_ke_read_budget_meets_rfc8915_and_matches_codec_ceiling() {
        let codec_ceiling = crate::nts::records::MAX_MESSAGE_BYTES;
        assert_eq!(
            NTS_KE_READ_BUDGET, 65_536,
            "streaming budget must meet the RFC 8915 §4 65,536-octet floor",
        );
        assert_eq!(
            NTS_KE_READ_BUDGET, codec_ceiling,
            "streaming budget {NTS_KE_READ_BUDGET} must match codec ceiling {codec_ceiling}",
        );
    }

    /// Pins the cap-decision helper [`next_chunk_within_budget`]: an
    /// exact-fit append (the boundary case where the next read takes
    /// the accumulator to exactly `cap`) must succeed; a one-byte
    /// overshoot must trip [`KeError::ResponseTooLarge`] with the
    /// would-be post-append length surfaced as `received` so an
    /// operator inspecting the diagnostic can tell how far over the
    /// budget the offending read pushed the accumulator. The boundary
    /// is asserted explicitly because off-by-one errors in cap checks
    /// (`>` vs `>=`) are the canonical way these guards drift on
    /// edits, and the codec layer's analogous cap is `>` not `>=`.
    #[test]
    fn next_chunk_within_budget_accepts_exact_fit_and_rejects_overshoot() {
        next_chunk_within_budget(0, NTS_KE_READ_BUDGET, NTS_KE_READ_BUDGET)
            .expect("exact-fit (n == cap on empty buffer) must be accepted");
        next_chunk_within_budget(NTS_KE_READ_BUDGET - 1, 1, NTS_KE_READ_BUDGET)
            .expect("exact-fit (buf_len + n == cap) must be accepted");
        match next_chunk_within_budget(NTS_KE_READ_BUDGET, 1, NTS_KE_READ_BUDGET) {
            Err(KeError::ResponseTooLarge { received, cap }) => {
                assert_eq!(cap, NTS_KE_READ_BUDGET);
                assert_eq!(received, NTS_KE_READ_BUDGET + 1);
            }
            other => panic!("one-byte overshoot must yield ResponseTooLarge; got {other:?}",),
        }
    }

    /// Pins the cap-trip behaviour the bd-tracker entry calls out: a
    /// server (real or faux) that streams more than [`NTS_KE_READ_BUDGET`]
    /// bytes per handshake must be rejected mid-stream, before the
    /// accumulator grows past the budget, with the overshoot length
    /// surfaced in the diagnostic. Drives the cap-decision helper
    /// over a 100 KB body in 4 KiB chunks (matching the chunk size in
    /// [`read_to_end_capped`]) so the assertion exercises the same
    /// stride pattern the streaming loop uses, and pins both the
    /// trip-point (the chunk that crosses the budget) and the early-
    /// return semantics (no further chunks consumed once the cap is
    /// tripped).
    #[test]
    fn next_chunk_within_budget_trips_mid_stream_for_oversized_body() {
        const BODY_SIZE: usize = 100_000;
        const CHUNK_SIZE: usize = 4096;
        let mut received = 0usize;
        let mut tripped_at: Option<(usize, usize)> = None;
        for _ in 0..(BODY_SIZE.div_ceil(CHUNK_SIZE)) {
            let n = CHUNK_SIZE.min(BODY_SIZE - received);
            match next_chunk_within_budget(received, n, NTS_KE_READ_BUDGET) {
                Ok(()) => received += n,
                Err(KeError::ResponseTooLarge {
                    received: r,
                    cap: c,
                }) => {
                    tripped_at = Some((r, c));
                    break;
                }
                Err(other) => {
                    panic!("expected ResponseTooLarge or Ok, got {other:?} after {received} bytes",)
                }
            }
        }
        let (overshoot, cap) = tripped_at
            .expect("100 KB body must trip the 64 KiB streaming budget before the loop exits");
        assert_eq!(cap, NTS_KE_READ_BUDGET);
        assert!(
            overshoot > NTS_KE_READ_BUDGET,
            "overshoot {overshoot} must exceed cap {cap}",
        );
        assert!(
            received <= NTS_KE_READ_BUDGET,
            "accumulator {received} must not have grown past cap {cap} before the trip",
        );
    }

    struct ScriptedReader {
        steps: std::collections::VecDeque<std::io::Result<Vec<u8>>>,
        reads: usize,
        panic_when_empty: bool,
    }

    impl ScriptedReader {
        fn new(steps: Vec<std::io::Result<Vec<u8>>>, panic_when_empty: bool) -> Self {
            Self {
                steps: steps.into(),
                reads: 0,
                panic_when_empty,
            }
        }
    }

    impl Read for ScriptedReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            let Some(step) = self.steps.pop_front() else {
                assert!(
                    !self.panic_when_empty,
                    "read_ke_message_capped attempted read #{} after End of Message",
                    self.reads,
                );
                return Ok(0);
            };
            let bytes = step?;
            assert!(
                bytes.len() <= buf.len(),
                "scripted chunk {} exceeds read buffer {}",
                bytes.len(),
                buf.len(),
            );
            buf[..bytes.len()].copy_from_slice(&bytes);
            Ok(bytes.len())
        }
    }

    /// RFC 8915 §4 / §4.1.1 + `nts-lge4.7` / `nts-lge4.8`:
    /// `read_ke_message_capped` must stop as soon as the real `EndOfMessage`
    /// record completes (never issuing another read), must not be fooled by
    /// `0x8000_0000` bytes inside a `NewCookie` body even when fragmented
    /// byte-by-byte, and must return a `Zeroizing<Vec<u8>>` pre-allocated at
    /// `NTS_KE_READ_BUDGET`.
    #[test]
    fn read_ke_message_capped_stops_at_eom_ignoring_embedded_eom_bytes_and_zeroizes() {
        fn assert_zeroizing_vec(_: &Zeroizing<Vec<u8>>) {}

        let cookie_with_eom_bytes =
            vec![0xAA, 0x80, 0x00, 0x00, 0x00, 0xBB, 0x00, 0x00, 0x00, 0x00];
        let wire = serialize_message(&[
            Record::new(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            Record::new(
                true,
                RecordKind::AeadAlgorithm(vec![aead::AES_SIV_CMAC_256]),
            ),
            Record::new(
                false,
                RecordKind::NewCookie(Zeroizing::new(cookie_with_eom_bytes.clone())),
            ),
            Record::new(true, RecordKind::EndOfMessage),
        ]);
        // Fragment across 1-byte reads so record headers and embedded EOM
        // patterns span multiple `read` calls; panic if any read occurs after
        // the final byte of the real End of Message.
        let steps: Vec<std::io::Result<Vec<u8>>> = wire.iter().map(|&b| Ok(vec![b])).collect();
        let mut reader = ScriptedReader::new(steps, true);

        let buf = read_ke_message_capped(&mut reader, NTS_KE_READ_BUDGET)
            .expect("must return immediately at End of Message");
        assert_zeroizing_vec(&buf);
        assert!(
            buf.capacity() >= NTS_KE_READ_BUDGET,
            "buffer must be pre-allocated at cap {} (got {})",
            NTS_KE_READ_BUDGET,
            buf.capacity(),
        );
        assert_eq!(&*buf, &wire);
        assert_eq!(reader.reads, wire.len());

        let records = parse_message(&buf).expect("complete wire message must parse");
        assert!(records.iter().any(|r| matches!(
            &r.kind,
            RecordKind::NewCookie(c) if c.as_slice() == cookie_with_eom_bytes.as_slice()
        )));
    }

    /// `nts-lge4.7`: trailing bytes arriving after `EndOfMessage` in the same
    /// read remain in the returned buffer so `parse_message` rejects them.
    #[test]
    fn read_ke_message_capped_preserves_trailing_bytes_after_eom_in_same_read() {
        let mut wire = serialize_message(&[
            Record::new(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            Record::new(true, RecordKind::EndOfMessage),
        ]);
        wire.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let mut reader = ScriptedReader::new(vec![Ok(wire)], true);

        let buf = read_ke_message_capped(&mut reader, NTS_KE_READ_BUDGET)
            .expect("framing reader returns on EOM");
        assert_eq!(reader.reads, 1);
        match parse_message(&buf) {
            Err(CodecError::BodyLengthMismatch {
                actual: 4,
                expected: 0,
            }) => {}
            other => panic!("expected trailing-bytes BodyLengthMismatch, got {other:?}"),
        }
    }

    /// `nts-lge4.7`: a non-empty `EndOfMessage` record stops reading once its
    /// declared body arrives so `parse_message` rejects it immediately instead
    /// of waiting for EOF.
    #[test]
    fn read_ke_message_capped_returns_promptly_on_non_empty_eom() {
        let mut wire = serialize_message(&[
            Record::new(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            Record::new(true, RecordKind::EndOfMessage),
        ]);
        // Replace the valid empty EndOfMessage with a critical EndOfMessage
        // (type 0) carrying a 2-byte body.
        wire.truncate(wire.len() - 4);
        wire.extend_from_slice(&[0x80, 0x00, 0x00, 0x02, 0xCA, 0xFE]);
        let mut reader = ScriptedReader::new(vec![Ok(wire)], true);

        let buf = read_ke_message_capped(&mut reader, NTS_KE_READ_BUDGET)
            .expect("framing reader returns once non-empty EOM record finishes");
        assert_eq!(reader.reads, 1);
        assert!(matches!(
            parse_message(&buf),
            Err(CodecError::NonEmptyEndOfMessage)
        ));
    }

    /// `nts-lge4.7` / `nts-lge4.8`: retries `Interrupted`, enforces `cap`
    /// before extending, accepts an exact-cap message ending in EOM, and
    /// surfaces clean-EOF truncation and abrupt `UnexpectedEof` failures.
    #[test]
    fn read_ke_message_capped_handles_interrupted_cap_and_truncation() {
        // Interrupted retry + exact-cap fit ending in EOM.
        let exact_wire = serialize_message(&[
            Record::new(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            Record::new(true, RecordKind::EndOfMessage),
        ]);
        let exact_cap = exact_wire.len();
        let mut exact_reader = ScriptedReader::new(
            vec![
                Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "EINTR",
                )),
                Ok(exact_wire.clone()),
            ],
            true,
        );
        let exact_buf = read_ke_message_capped(&mut exact_reader, exact_cap)
            .expect("exact-cap message with EINTR must succeed");
        assert_eq!(&*exact_buf, &exact_wire);
        assert_eq!(exact_buf.capacity(), exact_cap);

        // One-byte overshoot trips ResponseTooLarge before appending.
        let mut overshoot_reader = ScriptedReader::new(
            vec![
                Ok(exact_wire[..exact_cap - 1].to_vec()),
                Ok(vec![0x00, 0x00]),
            ],
            false,
        );
        match read_ke_message_capped(&mut overshoot_reader, exact_cap) {
            Err(KeError::ResponseTooLarge { received, cap }) => {
                assert_eq!(cap, exact_cap);
                assert_eq!(received, exact_cap + 1);
            }
            other => panic!("expected ResponseTooLarge, got {other:?}"),
        }

        // Clean EOF before EndOfMessage yields MissingTerminator at parse_message.
        let truncated = exact_wire[..exact_wire.len() - 4].to_vec();
        let mut eof_reader = ScriptedReader::new(vec![Ok(truncated.clone())], false);
        let eof_buf = read_ke_message_capped(&mut eof_reader, NTS_KE_READ_BUDGET)
            .expect("clean EOF returns partial buffer for codec classification");
        assert!(matches!(
            parse_message(&eof_buf),
            Err(CodecError::MissingTerminator)
        ));

        // Abrupt UnexpectedEof mid-message fails with KeError::Io.
        let mut abrupt_reader = ScriptedReader::new(
            vec![
                Ok(truncated),
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "peer closed without close_notify",
                )),
            ],
            false,
        );
        assert!(matches!(
            read_ke_message_capped(&mut abrupt_reader, NTS_KE_READ_BUDGET),
            Err(KeError::Io(_))
        ));
    }

    /// RFC 8915 §4 (`nts-lge4.10` / `NTS-264`): a valid NTS-KE response of
    /// exactly 65,536 octets (above the previous 16 KiB cap) must be accepted
    /// by `read_ke_message_capped` without reallocating, parse via
    /// `parse_message`, and pass `validate_response`; a 65,537-octet stream
    /// must trip `KeError::ResponseTooLarge` mid-stream.
    #[test]
    fn read_ke_message_capped_accepts_64k_response_and_rejects_64k_plus_one() {
        // NextProtocol (6 B) + AeadAlgorithm (6 B) + NewCookie (20 B) +
        // Unknown non-critical padding (4 + 65_496 B) + EndOfMessage (4 B)
        // = 65_536 bytes.
        let wire = serialize_message(&[
            Record::new(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            Record::new(
                true,
                RecordKind::AeadAlgorithm(vec![aead::AES_SIV_CMAC_256]),
            ),
            Record::new(false, RecordKind::NewCookie(Zeroizing::new(vec![0xAA; 16]))),
            Record::new(
                false,
                RecordKind::Unknown {
                    record_type: 0x1234,
                    body: vec![0x55; 65_496],
                },
            ),
            Record::new(true, RecordKind::EndOfMessage),
        ]);
        assert_eq!(wire.len(), NTS_KE_READ_BUDGET);

        let steps: Vec<std::io::Result<Vec<u8>>> =
            wire.chunks(4096).map(|c| Ok(c.to_vec())).collect();
        let mut reader = ScriptedReader::new(steps, true);
        let buf = read_ke_message_capped(&mut reader, NTS_KE_READ_BUDGET)
            .expect("65,536-byte RFC 8915 §4 response must be accepted");
        assert_eq!(buf.len(), NTS_KE_READ_BUDGET);
        assert!(
            buf.capacity() >= NTS_KE_READ_BUDGET,
            "buffer must be pre-allocated to at least cap {} (got {})",
            NTS_KE_READ_BUDGET,
            buf.capacity(),
        );
        let records = parse_message(&buf).expect("65,536-byte response must parse");
        let outcome = validate_response("ke.example", &[aead::AES_SIV_CMAC_256], &records)
            .expect("65,536-byte response must validate");
        assert_eq!(outcome.cookies.len(), 1);

        // One byte over the 64 KiB cap fails mid-stream before parsing.
        // Start with a non-EOM record header (type 0x1234, body_len 0xFFFF)
        // so `advance_ke_framing` stays open past 64 KiB instead of
        // terminating on zero-filled EOM bytes.
        let mut first_chunk = vec![0x55; 4096];
        first_chunk[..4].copy_from_slice(&[0x12, 0x34, 0xFF, 0xFF]);
        let over_steps: Vec<std::io::Result<Vec<u8>>> = std::iter::once(Ok(first_chunk))
            .chain((1..(NTS_KE_READ_BUDGET / 4096)).map(|_| Ok(vec![0x55; 4096])))
            .chain(std::iter::once(Ok(vec![0x55])))
            .collect();
        let mut over_reader = ScriptedReader::new(over_steps, false);
        match read_ke_message_capped(&mut over_reader, NTS_KE_READ_BUDGET) {
            Err(KeError::ResponseTooLarge { received, cap }) => {
                assert_eq!(cap, NTS_KE_READ_BUDGET);
                assert_eq!(received, NTS_KE_READ_BUDGET + 1);
            }
            other => panic!("expected ResponseTooLarge at 65,537 bytes, got {other:?}"),
        }
    }
}

mod alpn_verification {
    use super::*;

    /// Pins the post-handshake ALPN check (RFC 8915 §4): when the
    /// server selects the `ntske/1` protocol identifier we advertised
    /// in `alpn_protocols`, [`check_negotiated_alpn`] must accept.
    /// Mirrors `next_chunk_within_budget`'s testing strategy: factor
    /// the decision out of the I/O-bound caller so a unit test can
    /// exercise the guard without standing up a TLS handshake.
    #[test]
    fn check_negotiated_alpn_accepts_ntske_one() {
        check_negotiated_alpn(Some(b"ntske/1")).expect("`ntske/1` selection must be accepted");
    }

    /// `rustls` raises `Error::NoApplicationProtocol` during the
    /// handshake when the server respects ALPN but has no protocol in
    /// common with our offer; this test pins the *other* shape — a
    /// server that completes the TLS handshake without advertising any
    /// ALPN extension at all. `check_negotiated_alpn(None)` must trip
    /// [`KeError::AlpnMismatch`] with `negotiated: None` so the
    /// diagnostic distinguishes "no ALPN at all" from "wrong ALPN".
    #[test]
    fn check_negotiated_alpn_rejects_missing_extension() {
        match check_negotiated_alpn(None) {
            Err(KeError::AlpnMismatch { negotiated: None }) => {}
            other => panic!("expected AlpnMismatch {{ negotiated: None }}, got {other:?}",),
        }
    }

    /// Pins the wrong-protocol shape: a server that completes the TLS
    /// handshake having selected an ALPN value other than `ntske/1`
    /// (e.g. `h2`, because the server treated our `[ntske/1]` offer
    /// as advisory and negotiated its own preferred protocol).
    /// `check_negotiated_alpn(Some(other))` must trip
    /// [`KeError::AlpnMismatch`] and surface the actual server
    /// selection in `negotiated` so an operator can attribute the
    /// failure without parsing free-form strings.
    #[test]
    fn check_negotiated_alpn_rejects_wrong_protocol() {
        match check_negotiated_alpn(Some(b"h2")) {
            Err(KeError::AlpnMismatch {
                negotiated: Some(bytes),
            }) => assert_eq!(
                bytes, b"h2",
                "negotiated payload must carry the server's actual selection verbatim",
            ),
            other => {
                panic!("expected AlpnMismatch {{ negotiated: Some(b\"h2\") }}, got {other:?}",)
            }
        }
    }

    /// Boundary case: empty ALPN payload. A misbehaving server could
    /// in principle complete the handshake having selected an empty
    /// byte string; the check must still reject (since the empty
    /// string is not `ntske/1`) and the diagnostic must carry the
    /// empty payload verbatim rather than collapsing onto the `None`
    /// arm — the two are different on-the-wire shapes (no extension
    /// vs extension carrying a zero-length protocol) and we want the
    /// surfaced error to preserve that distinction.
    #[test]
    fn check_negotiated_alpn_rejects_empty_payload_distinctly_from_missing() {
        match check_negotiated_alpn(Some(b"")) {
            Err(KeError::AlpnMismatch {
                negotiated: Some(bytes),
            }) => assert!(
                bytes.is_empty(),
                "empty-payload selection must survive as `Some(empty)`, not collapse to None",
            ),
            other => panic!("expected AlpnMismatch {{ negotiated: Some(empty) }}, got {other:?}",),
        }
    }
}

mod ke_outcome {
    use super::*;

    /// Compile-time pin that [`KeOutcome::c2s_key`] and
    /// [`KeOutcome::s2c_key`] are wrapped in [`zeroize::Zeroizing`].
    /// The wrapper's `Drop` impl wipes the underlying `Vec<u8>`
    /// allocation when the outcome is dropped, so the raw exporter
    /// material does not linger in freed heap pages until the next
    /// allocator overwrite.
    ///
    /// The function-signature trick (`assert_zeroizing_vec` accepts
    /// only `&Zeroizing<Vec<u8>>`) makes the test fail at compile
    /// time if either field is reverted to a bare `Vec<u8>`. The
    /// runtime construction is just enough to produce a value whose
    /// references can be passed to the assertion helper; nothing
    /// downstream of the field types is being asserted.
    #[test]
    fn ke_outcome_exporter_keys_are_zeroizing_wrapped() {
        fn assert_zeroizing_vec(_: &Zeroizing<Vec<u8>>) {}
        let outcome = KeOutcome {
            ntpv4_host: String::new(),
            ntpv4_port: 0,
            ntpv4_server_record: false,
            ke_peer: None,
            aead_id: 0,
            c2s_key: Zeroizing::new(vec![0u8; 1]),
            s2c_key: Zeroizing::new(vec![0u8; 1]),
            cookies: Vec::new(),
            warnings: Vec::new(),
            phase_timings: KePhaseTimings {
                dns_micros: 0,
                connect_micros: 0,
                tls_handshake_micros: 0,
                ke_record_io_micros: 0,
            },
            trust_backend: KeTrustBackend::Platform,
            tls_key_exchange_group: None,
            tls_cipher_suite: None,
            fallback_due_to_uninit_android_jni: false,
            peer_chain: None,
        };
        assert_zeroizing_vec(&outcome.c2s_key);
        assert_zeroizing_vec(&outcome.s2c_key);
    }

    /// Pins the manual `Debug` redaction on [`KeOutcome`]: every
    /// field carrying authentication material (`c2s_key`, `s2c_key`,
    /// `cookies`) must not appear in the rendered output, even
    /// though `Zeroizing<Vec<u8>>` derives `Debug` from the inner
    /// `Vec<u8>` and `Vec<Vec<u8>>` (the cookies field) would
    /// otherwise emit them verbatim. A regression that reverted to
    /// `#[derive(Debug)]` on `KeOutcome` would re-expose live key
    /// material *and* live cookies in any `{:?}` formatting site
    /// (assertion-failure messages, panic payloads, accidental log
    /// lines).
    ///
    /// The assertion shape has five legs:
    ///
    /// 1. The redaction marker `<redacted` appears exactly three
    ///    times — once per redacted field. Asserting the count
    ///    (rather than `>= 1`) catches a regression that drops the
    ///    redaction on one field while leaving it on the others.
    /// 2. The literal `0x55` / `0x77` / `0x99` byte patterns used
    ///    in the test fixture do not appear as hex tokens in the
    ///    rendered output. The fixtures use single-byte-value-
    ///    repeated buffers so the assertion can scan for `0x55` /
    ///    `0x77` / `0x99` (the form `{:?}` on `Vec<u8>` emits) and
    ///    not collide with hex digits that happen to appear inside
    ///    decimal field values like `aead_id: 15`.
    /// 3. The cookie *count* still appears (`3 cookies`), proving
    ///    the redacted form preserves the diagnostic length without
    ///    leaking the bytes themselves.
    /// 4. The non-secret host field still appears verbatim,
    ///    proving the manual impl didn't over-redact.
    /// 5. Retaining a certificate changes only the `peer_chain` boolean.
    #[test]
    fn ke_outcome_debug_redacts_exporter_keys_and_cookies() {
        let mut outcome = KeOutcome {
            ntpv4_host: "ntp.example.test".to_owned(),
            ntpv4_port: 4123,
            ntpv4_server_record: true,
            ke_peer: Some(SocketAddr::from(([203, 0, 113, 7], 4460))),
            aead_id: 15,
            c2s_key: Zeroizing::new(vec![0x55u8; 32]),
            s2c_key: Zeroizing::new(vec![0x77u8; 32]),
            cookies: vec![Zeroizing::new(vec![0x99u8; 64]); 3],
            warnings: Vec::new(),
            phase_timings: KePhaseTimings {
                dns_micros: 0,
                connect_micros: 0,
                tls_handshake_micros: 0,
                ke_record_io_micros: 0,
            },
            trust_backend: KeTrustBackend::Platform,
            tls_key_exchange_group: Some(0x11ec),
            tls_cipher_suite: Some(0x1302),
            fallback_due_to_uninit_android_jni: false,
            peer_chain: None,
        };
        let rendered = format!("{outcome:?}");
        assert_eq!(
            rendered.matches("<redacted").count(),
            3,
            "expected 3 redacted markers (c2s_key, s2c_key, cookies), got: {rendered}",
        );
        for hex_token in ["0x55", "0x77", "0x99"] {
            assert!(
                !rendered.contains(hex_token),
                "byte token {hex_token:?} from test fixture leaked into Debug output: {rendered}",
            );
        }
        assert!(
            rendered.contains("3 cookies"),
            "redacted cookies field must surface the count for diagnostics: {rendered}",
        );
        assert!(
            rendered.contains("ntp.example.test"),
            "non-secret host field must remain visible: {rendered}",
        );
        assert!(
            rendered.contains("203.0.113.7:4460"),
            "non-secret KE peer address must remain visible: {rendered}",
        );
        assert!(
            rendered.contains("tls_key_exchange_group: Some(4588)"),
            "non-secret TLS key-exchange group must remain visible: {rendered}",
        );
        assert!(
            rendered.contains("tls_cipher_suite: Some(4866)"),
            "non-secret TLS cipher suite must remain visible: {rendered}",
        );
        assert!(
            rendered.contains("fallback_due_to_uninit_android_jni: false"),
            "non-secret uninit-JNI provenance flag must remain visible: {rendered}",
        );
        assert!(rendered.contains("peer_chain: false"));
        let leaf = CertificateDer::from(loopback_preferred_aeads::test_leaf_der());
        outcome.peer_chain = Some(Arc::from([leaf]));
        assert_eq!(
            format!("{outcome:?}"),
            rendered.replace("peer_chain: false", "peer_chain: true"),
            "Debug must report only the presence of the peer chain",
        );
        let fallback_outcome = KeOutcome {
            fallback_due_to_uninit_android_jni: true,
            ..outcome
        };
        assert!(
            format!("{fallback_outcome:?}").contains("fallback_due_to_uninit_android_jni: true"),
            "fallback provenance flag must reflect true in Debug output",
        );
    }
}

mod ke_outcome_partial {
    use super::*;

    /// Pins the manual `Debug` redaction on [`KeOutcomePartial`].
    /// Although the type is `pub(crate)` so its surface is
    /// internal, any `{:?}` site reached during a refactor (panic
    /// backtrace, `dbg!`, internal error formatting in a future
    /// `From<KeError>` chain) would leak the cookies a
    /// `#[derive(Debug)]` would emit verbatim. The cookies in this
    /// partial outcome are the same RFC 8915 §6 authentication
    /// material the post-handshake [`KeOutcome`] holds, so the
    /// redaction discipline matches: see the sibling
    /// `ke_outcome_debug_redacts_exporter_keys_and_cookies` test
    /// for the `KeOutcome` mirror.
    ///
    /// The runtime constructor stays inside the `ke` module so the
    /// `pub(crate)` `KeOutcomePartial` (and its private fields) are
    /// reachable from this test file. The sentinel cookie payload
    /// `0xBB` is chosen so the hex token `0xbb` that
    /// `Vec<u8>::Debug` would emit on a regression cannot collide
    /// with any decimal field rendering, making the negative
    /// assertion unambiguous.
    #[test]
    fn ke_outcome_partial_debug_redacts_cookies() {
        let partial = KeOutcomePartial {
            ntpv4_host: "ntp.example.test".to_owned(),
            ntpv4_port: 4123,
            ntpv4_server_record: true,
            aead_id: 15,
            cookies: vec![Zeroizing::new(vec![0xBBu8; 64]); 3],
            warnings: Vec::new(),
        };
        let rendered = format!("{partial:?}");
        assert_eq!(
            rendered.matches("<redacted").count(),
            1,
            "expected exactly one redacted marker (cookies): {rendered}",
        );
        assert!(
            !rendered.contains("0xbb"),
            "cookie byte token leaked into Debug output: {rendered}",
        );
        assert!(
            rendered.contains("3 cookies"),
            "redacted cookies field must surface the count for diagnostics: {rendered}",
        );
        assert!(
            rendered.contains("ntp.example.test"),
            "non-secret host field must remain visible: {rendered}",
        );
    }

    /// `PhaseReporter` round-trips the live-leader milestones a waiter
    /// reads on timeout (NTS-43). The default is the DNS milestone, the
    /// three explicit boundaries map 1:1, and `DnsSaturation` /
    /// `DnsTimeout` both fold onto DNS (neither is a distinct lingering
    /// state — see the type-level docs).
    #[test]
    fn phase_reporter_roundtrips_leader_milestones() {
        // A fresh reporter (and its `Default`) report DNS: a leader that
        // has not crossed its first boundary, or is stuck in resolution,
        // is attributed `DnsTimeout` by a waiter.
        assert_eq!(PhaseReporter::new().current(), KeTimeoutPhase::DnsTimeout);
        assert_eq!(
            PhaseReporter::default().current(),
            KeTimeoutPhase::DnsTimeout,
        );

        let reporter = PhaseReporter::new();
        reporter.enter(KeTimeoutPhase::Connect);
        assert_eq!(reporter.current(), KeTimeoutPhase::Connect);
        reporter.enter(KeTimeoutPhase::Tls);
        assert_eq!(reporter.current(), KeTimeoutPhase::Tls);
        reporter.enter(KeTimeoutPhase::KeRecordIo);
        assert_eq!(reporter.current(), KeTimeoutPhase::KeRecordIo);

        // Both DNS-flavoured inputs fold onto the DNS milestone.
        reporter.enter(KeTimeoutPhase::DnsSaturation);
        assert_eq!(reporter.current(), KeTimeoutPhase::DnsTimeout);
        reporter.enter(KeTimeoutPhase::Tls);
        reporter.enter(KeTimeoutPhase::DnsTimeout);
        assert_eq!(reporter.current(), KeTimeoutPhase::DnsTimeout);

        // A clone shares the same cell — the mechanism a leader uses to
        // publish to a waiter holding another handle.
        let clone = reporter.clone();
        reporter.enter(KeTimeoutPhase::Tls);
        assert_eq!(clone.current(), KeTimeoutPhase::Tls);
    }
}

pub(crate) mod loopback_preferred_aeads {
    use super::*;
    use crate::nts::aead::{
        AeadKey, IdentityAead, KEY_LEN_GCM_SIV_256, KEY_LEN_SIV_512, NONCE_LEN_GCM_SIV,
        RECOMMENDED_NONCE_LEN,
    };
    use crate::nts::ntp::{
        build_client_request, ext_type, parse_authenticator_body, parse_extensions,
        parse_server_response, ClientRequest, EXT_HEADER_LEN, HEADER_LEN,
    };
    use crate::nts::records::{serialize_message, Record, RecordKind, NEXT_PROTO_NTPV4};
    use crate::nts::test_helpers::{craft_response, CLIENT_TX, UID};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
    use rustls::version::TLS13;
    use rustls::{ServerConfig, ServerConnection};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;

    // Test-only Ed25519 CA + leaf certificate for IP:127.0.0.1 (valid
    // 2026-12-05 through 2027-12-05). Pinned to `TEST_VERIFY_TIME_SECS`
    // (2027-01-15T08:00:00Z) via `verification_time_override` so the test
    // remains deterministic forever and never depends on wall-clock time.
    const TEST_VERIFY_TIME_SECS: u64 = 1_800_000_000;
    pub(crate) const TEST_VERIFY_TIME_MS: i64 = 1_800_000_000_000;
    const TEST_CA_DER_HEX: &str = "\
        308201323081e5a003020102021452e59f9b42e644a6baa8a0fa909694333dc0\
        39e6300506032b657030163114301206035504030c0b6e74732d746573742d63\
        61301e170d3236313230353131323035375a170d323731323035313132303537\
        5a30163114301206035504030c0b6e74732d746573742d6361302a300506032b\
        65700321005c6a9dd388e45a713719e621a4ddd2d6fcfc8d3537380a72413e14\
        b24bba42faa345304330120603551d130101ff040830060101ff020100300e06\
        03551d0f0101ff040403020204301d0603551d0e04160414f18ff265aab19a34\
        00fd42cc6eeb8a36269e7c76300506032b657003410031e9c18f2c12c04f9840\
        bb8830763776f7d5b24a0c14e0663ff132f2cc55bd04690143a0d21d1f0347c3\
        e0d3394c85577eb7e382f29df21084db1f3115b6d801";
    const TEST_LEAF_DER_HEX: &str = "\
        308201313081e4a0030201020214121a0a5e9944e1491c293740a6ae2cf9d8f5\
        cd09300506032b657030163114301206035504030c0b6e74732d746573742d63\
        61301e170d3236313230353131323035375a170d323731323035313132303537\
        5a30143112301006035504030c093132372e302e302e31302a300506032b6570\
        0321008ebf030ffb902d6d0e855637b5a076ef71317d26c96e734a12e8e64b9e\
        55a389a3463044300c0603551d130101ff04023000300e0603551d0f0101ff04\
        040302078030130603551d25040c300a06082b06010505070301300f0603551d\
        110408300687047f000001300506032b657003410036046ff902ffe367ae36a3\
        e41ed44467fd21050da8fd487818ccc6ccae07f89b3d97eebe7b345e590d71e5\
        e6dcf8647b9c1a1b0727d05c5074a72a80a226bd03";
    const TEST_LEAF_KEY_DER_HEX: &str = "\
        302e020100300506032b6570042204204a9e01eec50e872016871e8e5f916f26\
        7bd8054b4a3d960ac631206d974f3f49";

    // Test-only ML-DSA-44 CA + leaf certificate for IP:127.0.0.1 (valid
    // 2026-12-05 through 2027-12-05, covering `TEST_VERIFY_TIME_SECS`).
    const TEST_MLDSA44_CA_DER: &[u8] = include_bytes!("testdata/mldsa44_ca.der");
    const TEST_MLDSA44_LEAF_DER: &[u8] = include_bytes!("testdata/mldsa44_leaf.der");
    const TEST_MLDSA44_LEAF_KEY_DER: &[u8] = include_bytes!("testdata/mldsa44_leaf_key.der");

    fn decode_hex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    pub(crate) fn test_ca_der() -> Vec<u8> {
        decode_hex(TEST_CA_DER_HEX)
    }

    pub(crate) fn test_leaf_der() -> Vec<u8> {
        decode_hex(TEST_LEAF_DER_HEX)
    }

    pub(crate) fn test_leaf_key_der() -> Vec<u8> {
        decode_hex(TEST_LEAF_KEY_DER_HEX)
    }

    pub(crate) fn test_mldsa44_ca_der() -> Vec<u8> {
        TEST_MLDSA44_CA_DER.to_vec()
    }

    /// Spawns a single-accept TLS 1.3 loopback server presenting the Ed25519
    /// test leaf that tolerates client-side certificate rejection without
    /// panicking on the server read.
    pub(crate) fn spawn_reject_ke_server() -> (u16, std::thread::JoinHandle<()>) {
        let mut server_cfg = ServerConfig::builder_with_provider(nts_crypto_provider())
            .with_protocol_versions(&[&TLS13])
            .expect("TLS 1.3 server config")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(test_leaf_der())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(test_leaf_key_der())),
            )
            .expect("test cert and key load");
        server_cfg.alpn_protocols = vec![ALPN_NTSKE.to_vec()];
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let handle = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("accept client");
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let mut conn = ServerConnection::new(Arc::new(server_cfg)).expect("server conn");
            let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf);
        });
        (port, handle)
    }

    pub(crate) struct ServerHandshakeResult {
        pub(crate) c2s: Zeroizing<Vec<u8>>,
        pub(crate) s2c: Zeroizing<Vec<u8>>,
        pub(crate) tls_key_exchange_group: Option<u16>,
        pub(crate) tls_cipher_suite: Option<u16>,
    }

    pub(crate) struct TestKeServerConfig {
        pub(crate) provider: Arc<rustls::crypto::CryptoProvider>,
        pub(crate) leaf_der_bytes: Vec<u8>,
        pub(crate) leaf_key_bytes: Vec<u8>,
        pub(crate) expected_offered_aeads: &'static [u16],
        pub(crate) selected_aead_id: u16,
        pub(crate) expected_key_len: usize,
        pub(crate) server_cookie: Vec<u8>,
        pub(crate) ntp_port: Option<u16>,
    }

    fn spawn_ke_server(
        selected_aead_id: u16,
        expected_key_len: usize,
        server_cookie: Vec<u8>,
    ) -> (u16, std::thread::JoinHandle<ServerHandshakeResult>) {
        spawn_ke_server_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            selected_aead_id,
            expected_key_len,
            server_cookie,
        )
    }

    fn spawn_ke_server_with_provider(
        provider: Arc<rustls::crypto::CryptoProvider>,
        selected_aead_id: u16,
        expected_key_len: usize,
        server_cookie: Vec<u8>,
    ) -> (u16, std::thread::JoinHandle<ServerHandshakeResult>) {
        spawn_ke_server_with_cert_and_provider(
            provider,
            decode_hex(TEST_LEAF_DER_HEX),
            decode_hex(TEST_LEAF_KEY_DER_HEX),
            selected_aead_id,
            expected_key_len,
            server_cookie,
        )
    }

    fn spawn_ke_server_with_cert_and_provider(
        provider: Arc<rustls::crypto::CryptoProvider>,
        leaf_der_bytes: Vec<u8>,
        leaf_key_bytes: Vec<u8>,
        selected_aead_id: u16,
        expected_key_len: usize,
        server_cookie: Vec<u8>,
    ) -> (u16, std::thread::JoinHandle<ServerHandshakeResult>) {
        spawn_ke_server_full(
            provider,
            leaf_der_bytes,
            leaf_key_bytes,
            OFFERED_AEAD_IDS,
            selected_aead_id,
            expected_key_len,
            server_cookie,
        )
    }

    fn spawn_ke_server_full(
        provider: Arc<rustls::crypto::CryptoProvider>,
        leaf_der_bytes: Vec<u8>,
        leaf_key_bytes: Vec<u8>,
        expected_offered_aeads: &'static [u16],
        selected_aead_id: u16,
        expected_key_len: usize,
        server_cookie: Vec<u8>,
    ) -> (u16, std::thread::JoinHandle<ServerHandshakeResult>) {
        spawn_ke_server_with_config(TestKeServerConfig {
            provider,
            leaf_der_bytes,
            leaf_key_bytes,
            expected_offered_aeads,
            selected_aead_id,
            expected_key_len,
            server_cookie,
            ntp_port: None,
        })
    }

    fn build_test_ke_reply(
        selected_aead_id: u16,
        server_cookie: Vec<u8>,
        ntp_port: Option<u16>,
    ) -> Vec<u8> {
        let mut records = vec![
            Record::new(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            Record::new(true, RecordKind::AeadAlgorithm(vec![selected_aead_id])),
            Record::new(false, RecordKind::NewCookie(Zeroizing::new(server_cookie))),
        ];
        if let Some(port) = ntp_port {
            records.push(Record::new(false, RecordKind::Port(port)));
        }
        records.push(Record::new(true, RecordKind::EndOfMessage));
        serialize_message(&records)
    }

    pub(crate) fn spawn_ke_server_with_config(
        cfg: TestKeServerConfig,
    ) -> (u16, std::thread::JoinHandle<ServerHandshakeResult>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        (port, spawn_ke_server_on(listener, cfg))
    }

    /// Serve one real KE on a caller-owned endpoint so successive checkouts
    /// can use the same host and port without rebinding or sleeping.
    pub(crate) fn spawn_ke_server_on(
        listener: TcpListener,
        cfg: TestKeServerConfig,
    ) -> std::thread::JoinHandle<ServerHandshakeResult> {
        let leaf_der = CertificateDer::from(cfg.leaf_der_bytes);
        let leaf_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cfg.leaf_key_bytes));

        let mut server_cfg = ServerConfig::builder_with_provider(cfg.provider)
            .with_protocol_versions(&[&TLS13])
            .expect("TLS 1.3 server config")
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der], leaf_key)
            .expect("test cert and key load");
        server_cfg.alpn_protocols = vec![ALPN_NTSKE.to_vec()];
        let server_cfg = Arc::new(server_cfg);

        std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("accept client");
            tcp.set_read_timeout(Some(Duration::from_secs(5)))
                .expect("server read timeout");
            tcp.set_write_timeout(Some(Duration::from_secs(5)))
                .expect("server write timeout");
            let mut conn = ServerConnection::new(server_cfg).expect("server conn");
            let mut stream = rustls::Stream::new(&mut conn, &mut tcp);

            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 256];
            let client_records = loop {
                let n = stream.read(&mut chunk).expect("read client KE request");
                assert!(n > 0, "client closed before sending full KE request");
                req_buf.extend_from_slice(&chunk[..n]);
                if let Ok(records) = crate::nts::records::parse_message(&req_buf) {
                    break records;
                }
            };

            let offered = client_records
                .iter()
                .find_map(|r| match &r.kind {
                    RecordKind::AeadAlgorithm(ids) => Some(ids.as_slice()),
                    _ => None,
                })
                .expect("client must send AeadAlgorithm record");
            assert_eq!(offered, cfg.expected_offered_aeads);

            let reply = build_test_ke_reply(cfg.selected_aead_id, cfg.server_cookie, cfg.ntp_port);
            stream.write_all(&reply).expect("write server KE reply");
            stream.flush().expect("flush server KE reply");

            let c2s_ctx = exporter_context(cfg.selected_aead_id, false);
            let s2c_ctx = exporter_context(cfg.selected_aead_id, true);
            let server_c2s = Zeroizing::new(
                stream
                    .conn
                    .export_keying_material(
                        vec![0u8; cfg.expected_key_len],
                        EXPORTER_LABEL,
                        Some(&c2s_ctx),
                    )
                    .expect("server export C2S key"),
            );
            let server_s2c = Zeroizing::new(
                stream
                    .conn
                    .export_keying_material(
                        vec![0u8; cfg.expected_key_len],
                        EXPORTER_LABEL,
                        Some(&s2c_ctx),
                    )
                    .expect("server export S2C key"),
            );

            let tls_key_exchange_group = stream
                .conn
                .negotiated_key_exchange_group()
                .map(|kx| u16::from(kx.name()));
            let tls_cipher_suite = stream
                .conn
                .negotiated_cipher_suite()
                .map(|cs| u16::from(cs.suite()));

            stream.conn.send_close_notify();
            let _ = stream.flush();
            ServerHandshakeResult {
                c2s: server_c2s,
                s2c: server_s2c,
                tls_key_exchange_group,
                tls_cipher_suite,
            }
        })
    }

    /// Builds a loopback [`KeRequest`] pinned to `127.0.0.1:port` with a
    /// custom CA root and deterministic verification timestamp
    /// (`TEST_VERIFY_TIME_SECS`).
    ///
    /// Uses `deadline: None` so the loopback connect bypasses the
    /// process-wide 4-slot DNS pool (`GLOBAL_POOL_STATS`) and cannot
    /// flake under parallel `cargo test` load; the server thread enforces
    /// 5 s socket timeouts to bound any failure.
    fn make_loopback_ke_request(port: u16, ca_der: Vec<u8>) -> KeRequest {
        KeRequest {
            host: "127.0.0.1".to_owned(),
            port,
            aead_algorithms: OFFERED_AEAD_IDS.to_vec(),
            deadline: None,
            dns_concurrency_cap: crate::nts::dns::DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS,
            trust_mode: KeTrustMode::Custom(CustomRootsBytes::new(ca_der)),
            crypto_policy: KeCryptoPolicy::Standard,
            verification_time_override: Some(VerificationTimePolicy::Exact(
                UnixTime::since_unix_epoch(Duration::from_secs(TEST_VERIFY_TIME_SECS)),
            )),
            retain_peer_chain: false,
            phase_reporter: None,
        }
    }

    pub(crate) fn loopback_floor_verifier(
        policy: KeCryptoPolicy,
        now: std::time::SystemTime,
    ) -> BundledFloorVerifier {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(test_ca_der())).unwrap();
        BundledFloorVerifier {
            verifier: WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                policy.crypto_provider(),
            )
            .build()
            .unwrap(),
            clock: PreEpochSafeTimeProvider::with_fixed_system_time(true, now),
        }
    }

    // Only the test roots and the wall clock differ from the bundled path.
    pub(crate) fn loopback_floor_handshake(
        req: &KeRequest,
        clock: &SequentialReader,
    ) -> Result<KeOutcome, KeFailure> {
        perform_handshake_with_tls_builder(req, clock, |mode, cp, policy| {
            assert_eq!(mode, KeTrustMode::BundledOnly);
            let tp = PreEpochSafeTimeProvider::with_fixed_system_time(true, std::time::UNIX_EPOCH);
            let cfg = build_with_custom_roots_and_time_provider(
                &test_ca_der(),
                cp,
                policy,
                Arc::new(tp),
            )?;
            Ok(TlsConfigBuild {
                config: Arc::new(cfg),
                initial_backend: KeTrustBackend::WebpkiRoots,
                fallback_due_to_uninit_android_jni: false,
                #[cfg(target_os = "android")]
                hybrid: None,
            })
        })
    }

    #[test]
    fn floor_revalidation_retains_only_complete_bounded_opt_in_chains() {
        let mut req = make_loopback_ke_request(4460, test_ca_der());
        let chain = [CertificateDer::from(test_leaf_der())];
        let original = req.verification_time_override;
        req.verification_time_override = Some(VerificationTimePolicy::AtLeast(
            UnixTime::since_unix_epoch(Duration::from_secs(TEST_VERIFY_TIME_SECS)),
        ));
        req.retain_peer_chain = true;
        for mode in [
            req.trust_mode.clone(),
            KeTrustMode::PlatformWithFallback,
            KeTrustMode::PlatformOnly,
        ] {
            req.trust_mode = mode;
            assert!(retain_chain(&req, &chain).is_none());
        }
        req.trust_mode = KeTrustMode::BundledOnly;
        req.retain_peer_chain = false;
        assert!(retain_chain(&req, &chain).is_none());
        req.retain_peer_chain = true;
        assert_eq!(retain_chain(&req, &chain).unwrap().as_ref(), &chain);
        let limit = vec![CertificateDer::from(vec![0; 8192]); 8];
        assert_eq!(retain_chain(&req, &limit).unwrap().as_ref(), &limit);
        assert!(retain_chain(&req, &[]).is_none());
        assert!(retain_chain(&req, &vec![chain[0].clone(); 9]).is_none());
        assert!(retain_chain(
            &req,
            &[CertificateDer::from(vec![0; 65536]), chain[0].clone()]
        )
        .is_none());
        for non_floor in [None, original] {
            req.verification_time_override = non_floor;
            assert!(retain_chain(&req, &chain).is_none());
        }
    }

    #[test]
    fn floor_revalidation_uses_live_expiry_floor_name_and_bundled_roots() {
        let chain: PeerChain = Arc::from([CertificateDer::from(test_leaf_der())]);
        let valid = UnixTime::since_unix_epoch(Duration::from_secs(TEST_VERIFY_TIME_SECS));
        let expired = UnixTime::since_unix_epoch(Duration::from_secs(1_830_297_600));
        let verifier_at = |time| loopback_floor_verifier(KeCryptoPolicy::Standard, time);
        let rolled_back = verifier_at(std::time::UNIX_EPOCH - Duration::from_secs(1));
        assert!(rolled_back.accepts(&chain, "127.0.0.1", valid));
        let too_early = UnixTime::since_unix_epoch(Duration::from_secs(1_700_000_000));
        assert!(!rolled_back.accepts(&chain, "127.0.0.1", too_early));
        assert!(!rolled_back.accepts(&chain, "127.0.0.2", valid));
        assert!(!rolled_back.accepts(&chain, "invalid name", valid));
        assert!(!rolled_back.accepts(&chain, "127.0.0.1", expired));
        let late = verifier_at(std::time::UNIX_EPOCH + Duration::from_secs(expired.as_secs()));
        assert!(!late.accepts(&chain, "127.0.0.1", valid));
        let mut public = BundledFloorVerifier::new(KeCryptoPolicy::Standard).unwrap();
        public.clock = rolled_back.clock;
        assert!(!public.accepts(&chain, "127.0.0.1", valid));
    }

    /// Runs a real loopback TLS 1.3 NTS-KE handshake through
    /// [`perform_handshake`] against a local peer that selects
    /// `selected_aead_id` from [`OFFERED_AEAD_IDS`], derives both
    /// directional keys via RFC 8915 §5.1 TLS keying material export on
    /// both peers, and verifies an authenticated NTPv4 request and
    /// response using the exported keys.
    fn assert_loopback_ke_and_ntp_exchange(
        selected_aead_id: u16,
        expected_key_len: usize,
        expected_nonce_len: usize,
    ) {
        let ca_der = decode_hex(TEST_CA_DER_HEX);
        let initial_cookie = vec![0xC1u8; 64];
        let (port, server_thread) =
            spawn_ke_server(selected_aead_id, expected_key_len, initial_cookie.clone());

        let clock = SequentialReader::bind();
        let req = make_loopback_ke_request(port, ca_der);

        let outcome = perform_handshake(&req, &clock).expect("loopback KE handshake");
        let ServerHandshakeResult {
            c2s: server_c2s_raw,
            s2c: server_s2c_raw,
            tls_key_exchange_group: server_tls_kx,
            tls_cipher_suite: server_tls_cipher,
        } = server_thread.join().expect("server thread");

        assert_eq!(outcome.aead_id, selected_aead_id);
        assert_eq!(
            outcome.tls_key_exchange_group,
            Some(u16::from(rustls::NamedGroup::X25519MLKEM768)),
            "default aws-lc-rs + prefer-post-quantum peers must negotiate X25519MLKEM768",
        );
        assert_eq!(
            outcome.tls_key_exchange_group, server_tls_kx,
            "client and server must agree on negotiated TLS key-exchange group",
        );
        assert!(
            outcome.tls_cipher_suite.is_some(),
            "TLS 1.3 handshake must report a negotiated cipher suite",
        );
        assert_eq!(
            outcome.tls_cipher_suite, server_tls_cipher,
            "client and server must agree on negotiated TLS cipher suite",
        );
        assert_eq!(outcome.c2s_key.len(), expected_key_len);
        assert_eq!(outcome.s2c_key.len(), expected_key_len);
        assert!(
            outcome.c2s_key.as_slice() == server_c2s_raw.as_slice(),
            "client and server exported C2S keys must match",
        );
        assert!(
            outcome.s2c_key.as_slice() == server_s2c_raw.as_slice(),
            "client and server exported S2C keys must match",
        );
        assert!(
            outcome.c2s_key.as_slice() != outcome.s2c_key.as_slice(),
            "exported C2S and S2C keys must be distinct",
        );
        assert_eq!(outcome.cookies.len(), 1);
        assert!(
            outcome.cookies[0].as_slice() == initial_cookie.as_slice(),
            "received cookie must match server-issued cookie",
        );

        let client_c2s = AeadKey::from_keying_material(outcome.aead_id, &outcome.c2s_key)
            .expect("client C2S key");
        let client_s2c = AeadKey::from_keying_material(outcome.aead_id, &outcome.s2c_key)
            .expect("client S2C key");
        let server_c2s = AeadKey::from_keying_material(selected_aead_id, &server_c2s_raw)
            .expect("server C2S key");
        let server_s2c = AeadKey::from_keying_material(selected_aead_id, &server_s2c_raw)
            .expect("server S2C key");
        assert_eq!(client_c2s.algorithm_id(), selected_aead_id);
        assert_eq!(client_c2s.nonce_len(), expected_nonce_len);

        let ntp_req = ClientRequest {
            unique_id: UID.to_vec(),
            cookie: Zeroizing::new(outcome.cookies[0].to_vec()),
            placeholder_count: 1,
            nonce: IdentityAead::new(expected_nonce_len).nonce(),
            transmit_timestamp: CLIENT_TX,
        };
        let req_wire = build_client_request(&ntp_req, &client_c2s).expect("build NTP request");

        // Server verifies the client's request authenticator using its exported C2S key.
        let exts = parse_extensions(&req_wire[HEADER_LEN..]).expect("parse request extensions");
        let auth_ext = exts.last().expect("authenticator extension");
        assert_eq!(auth_ext.field_type, ext_type::NTS_AUTHENTICATOR);
        let auth_offset = req_wire.len() - (EXT_HEADER_LEN + auth_ext.body.len());
        let parsed_auth = parse_authenticator_body(&auth_ext.body).expect("parse auth body");
        let opened_req = server_c2s
            .open_packet(
                &req_wire[..auth_offset],
                parsed_auth.nonce,
                parsed_auth.ciphertext,
            )
            .expect("server must authenticate client request under exported C2S key");
        assert!(opened_req.is_empty());

        // Server crafts an authenticated reply under its exported S2C key; client verifies.
        let fresh_cookie = [0xD2u8; 64];
        let reply_wire = craft_response(&UID, &[&fresh_cookie], &server_s2c);
        let parsed = parse_server_response(&reply_wire, &UID, CLIENT_TX, &client_s2c)
            .expect("client must authenticate server reply under exported S2C key");
        assert_eq!(parsed.fresh_cookies.len(), 1);
        assert!(
            parsed.fresh_cookies[0].as_slice() == fresh_cookie.as_slice(),
            "decrypted fresh cookie must match server-issued cookie",
        );
    }

    #[test]
    fn loopback_ke_negotiates_id_17_and_authenticates_ntp_exchange() {
        assert_loopback_ke_and_ntp_exchange(
            aead::AES_SIV_CMAC_512,
            KEY_LEN_SIV_512,
            RECOMMENDED_NONCE_LEN,
        );
    }

    #[test]
    fn loopback_ke_negotiates_id_31_and_authenticates_ntp_exchange() {
        assert_loopback_ke_and_ntp_exchange(
            aead::AES_256_GCM_SIV,
            KEY_LEN_GCM_SIV_256,
            NONCE_LEN_GCM_SIV,
        );
    }

    #[test]
    fn default_tls_provider_prefers_x25519mlkem768_and_retains_classical_fallbacks() {
        let built = build_tls_config(KeTrustMode::BundledOnly, None)
            .expect("BundledOnly TLS config must build");
        let groups: Vec<rustls::NamedGroup> = built
            .config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            groups.first().copied(),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "prefer-post-quantum must place X25519MLKEM768 first in kx_groups: {groups:?}",
        );
        for classical in [
            rustls::NamedGroup::X25519,
            rustls::NamedGroup::secp256r1,
            rustls::NamedGroup::secp384r1,
        ] {
            assert!(
                groups.contains(&classical),
                "classical fallback group {classical:?} must remain offered: {groups:?}",
            );
        }
    }

    #[test]
    fn default_tls_provider_supports_ml_dsa_verification_schemes() {
        let built = build_tls_config(KeTrustMode::BundledOnly, None)
            .expect("BundledOnly TLS config must build");
        let schemes = built
            .config
            .crypto_provider()
            .signature_verification_algorithms
            .supported_schemes();
        for pq_scheme in [
            rustls::SignatureScheme::ML_DSA_44,
            rustls::SignatureScheme::ML_DSA_65,
            rustls::SignatureScheme::ML_DSA_87,
        ] {
            assert!(
                schemes.contains(&pq_scheme),
                "aws-lc-rs provider must support {pq_scheme:?} verification: {schemes:?}",
            );
        }
    }

    #[test]
    fn loopback_ke_falls_back_to_classical_x25519_when_server_is_classical_only() {
        let ca_der = decode_hex(TEST_CA_DER_HEX);
        let initial_cookie = vec![0xC2u8; 64];
        let mut classical_only = rustls::crypto::aws_lc_rs::default_provider();
        classical_only.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];

        let (port, server_thread) = spawn_ke_server_with_provider(
            Arc::new(classical_only),
            aead::AES_SIV_CMAC_512,
            KEY_LEN_SIV_512,
            initial_cookie,
        );

        let clock = SequentialReader::bind();
        let req = make_loopback_ke_request(port, ca_der);

        let outcome = perform_handshake(&req, &clock).expect("classical fallback KE handshake");
        let server_result = server_thread.join().expect("server thread");

        assert_eq!(
            outcome.tls_key_exchange_group,
            Some(u16::from(rustls::NamedGroup::X25519)),
            "client must fall back to X25519 when server does not support X25519MLKEM768",
        );
        assert_eq!(
            outcome.tls_key_exchange_group,
            server_result.tls_key_exchange_group,
        );
    }

    /// Exercises real ML-DSA-44 X.509 certificate-chain verification and
    /// TLS 1.3 `CertificateVerify` signature verification end-to-end
    /// through `KeTrustMode::Custom` (positive match + negative wrong-CA
    /// rejection).
    #[test]
    fn loopback_ke_verifies_ml_dsa_44_certificate_chain_and_tls_signature() {
        let initial_cookie = vec![0xC3u8; 64];
        let (port, server_thread) = spawn_ke_server_with_cert_and_provider(
            nts_crypto_provider(),
            TEST_MLDSA44_LEAF_DER.to_vec(),
            TEST_MLDSA44_LEAF_KEY_DER.to_vec(),
            aead::AES_SIV_CMAC_512,
            KEY_LEN_SIV_512,
            initial_cookie,
        );

        let clock = SequentialReader::bind();
        let req = make_loopback_ke_request(port, TEST_MLDSA44_CA_DER.to_vec());
        let outcome = perform_handshake(&req, &clock).expect("ML-DSA-44 loopback KE handshake");
        let server_result = server_thread.join().expect("server thread");

        assert_eq!(outcome.aead_id, aead::AES_SIV_CMAC_512);
        assert_eq!(
            outcome.tls_key_exchange_group,
            Some(u16::from(rustls::NamedGroup::X25519MLKEM768)),
        );
        assert_eq!(
            outcome.tls_key_exchange_group,
            server_result.tls_key_exchange_group,
        );

        // Negative control: presenting the ML-DSA-44 leaf against an
        // unrelated CA must fail TLS verification rather than succeeding.
        let mut server_cfg = ServerConfig::builder_with_provider(nts_crypto_provider())
            .with_protocol_versions(&[&TLS13])
            .expect("TLS 1.3 server config")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(TEST_MLDSA44_LEAF_DER.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_MLDSA44_LEAF_KEY_DER.to_vec())),
            )
            .expect("ML-DSA-44 cert and key load");
        server_cfg.alpn_protocols = vec![ALPN_NTSKE.to_vec()];
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let bad_port = listener.local_addr().expect("local addr").port();
        let reject_server = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("accept client");
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let mut conn = ServerConnection::new(Arc::new(server_cfg)).expect("server conn");
            let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf);
        });

        let bad_req = make_loopback_ke_request(bad_port, decode_hex(TEST_CA_DER_HEX));
        let err = perform_handshake(&bad_req, &clock)
            .expect_err("ML-DSA-44 chain must be rejected under unrelated CA");
        assert!(
            matches!(
                err.error,
                KeError::Tls(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer
                ))
            ),
            "expected KeError::Tls(UnknownIssuer) on mismatched CA, got {err:?}",
        );
        assert!(
            matches!(
                crate::api::nts::NtsError::from(err),
                crate::api::nts::NtsError::KeProtocol {
                    trust_backend: Some(crate::api::nts::TrustBackend::Custom),
                    ..
                }
            ),
            "UnknownIssuer must surface as NtsError::KeProtocol",
        );
        reject_server.join().expect("reject server thread");
    }

    fn assert_provider_has_pq_defaults(provider: &rustls::crypto::CryptoProvider, label: &str) {
        assert_eq!(
            provider.kx_groups.first().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "{label}: expected X25519MLKEM768 first in kx_groups",
        );
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        for pq_scheme in [
            rustls::SignatureScheme::ML_DSA_44,
            rustls::SignatureScheme::ML_DSA_65,
            rustls::SignatureScheme::ML_DSA_87,
        ] {
            assert!(
                schemes.contains(&pq_scheme),
                "{label}: expected {pq_scheme:?} in verification schemes",
            );
        }
    }

    /// Emits a TLS 1.3 `ClientHello` from `config` and parses the
    /// `signature_algorithms` extension (`0x000d`) wire list, which
    /// `rustls` populates directly from the installed
    /// `ServerCertVerifier::supported_verify_schemes()`.
    fn client_hello_signature_schemes(config: Arc<ClientConfig>) -> Vec<u16> {
        let server_name = ServerName::try_from("example.com").expect("valid DNS name");
        let mut conn = ClientConnection::new(config, server_name).expect("client conn");
        let mut wire = Vec::new();
        conn.write_tls(&mut wire).expect("emit ClientHello");
        assert!(wire.len() > 9 && wire[0] == 0x16 && wire[5] == 0x01);
        let hs_len = ((wire[6] as usize) << 16) | ((wire[7] as usize) << 8) | (wire[8] as usize);
        let body = &wire[9..9 + hs_len];
        let mut pos = 2 + 32; // legacy_version + random
        let sid_len = body[pos] as usize;
        pos += 1 + sid_len;
        let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2 + cs_len;
        let comp_len = body[pos] as usize;
        pos += 1 + comp_len;
        let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let exts_end = pos + exts_len;
        while pos + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if ext_type == 0x000d {
                let list_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
                let data = &body[pos + 2..pos + 2 + list_len];
                let (pairs, _) = data.as_chunks::<2>();
                return pairs.iter().copied().map(u16::from_be_bytes).collect();
            }
            pos += ext_len;
        }
        panic!("ClientHello missing signature_algorithms extension (0x000d)");
    }

    fn assert_client_hello_advertises_ml_dsa(config: Arc<ClientConfig>, label: &str) {
        let schemes = client_hello_signature_schemes(config);
        for pq_scheme in [
            rustls::SignatureScheme::ML_DSA_44,
            rustls::SignatureScheme::ML_DSA_65,
            rustls::SignatureScheme::ML_DSA_87,
        ] {
            let code = u16::from(pq_scheme);
            assert!(
                schemes.contains(&code),
                "{label}: ClientHello signature_algorithms missing {pq_scheme:?} ({code:#06x}): {schemes:#06x?}",
            );
        }
    }

    fn assert_hybrid_fallback_uses_explicit_provider() {
        use crate::nts::hybrid_verifier::{HybridVerifier, RevocationUnavailableError};
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls::{CertificateError, DigitallySignedStruct, Error, OtherError, SignatureScheme};

        #[derive(Debug)]
        struct AlwaysRevocationUnavailablePlatform;
        impl ServerCertVerifier for AlwaysRevocationUnavailablePlatform {
            fn verify_server_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp_response: &[u8],
                _now: UnixTime,
            ) -> Result<ServerCertVerified, Error> {
                Err(Error::InvalidCertificate(CertificateError::Other(
                    OtherError(Arc::new(RevocationUnavailableError(
                        "synthetic CRL unavailable".to_owned(),
                    ))),
                )))
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, Error> {
                unreachable!("not invoked in fallback init test")
            }
            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, Error> {
                unreachable!("not invoked in fallback init test")
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                Vec::new()
            }
        }

        let hybrid = HybridVerifier::with_platform(
            KeTrustMode::PlatformWithFallback,
            Arc::new(AlwaysRevocationUnavailablePlatform),
        );
        let leaf = CertificateDer::from(TEST_MLDSA44_LEAF_DER);
        let name = ServerName::try_from("127.0.0.1").expect("valid IP server name");
        let now = UnixTime::since_unix_epoch(Duration::from_secs(TEST_VERIFY_TIME_SECS));
        // Triggers the real lazy `HybridVerifier::fallback()` init; the
        // self-signed test cert will not chain to webpki-roots, which is
        // expected — what matters is that `fallback()` builds with
        // `nts_crypto_provider()` rather than the hostile global default.
        let _ = hybrid.verify_server_cert(&leaf, &[], &name, &[], now);
        let fallback_schemes = hybrid
            .fallback_verify_schemes()
            .expect("RevocationUnavailableError must initialize real HybridVerifier fallback");
        for pq_scheme in [
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ] {
            assert!(
                fallback_schemes.contains(&pq_scheme),
                "HybridVerifier fallback missing {pq_scheme:?}: {fallback_schemes:?}",
            );
        }
    }

    /// Runs in a fresh child process that preinstalls a classical-only,
    /// verification-stripped `CryptoProvider` as the process-global
    /// default before invoking any NTS-KE builder. Proves that
    /// `build_tls_config`, every installed certificate verifier,
    /// `HybridVerifier::fallback()`, and `perform_handshake` never
    /// inherit a host-installed default provider and retain both
    /// `X25519MLKEM768` and `ML-DSA` verification across every trust mode.
    #[test]
    fn build_tls_config_ignores_foreign_default_crypto_provider_in_isolated_process() {
        const CHILD_ENV: &str = "NTS_TEST_FOREIGN_PROVIDER_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            let exe = std::env::current_exe().expect("resolve current test binary");
            let output = std::process::Command::new(exe)
                .env(CHILD_ENV, "1")
                .args([
                    "--exact",
                    "nts::ke::tests::loopback_preferred_aeads::build_tls_config_ignores_foreign_default_crypto_provider_in_isolated_process",
                    "--nocapture",
                ])
                .output()
                .expect("spawn isolated provider test child");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "isolated provider child failed ({}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
                output.status,
            );
            assert!(
                stdout.contains("test result: ok. 1 passed; 0 failed"),
                "isolated provider child did not run exactly 1 test:\nstdout:\n{stdout}\nstderr:\n{stderr}",
            );
            return;
        }

        // Preinstall a hostile classical-only provider with empty
        // signature verification algorithms in this isolated child.
        let mut foreign = rustls::crypto::aws_lc_rs::default_provider();
        foreign.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        foreign.signature_verification_algorithms = rustls::crypto::WebPkiSupportedAlgorithms {
            all: &[],
            mapping: &[],
        };
        foreign
            .install_default()
            .expect("fresh child process must have no preinstalled CryptoProvider");

        let global = rustls::crypto::CryptoProvider::get_default()
            .expect("global default provider just installed");
        assert_eq!(
            global
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect::<Vec<_>>(),
            vec![rustls::NamedGroup::X25519],
        );
        assert!(global
            .signature_verification_algorithms
            .supported_schemes()
            .is_empty());

        for (label, mode) in [
            ("BundledOnly", KeTrustMode::BundledOnly),
            (
                "Custom",
                KeTrustMode::Custom(CustomRootsBytes::new(TEST_MLDSA44_CA_DER.to_vec())),
            ),
            ("PlatformWithFallback", KeTrustMode::PlatformWithFallback),
        ] {
            let built = build_tls_config(mode, None)
                .unwrap_or_else(|e| panic!("{label}: build_tls_config failed: {e:?}"));
            assert_provider_has_pq_defaults(built.config.crypto_provider(), label);
            assert_client_hello_advertises_ml_dsa(built.config, label);
        }

        assert_hybrid_fallback_uses_explicit_provider();

        // End-to-end handshake under the hostile global provider: both
        // X25519MLKEM768 key exchange and ML-DSA-44 verification must
        // still succeed via `nts_crypto_provider()`.
        let (port, server_thread) = spawn_ke_server_with_cert_and_provider(
            nts_crypto_provider(),
            TEST_MLDSA44_LEAF_DER.to_vec(),
            TEST_MLDSA44_LEAF_KEY_DER.to_vec(),
            aead::AES_SIV_CMAC_512,
            KEY_LEN_SIV_512,
            vec![0xC4u8; 64],
        );
        let clock = SequentialReader::bind();
        let req = make_loopback_ke_request(port, TEST_MLDSA44_CA_DER.to_vec());
        let outcome =
            perform_handshake(&req, &clock).expect("handshake must ignore foreign default");
        let server_result = server_thread.join().expect("server thread");
        assert_eq!(
            outcome.tls_key_exchange_group,
            Some(u16::from(rustls::NamedGroup::X25519MLKEM768)),
        );
        assert_eq!(
            outcome.tls_key_exchange_group,
            server_result.tls_key_exchange_group,
        );
    }

    pub(crate) fn spawn_rejecting_tls_server(
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> (u16, std::thread::JoinHandle<()>) {
        let leaf_der = CertificateDer::from(decode_hex(TEST_LEAF_DER_HEX));
        let leaf_key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(decode_hex(TEST_LEAF_KEY_DER_HEX)));
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .expect("TLS 1.3 server config")
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der], leaf_key)
            .expect("test cert and key load");
        server_cfg.alpn_protocols = vec![ALPN_NTSKE.to_vec()];
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let handle = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("accept client");
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let mut conn = ServerConnection::new(Arc::new(server_cfg)).expect("server conn");
            let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf);
        });
        (port, handle)
    }

    #[test]
    fn strict_pq_policy_restricts_kx_groups_cipher_suites_and_aeads() {
        let provider = KeCryptoPolicy::StrictPostQuantum.crypto_provider();
        let groups: Vec<rustls::NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups,
            vec![
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::secp256r1MLKEM768,
                rustls::NamedGroup::MLKEM1024,
                rustls::NamedGroup::MLKEM768,
            ],
            "StrictPostQuantum must offer only ML-KEM groups",
        );

        let suites: Vec<rustls::CipherSuite> = provider
            .cipher_suites
            .iter()
            .map(rustls::SupportedCipherSuite::suite)
            .collect();
        assert_eq!(
            suites,
            vec![
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ],
            "StrictPostQuantum must omit TLS13_AES_128_GCM_SHA256",
        );

        assert_eq!(
            KeCryptoPolicy::StrictPostQuantum.offered_aead_ids(),
            &[aead::AES_SIV_CMAC_512, aead::AES_256_GCM_SIV],
        );
    }

    #[test]
    fn strict_pq_loopback_succeeds_with_pq_256bit_server() {
        let ca_der = decode_hex(TEST_CA_DER_HEX);
        let (port, server_thread) = spawn_ke_server_full(
            nts_crypto_provider(),
            decode_hex(TEST_LEAF_DER_HEX),
            decode_hex(TEST_LEAF_KEY_DER_HEX),
            STRICT_256BIT_AEAD_IDS,
            aead::AES_SIV_CMAC_512,
            KEY_LEN_SIV_512,
            vec![0xC5u8; 64],
        );

        let clock = SequentialReader::bind();
        let mut req = make_loopback_ke_request(port, ca_der);
        req.crypto_policy = KeCryptoPolicy::StrictPostQuantum;
        req.aead_algorithms = STRICT_256BIT_AEAD_IDS.to_vec();

        let outcome = perform_handshake(&req, &clock).expect("StrictPostQuantum loopback KE");
        let server_result = server_thread.join().expect("server thread");

        assert_eq!(outcome.aead_id, aead::AES_SIV_CMAC_512);
        assert_eq!(
            outcome.tls_key_exchange_group,
            Some(u16::from(rustls::NamedGroup::X25519MLKEM768)),
        );
        assert_eq!(
            outcome.tls_cipher_suite,
            Some(u16::from(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)),
        );
        assert_eq!(
            outcome.tls_key_exchange_group,
            server_result.tls_key_exchange_group,
        );
    }

    #[test]
    fn strict_pq_loopback_rejects_classical_only_server() {
        let ca_der = decode_hex(TEST_CA_DER_HEX);
        let mut classical_only = rustls::crypto::aws_lc_rs::default_provider();
        classical_only.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let (port, server_thread) = spawn_rejecting_tls_server(Arc::new(classical_only));

        let clock = SequentialReader::bind();
        let mut req = make_loopback_ke_request(port, ca_der);
        req.crypto_policy = KeCryptoPolicy::StrictPostQuantum;
        req.aead_algorithms = STRICT_256BIT_AEAD_IDS.to_vec();

        let err = perform_handshake(&req, &clock)
            .expect_err("StrictPostQuantum must reject classical-only X25519 server");
        assert!(
            matches!(err.error, KeError::StrictPolicyUnsupported(_)),
            "expected KeError::StrictPolicyUnsupported, got {err:?}",
        );
        assert_strict_pq_unsupported_message(err, StrictPqRefusal::Alert);
        server_thread.join().expect("reject server thread");
    }

    /// Fails the test unless `err`, converted exactly as the API
    /// boundary does, carries the strict-PQ diagnostic in the expected
    /// variant (`NtsError::KeProtocol` for an explicit alert,
    /// `NtsError::Network` for a bare close) and wording.
    ///
    /// The two wordings differ on purpose: a TLS alert is an explicit
    /// refusal and is stated plainly, while a bare close is hedged because a
    /// transient network drop looks identical. Checking only the shared
    /// policy substring would let a change that demoted every real alert to
    /// the hedged text (or promoted every close to a firm claim) pass, so
    /// each wording is pinned here as literals, independent of the
    /// constants the production code builds it from.
    fn assert_strict_pq_unsupported_message(err: KeFailure, expected: StrictPqRefusal) {
        let converted = crate::api::nts::NtsError::from(err);
        match expected {
            StrictPqRefusal::Alert => {
                let message = match converted {
                    crate::api::nts::NtsError::KeProtocol { message, .. } => message,
                    other => panic!("expected NtsError::KeProtocol, got {other:?}"),
                };
                assert!(
                    message.starts_with(
                        "server does not appear to support the strict post-quantum policy"
                    ) && message.contains("it rejected the TLS handshake (received fatal alert: ")
                        && !message.contains("transient network drop"),
                    "expected the firm alert wording, got {message}",
                );
            }
            StrictPqRefusal::Closed => {
                let message = match converted {
                    crate::api::nts::NtsError::Network { message, .. } => message,
                    other => panic!("expected NtsError::Network, got {other:?}"),
                };
                assert!(
                    message.starts_with("server may not support the strict post-quantum policy")
                        && message.contains("it closed the connection during the TLS handshake")
                        && message.contains("transient network drop"),
                    "expected the hedged close wording, got {message}",
                );
            }
        }
    }

    /// The shape seen against real non-PQ servers (for example a
    /// public NTS server in the catalog): the peer accepts the TCP
    /// connection and closes it straight after the ClientHello with no
    /// TLS alert, so the client only sees EOF. Under `StrictPostQuantum`
    /// that must read as an unsupported policy; under `Standard` the
    /// identical failure must keep its plain transport text.
    #[test]
    fn strict_pq_loopback_labels_server_that_closes_without_alert() {
        fn spawn_closing_server() -> (u16, std::thread::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let port = listener.local_addr().expect("local addr").port();
            let handle = std::thread::spawn(move || {
                let (mut tcp, _) = listener.accept().expect("accept client");
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                // Swallow the ClientHello, then hang up with no reply.
                let mut buf = [0u8; 4096];
                let _ = tcp.read(&mut buf);
            });
            (port, handle)
        }

        let ca_der = decode_hex(TEST_CA_DER_HEX);

        let (port, server_thread) = spawn_closing_server();
        let clock = SequentialReader::bind();
        let mut req = make_loopback_ke_request(port, ca_der.clone());
        req.crypto_policy = KeCryptoPolicy::StrictPostQuantum;
        req.aead_algorithms = STRICT_256BIT_AEAD_IDS.to_vec();
        let err = perform_handshake(&req, &clock)
            .expect_err("a server that hangs up must fail the strict handshake");
        assert_strict_pq_unsupported_message(err, StrictPqRefusal::Closed);
        server_thread.join().expect("closing server thread");

        let (port, server_thread) = spawn_closing_server();
        let req = make_loopback_ke_request(port, ca_der);
        let err = perform_handshake(&req, &clock)
            .expect_err("a server that hangs up must fail the standard handshake");
        match &err.error {
            KeError::Io(io) => assert!(
                !io.to_string().contains(STRICT_PQ_MARKER),
                "Standard policy must not claim a strict-PQ refusal: {io}",
            ),
            other => panic!("expected KeError::Io, got {other:?}"),
        }
        server_thread.join().expect("closing server thread");
    }

    /// A strict-policy client connection and a server connection joined by
    /// memory instead of a socket, so the handshake can be stepped without
    /// threads, timing or ports. `server_provider` decides what the server
    /// can negotiate.
    fn strict_in_memory_pair(
        server_provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> (ClientConnection, ServerConnection) {
        let build = build_tls_config_with_policy(
            KeTrustMode::Custom(CustomRootsBytes::new(decode_hex(TEST_CA_DER_HEX))),
            KeCryptoPolicy::StrictPostQuantum,
            Some(VerificationTimePolicy::Exact(UnixTime::since_unix_epoch(
                Duration::from_secs(TEST_VERIFY_TIME_SECS),
            ))),
        )
        .expect("strict client config");
        let name = ServerName::try_from("127.0.0.1")
            .expect("IP server name")
            .to_owned();
        let client = ClientConnection::new(build.config.clone(), name).expect("client connection");

        let leaf_der = CertificateDer::from(decode_hex(TEST_LEAF_DER_HEX));
        let leaf_key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(decode_hex(TEST_LEAF_KEY_DER_HEX)));
        let mut server_cfg = ServerConfig::builder_with_provider(server_provider)
            .with_protocol_versions(&[&TLS13])
            .expect("TLS 1.3 server config")
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der], leaf_key)
            .expect("test cert and key load");
        server_cfg.alpn_protocols = vec![ALPN_NTSKE.to_vec()];
        let server = ServerConnection::new(Arc::new(server_cfg)).expect("server connection");
        (client, server)
    }

    /// Move bytes between the two connections until the client has finished
    /// its handshake, or return the error the client's TLS stack raises. A
    /// refusing server errors too, but its alert is still queued and is what
    /// the client reads, so the server's own error is deliberately ignored.
    fn drive_in_memory_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), rustls::Error> {
        for _ in 0..8 {
            let mut to_server = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut to_server).expect("in-memory write");
            }
            let mut unread: &[u8] = &to_server;
            while !unread.is_empty() {
                server.read_tls(&mut unread).expect("in-memory read");
                let _ = server.process_new_packets();
            }

            let mut to_client = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut to_client).expect("in-memory write");
            }
            let mut unread: &[u8] = &to_client;
            while !unread.is_empty() {
                client.read_tls(&mut unread).expect("in-memory read");
                client.process_new_packets()?;
            }

            if !client.is_handshaking() {
                return Ok(());
            }
        }
        panic!("in-memory handshake neither finished nor failed");
    }

    fn io_parts(error: KeError) -> (std::io::ErrorKind, String) {
        match error {
            KeError::Io(e) => (e.kind(), e.to_string()),
            other => panic!("expected KeError::Io, got {other:?}"),
        }
    }

    /// A reset on the TLS stream says "the server cannot serve this policy"
    /// only while the handshake is still running. Once it has finished, the
    /// ML-KEM group and 256-bit suite were evidently accepted, and a reset
    /// while sending the request must keep its original text.
    ///
    /// `tls_stream_io_to_ke` is the one place that reads that state from a
    /// real connection, and both stream operations in
    /// `perform_handshake_with_tls_builder` go through it. The unit tests of
    /// `tls_phase_io_to_ke` pass the flag in by hand, so they would not
    /// notice the state being read wrongly; this drives a real connection
    /// across the boundary instead.
    #[test]
    fn strict_pq_label_follows_the_live_connection_handshake_state() {
        let reset = || std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset by peer");
        let (mut client, mut server) = strict_in_memory_pair(nts_crypto_provider());

        // Nothing has moved yet: plainly mid-handshake, so it is labelled.
        assert!(client.is_handshaking());
        let (kind, msg) = io_parts(tls_stream_io_to_ke(
            &client,
            reset(),
            KeCryptoPolicy::StrictPostQuantum,
        ));
        assert_eq!(kind, std::io::ErrorKind::ConnectionReset);
        assert!(
            msg.starts_with("server may not support the strict post-quantum policy"),
            "a reset before the handshake finishes must be labelled: {msg}",
        );

        drive_in_memory_handshake(&mut client, &mut server)
            .expect("a PQ-capable server completes the strict handshake");
        assert!(!client.is_handshaking());

        // The same reset after the handshake finished is not a policy
        // refusal: same error kind, original text, no policy wording.
        let (kind, msg) = io_parts(tls_stream_io_to_ke(
            &client,
            reset(),
            KeCryptoPolicy::StrictPostQuantum,
        ));
        assert_eq!(kind, std::io::ErrorKind::ConnectionReset);
        assert_eq!(msg, "reset by peer");

        // The standard policy never relabels, finished or not.
        let (_, msg) = io_parts(tls_stream_io_to_ke(
            &client,
            reset(),
            KeCryptoPolicy::Standard,
        ));
        assert_eq!(msg, "reset by peer");
    }

    /// The other half: a real alert from a real refusing server, taken from
    /// the client's own TLS stack. A failed handshake is still "handshaking",
    /// so the alert must reach the firm wording through the live state, not
    /// through a flag supplied by the test.
    #[test]
    fn strict_pq_alert_from_a_real_refusing_server_is_labelled_via_live_state() {
        let mut classical_only = rustls::crypto::aws_lc_rs::default_provider();
        classical_only.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let (mut client, mut server) = strict_in_memory_pair(Arc::new(classical_only));

        let tls_error = drive_in_memory_handshake(&mut client, &mut server)
            .expect_err("a classical-only server must refuse the strict ClientHello");
        assert!(
            matches!(
                tls_error,
                rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure)
            ),
            "expected the server's handshake_failure alert, got {tls_error:?}",
        );
        assert!(
            client.is_handshaking(),
            "a refused handshake never finishes"
        );

        // Wrapped the way `rustls::Stream` hands it to the caller.
        let wrapped = std::io::Error::new(std::io::ErrorKind::InvalidData, tls_error);
        let ke = tls_stream_io_to_ke(&client, wrapped, KeCryptoPolicy::StrictPostQuantum);
        let msg = match &ke {
            KeError::StrictPolicyUnsupported(m) => m.clone(),
            other => panic!("expected KeError::StrictPolicyUnsupported, got {other:?}"),
        };
        assert!(
            msg.starts_with("server does not appear to support the strict post-quantum policy")
                && msg.contains("it rejected the TLS handshake")
                && !msg.contains("transient network drop"),
            "expected the firm alert wording, got {msg}",
        );
        assert!(
            matches!(
                crate::api::nts::NtsError::from(ke),
                crate::api::nts::NtsError::KeProtocol { .. }
            ),
            "explicit strict-PQ alert must map to NtsError::KeProtocol",
        );
    }

    /// End-to-end X.509 verification against the real `WebPkiServerVerifier`
    /// wrapped by `TimeOverrideVerifier::with_policy`, pinning the exact
    /// security difference between `Exact` and `AtLeast` against a real
    /// certificate chain (`TEST_LEAF_DER_HEX`, valid 2026-12-05 .. 2027-12-05):
    ///
    /// - Rolled-back RTC (`2020-01-01`) + `AtLeast(in-window)` clamps up to
    ///   the floor and accepts the valid certificate.
    /// - Valid RTC (`in-window`) + `AtLeast(post-expiry)` clamps up to the
    ///   floor and rejects the expired certificate as `Expired`.
    /// - Post-expiry RTC (`2028-01-01`) + `AtLeast(in-window)` keeps the live
    ///   RTC (`now > floor`) and rejects the expired certificate as `Expired`,
    ///   whereas `Exact(in-window)` unconditionally discards `now` and accepts.
    #[test]
    fn webpki_verifier_enforces_at_least_floor_without_masking_live_expiry() {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(decode_hex(TEST_CA_DER_HEX)))
            .expect("add test CA");
        let inner: Arc<dyn ServerCertVerifier> =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), nts_crypto_provider())
                .build()
                .expect("build webpki verifier");
        let leaf = CertificateDer::from(decode_hex(TEST_LEAF_DER_HEX));
        let server_name = ServerName::try_from("127.0.0.1").expect("IP server name");

        // Certificate validity window: 2026-12-05 .. 2027-12-05.
        let rolled_back_now = UnixTime::since_unix_epoch(Duration::from_secs(1_577_836_800)); // 2020-01-01T00:00:00Z
        let in_window = UnixTime::since_unix_epoch(Duration::from_secs(TEST_VERIFY_TIME_SECS)); // 2027-01-15T08:00:00Z
        let post_expiry = UnixTime::since_unix_epoch(Duration::from_secs(1_830_297_600)); // 2028-01-01T00:00:00Z

        // 1. Rolled-back RTC + AtLeast(in_window) -> clamped up -> accepted.
        let at_least_in_window = crate::nts::hybrid_verifier::TimeOverrideVerifier::with_policy(
            inner.clone(),
            VerificationTimePolicy::AtLeast(in_window),
        );
        assert!(
            at_least_in_window
                .verify_server_cert(&leaf, &[], &server_name, &[], rolled_back_now)
                .is_ok(),
            "rolled-back RTC must clamp up to the in-window floor and accept",
        );

        // 2. Post-expiry RTC + AtLeast(in_window) -> live now wins -> Expired.
        let live_expired =
            at_least_in_window.verify_server_cert(&leaf, &[], &server_name, &[], post_expiry);
        let live_expired_ok = match live_expired {
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::Expired)) => true,
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ExpiredContext {
                time,
                ..
            })) => time == post_expiry,
            _ => false,
        };
        assert!(
            live_expired_ok,
            "AtLeast(in_window) must keep live post-expiry now and reject Expired",
        );

        // Contrast: Exact(in_window) with the same post-expiry RTC accepts.
        let exact_in_window = crate::nts::hybrid_verifier::TimeOverrideVerifier::with_policy(
            inner.clone(),
            VerificationTimePolicy::Exact(in_window),
        );
        assert!(
            exact_in_window
                .verify_server_cert(&leaf, &[], &server_name, &[], post_expiry)
                .is_ok(),
            "Exact(in_window) discards post-expiry now and accepts",
        );

        // 3. In-window RTC + AtLeast(post_expiry) -> floor wins -> Expired.
        let at_least_post_expiry = crate::nts::hybrid_verifier::TimeOverrideVerifier::with_policy(
            inner,
            VerificationTimePolicy::AtLeast(post_expiry),
        );
        let floor_expired =
            at_least_post_expiry.verify_server_cert(&leaf, &[], &server_name, &[], in_window);
        let floor_expired_ok = match floor_expired {
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::Expired)) => true,
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ExpiredContext {
                time,
                ..
            })) => time == post_expiry,
            _ => false,
        };
        assert!(
            floor_expired_ok,
            "AtLeast(post_expiry) must clamp up to floor and reject Expired",
        );
    }

    /// Full-chain regression test (Root CA -> Intermediate -> Leaf) proving
    /// that `WebPkiServerVerifier` wrapped by `TimeOverrideVerifier::with_policy`
    /// enforces `AtLeast(floor)` on **intermediates** as well as the leaf.
    ///
    /// - Root CA: valid 2020-01-01 .. 2040-01-01
    /// - Intermediate: valid 2020-01-01 .. 2025-06-01 (EXPIRED at 2026 floor)
    /// - Leaf (`127.0.0.1`): valid 2024-01-01 .. 2028-01-01 (valid at BOTH)
    ///
    /// With a rolled-back clock (`2024-06-01`), both the leaf and the
    /// intermediate are valid at `now`. A verifier that only checks the leaf
    /// against the floor (such as Android's `checkServerTrusted`) would
    /// accept the chain; `WebPkiServerVerifier` with `AtLeast(2026-06-01)`
    /// MUST reject it as expired because the intermediate expired in 2025.
    #[test]
    fn webpki_verifier_rejects_expired_intermediate_under_at_least_floor_with_rolled_back_rtc() {
        const TEST_CHAIN_CA_DER_HEX: &str = "\
            3082013b3081eea003020102021425e29d489c0b092dab6ade8ef07c31565dba\
            70e8300506032b6570301c311a301806035504030c116e74732d636861696e2d\
            746573742d6361301e170d3230303130313030303030305a170d343030313031\
            3030303030305a301c311a301806035504030c116e74732d636861696e2d7465\
            73742d6361302a300506032b6570032100e4f603bf6cf508b7125cd179326c9c\
            542de99c8ded426b1b4b2f206a4b4f1e15a3423040300f0603551d130101ff04\
            0530030101ff300e0603551d0f0101ff040403020106301d0603551d0e041604\
            140afa362dab5d810912e126e0d17412c6bad9409d300506032b657003410099\
            c2dae10f3764d4c196ea996656f328628a88aa82685e9cfd4adc1c904d943f5d\
            3fbfed3064dde77724740afd03b322bb495af21e3948dff43cecb1a6d5880f";
        const TEST_CHAIN_INTER_DER_HEX: &str = "\
            3082016330820115a003020102021403b2e556b3e7a74733451ebc3a981fcc19\
            f61973300506032b6570301c311a301806035504030c116e74732d636861696e\
            2d746573742d6361301e170d3230303130313030303030305a170d3235303630\
            313030303030305a301f311d301b06035504030c146e74732d636861696e2d74\
            6573742d696e746572302a300506032b6570032100e6bd42651cf72d88feadbf\
            96b4ce805429ac73666e0ac67c2e0b4a20b7ba1e2aa366306430120603551d13\
            0101ff040830060101ff020100300e0603551d0f0101ff040403020106301d06\
            03551d0e0416041497fcecd59d641e9dc141d4e3672c194f59677df9301f0603\
            551d230418301680140afa362dab5d810912e126e0d17412c6bad9409d300506\
            032b6570034100b36da5d5356f7c978cb592953f974c9960674229bc40c01c7e\
            b931ea5edec1cef1dfe15e172b09de90fc7227a1472f364b6fbf19223fc30282\
            15787a88001505";
        const TEST_CHAIN_LEAF_DER_HEX: &str = "\
            3082017d3082012fa00302010202140763469d45136361cadd94e2932611d865\
            0a5ca3300506032b6570301f311d301b06035504030c146e74732d636861696e\
            2d746573742d696e746572301e170d3234303130313030303030305a170d3238\
            303130313030303030305a30143112301006035504030c093132372e302e302e\
            31302a300506032b6570032100b541906ccaf7343dd105546e27ee3fb5b1c728\
            c17f4650c070b573d62ec94267a38187308184300c0603551d130101ff040230\
            00300e0603551d0f0101ff04040302078030130603551d25040c300a06082b06\
            010505070301300f0603551d110408300687047f000001301d0603551d0e0416\
            04145bd0bdb8b1201cb6cb952c5d5eed70198f143c8a301f0603551d23041830\
            16801497fcecd59d641e9dc141d4e3672c194f59677df9300506032b65700341\
            0049936cb01cf165a1018cbd052510d5cdf1ad6ac8c1046c4b80a47f0fe5c210\
            9a2e929c30cfe56f5b3781f8bf3e95311511ff64f01fb9159cf5d46c7c8854ff\
            0e";

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(decode_hex(TEST_CHAIN_CA_DER_HEX)))
            .expect("add chain CA");
        let inner =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), nts_crypto_provider())
                .build()
                .expect("build webpki verifier");
        let inter = CertificateDer::from(decode_hex(TEST_CHAIN_INTER_DER_HEX));
        let leaf = CertificateDer::from(decode_hex(TEST_CHAIN_LEAF_DER_HEX));
        let server_name = ServerName::try_from("127.0.0.1").expect("IP server name");

        // Rolled-back RTC where BOTH intermediate and leaf are valid.
        let rolled_back_2024 = UnixTime::since_unix_epoch(Duration::from_secs(1_717_200_000)); // 2024-06-01T00:00:00Z
                                                                                               // Floor after intermediate expiry (2025-06-01), while leaf is still valid (until 2028-01-01).
        let floor_2026 = UnixTime::since_unix_epoch(Duration::from_secs(1_780_272_000)); // 2026-06-01T00:00:00Z

        let local = BundledFloorVerifier {
            verifier: inner.clone(),
            clock: PreEpochSafeTimeProvider::with_fixed_system_time(true, std::time::UNIX_EPOCH),
        };
        let chain: PeerChain = Arc::from([leaf.clone(), inter.clone()]);
        assert!(local.accepts(&chain, "127.0.0.1", rolled_back_2024));
        assert!(!local.accepts(&chain, "127.0.0.1", floor_2026));

        // Sanity check: the chain is valid in 2024.
        let at_2024 = crate::nts::hybrid_verifier::TimeOverrideVerifier::with_policy(
            inner.clone(),
            VerificationTimePolicy::AtLeast(rolled_back_2024),
        );
        assert!(
            at_2024
                .verify_server_cert(
                    &leaf,
                    std::slice::from_ref(&inter),
                    &server_name,
                    &[],
                    rolled_back_2024,
                )
                .is_ok(),
            "chain must be valid at 2024-06-01 before intermediate expiry",
        );

        // Under AtLeast(2026-06-01) with rolled-back 2024 clock, the expired
        // intermediate MUST cause rejection even though the leaf is valid at both times.
        let at_2026 = crate::nts::hybrid_verifier::TimeOverrideVerifier::with_policy(
            inner,
            VerificationTimePolicy::AtLeast(floor_2026),
        );
        let res = at_2026.verify_server_cert(
            &leaf,
            std::slice::from_ref(&inter),
            &server_name,
            &[],
            rolled_back_2024,
        );
        let rejected_expired = match res {
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::Expired)) => true,
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ExpiredContext {
                time,
                ..
            })) => time == floor_2026,
            _ => false,
        };
        assert!(
            rejected_expired,
            "AtLeast(2026) must reject expired intermediate even when leaf is valid and RTC is rolled back to 2024",
        );
    }

    /// Full loopback TLS 1.3 NTS-KE handshake test under a pre-1970 system
    /// clock (`1969-12-31T00:00:00Z`), proving that
    /// `PreEpochSafeTimeProvider` prevents `rustls`'s `UnixTime::now()` panic
    /// across all verification-time modes:
    /// - `Exact(in_window)` succeeds end-to-end.
    /// - `AtLeast(in_window)` clamps `max(0, in_window)` and succeeds.
    /// - `AtLeast(post_expiry)` clamps `max(0, post_expiry)` and rejects the
    ///   certificate as expired.
    /// - `None` (unpinned) fails cleanly with `FailedToGetCurrentTime`
    ///   instead of panicking.
    #[test]
    fn pre_epoch_clock_full_loopback_handshake_rescues_exact_and_at_least_without_panicking() {
        let ca_der = decode_hex(TEST_CA_DER_HEX);
        let pre_epoch_clock = std::time::UNIX_EPOCH - Duration::from_secs(86_400);
        let in_window = UnixTime::since_unix_epoch(Duration::from_secs(TEST_VERIFY_TIME_SECS));
        let post_expiry = UnixTime::since_unix_epoch(Duration::from_secs(1_830_297_600)); // 2028-01-01

        let run_case = |policy: Option<VerificationTimePolicy>| -> Result<KeOutcome, KeFailure> {
            let (port, server_thread) = spawn_ke_server_full(
                nts_crypto_provider(),
                decode_hex(TEST_LEAF_DER_HEX),
                decode_hex(TEST_LEAF_KEY_DER_HEX),
                OFFERED_AEAD_IDS,
                aead::AES_SIV_CMAC_512,
                KEY_LEN_SIV_512,
                vec![0xE1u8; 64],
            );
            let clock = SequentialReader::bind();
            let mut req = make_loopback_ke_request(port, ca_der.clone());
            req.verification_time_override = policy;
            let res = perform_handshake_with_tls_builder(&req, &clock, |_, cp, vt| {
                let tp = Arc::new(PreEpochSafeTimeProvider::with_fixed_system_time(
                    vt.is_some(),
                    pre_epoch_clock,
                ));
                let cfg = build_with_custom_roots_and_time_provider(&ca_der, cp, vt, tp)?;
                Ok(TlsConfigBuild {
                    config: Arc::new(cfg),
                    initial_backend: KeTrustBackend::Custom,
                    fallback_due_to_uninit_android_jni: false,
                    #[cfg(target_os = "android")]
                    hybrid: None,
                })
            });
            let _ = server_thread.join();
            res
        };

        // 1. Exact(in_window) rescues pre-1970 clock.
        let exact_ok = run_case(Some(VerificationTimePolicy::Exact(in_window)))
            .expect("Exact(in_window) must complete full handshake on pre-1970 clock");
        assert_eq!(exact_ok.aead_id, aead::AES_SIV_CMAC_512);

        // 2. AtLeast(in_window) rescues pre-1970 clock.
        let at_least_ok = run_case(Some(VerificationTimePolicy::AtLeast(in_window)))
            .expect("AtLeast(in_window) must complete full handshake on pre-1970 clock");
        assert_eq!(at_least_ok.aead_id, aead::AES_SIV_CMAC_512);

        // 3. AtLeast(post_expiry) clamps up to post_expiry and rejects Expired.
        let expired_err = run_case(Some(VerificationTimePolicy::AtLeast(post_expiry)))
            .expect_err("AtLeast(post_expiry) must reject expired leaf on pre-1970 clock");
        assert!(
            matches!(
                &expired_err.error,
                KeError::Tls(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Expired
                        | rustls::CertificateError::ExpiredContext { .. }
                ))
            ),
            "expected KeError::Tls(Expired), got {expired_err:?}",
        );
        assert!(
            matches!(
                crate::api::nts::NtsError::from(expired_err),
                crate::api::nts::NtsError::KeProtocol { .. }
            ),
            "Expired must surface as NtsError::KeProtocol",
        );

        // 4. Unpinned (`None`) on pre-1970 clock fails cleanly with FailedToGetCurrentTime (no panic).
        let unpinned_err = run_case(None)
            .expect_err("unpinned handshake on pre-1970 clock must fail cleanly without panicking");
        assert!(
            matches!(
                &unpinned_err.error,
                KeError::Tls(rustls::Error::FailedToGetCurrentTime)
            ),
            "expected KeError::Tls(FailedToGetCurrentTime), got {unpinned_err:?}",
        );
        assert!(
            matches!(
                crate::api::nts::NtsError::from(unpinned_err),
                crate::api::nts::NtsError::KeProtocol { .. }
            ),
            "FailedToGetCurrentTime must surface as NtsError::KeProtocol",
        );
    }

    #[test]
    fn strict_pq_loopback_rejects_aes128_only_tls_cipher_suite_server() {
        let ca_der = decode_hex(TEST_CA_DER_HEX);
        let mut aes128_only = rustls::crypto::aws_lc_rs::default_provider();
        aes128_only.cipher_suites =
            vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
        let (port, server_thread) = spawn_rejecting_tls_server(Arc::new(aes128_only));

        let clock = SequentialReader::bind();
        let mut req = make_loopback_ke_request(port, ca_der);
        req.crypto_policy = KeCryptoPolicy::StrictPostQuantum;
        req.aead_algorithms = STRICT_256BIT_AEAD_IDS.to_vec();

        let err = perform_handshake(&req, &clock)
            .expect_err("StrictPostQuantum must reject TLS_AES_128_GCM_SHA256-only server");
        assert!(
            matches!(err.error, KeError::StrictPolicyUnsupported(_)),
            "expected KeError::StrictPolicyUnsupported, got {err:?}",
        );
        assert_strict_pq_unsupported_message(err, StrictPqRefusal::Alert);
        server_thread.join().expect("reject server thread");
    }

    #[test]
    fn strict_pq_loopback_rejects_128bit_aead_only_server() {
        let ca_der = decode_hex(TEST_CA_DER_HEX);
        let (port, server_thread) = spawn_ke_server_full(
            nts_crypto_provider(),
            decode_hex(TEST_LEAF_DER_HEX),
            decode_hex(TEST_LEAF_KEY_DER_HEX),
            STRICT_256BIT_AEAD_IDS,
            aead::AES_SIV_CMAC_256,
            32,
            vec![0xC6u8; 64],
        );

        let clock = SequentialReader::bind();
        let mut req = make_loopback_ke_request(port, ca_der);
        req.crypto_policy = KeCryptoPolicy::StrictPostQuantum;
        // Intentionally pass full OFFERED_AEAD_IDS to also prove
        // `perform_handshake` filters out 128-bit IDs before sending.
        req.aead_algorithms = OFFERED_AEAD_IDS.to_vec();

        let err = perform_handshake(&req, &clock)
            .expect_err("StrictPostQuantum must reject 128-bit AEAD selection");
        // Relabelled for the strict policy, but still the KeProtocol
        // variant callers already handle, and the original text survives.
        assert!(
            matches!(&err.error, KeError::StrictPolicyUnsupported(m)
                if m.contains(STRICT_PQ_MARKER)
                    && m.contains("128-bit NTS AEAD")
                    && m.contains("unsupported AEAD ID 15")),
            "expected the strict-PQ AEAD diagnostic, got {err:?}",
        );
        assert!(
            matches!(
                crate::api::nts::NtsError::from(err),
                crate::api::nts::NtsError::KeProtocol { .. }
            ),
            "must still surface as NtsError::KeProtocol",
        );
        let _ = server_thread.join();
    }

    /// A host the TLS layer cannot use as a server name is refused before
    /// anything is connected (port 1 is never dialled), and a caller that
    /// reaches the handshake without the API-level check still sees it as
    /// bad input (`InvalidSpec`), not a protocol failure.
    #[test]
    fn perform_handshake_rejects_a_host_that_is_not_a_valid_server_name() {
        let clock = SequentialReader::bind();
        let mut req = make_loopback_ke_request(1, decode_hex(TEST_CA_DER_HEX));
        req.host = "bad host".to_owned();

        let err =
            perform_handshake(&req, &clock).expect_err("a host with a space is not a server name");

        assert!(matches!(err.error, KeError::InvalidServerName), "{err:?}");
        assert!(
            matches!(
                crate::api::nts::NtsError::from(err),
                crate::api::nts::NtsError::InvalidSpec(_)
            ),
            "must surface as InvalidSpec"
        );
    }

    #[test]
    fn strict_pq_rejects_request_with_only_128bit_aeads_before_connecting() {
        let clock = SequentialReader::bind();
        let mut req = make_loopback_ke_request(1, decode_hex(TEST_CA_DER_HEX));
        req.crypto_policy = KeCryptoPolicy::StrictPostQuantum;
        req.aead_algorithms = vec![aead::AES_SIV_CMAC_256, aead::AES_128_GCM_SIV];

        let err = perform_handshake(&req, &clock)
            .expect_err("StrictPostQuantum with only 128-bit AEADs must fail before connecting");
        assert!(
            matches!(err.error, KeError::MissingAead),
            "expected KeError::MissingAead, got {err:?}",
        );
    }

    /// End-to-end loopback regression for `nts-lge4.5`: a `NotValidYet`
    /// certificate rejection from the bundled verifier must unwrap into
    /// `KeError::Tls` and reach callers as `NtsError::KeProtocol` with
    /// `trust_backend` attached — never as `NtsError::Network`.
    #[test]
    fn loopback_not_valid_yet_cert_surfaces_as_ke_protocol() {
        use rustls::{CertificateError, Error};

        let clock = SequentialReader::bind();
        let (port, server) = spawn_reject_ke_server();
        let mut req = make_loopback_ke_request(port, decode_hex(TEST_CA_DER_HEX));
        req.verification_time_override = Some(VerificationTimePolicy::Exact(
            UnixTime::since_unix_epoch(Duration::from_secs(1_009_843_200)), // 2002-01-01
        ));
        let err = perform_handshake(&req, &clock)
            .expect_err("2026 leaf must be rejected as NotValidYet at 2002-01-01");
        assert!(
            matches!(
                err.error,
                KeError::Tls(Error::InvalidCertificate(
                    CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. }
                ))
            ),
            "expected KeError::Tls(NotValidYet), got {err:?}",
        );
        match crate::api::nts::NtsError::from(err) {
            crate::api::nts::NtsError::KeProtocol {
                message,
                trust_backend,
            } => {
                assert!(message.starts_with("TLS: "), "{message}");
                assert!(message.contains("not valid yet"), "{message}");
                assert_eq!(trust_backend, Some(crate::api::nts::TrustBackend::Custom));
            }
            other => panic!("NotValidYet must map to NtsError::KeProtocol, got {other:?}"),
        }
        server.join().expect("not-valid-yet loopback server");
    }

    /// End-to-end loopback regression for `nts-lge4.5`: a `Revoked`
    /// certificate rejection (such as Android's platform verifier
    /// returns) must unwrap into `KeError::Tls` and reach callers as
    /// `NtsError::KeProtocol` with `trust_backend` attached.
    #[test]
    fn loopback_revoked_cert_surfaces_as_ke_protocol() {
        use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified};
        use rustls::pki_types::CertificateDer;
        use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};

        #[derive(Debug)]
        struct RevokedVerifier(Vec<SignatureScheme>);
        impl ServerCertVerifier for RevokedVerifier {
            fn verify_server_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp_response: &[u8],
                _now: UnixTime,
            ) -> Result<ServerCertVerified, Error> {
                Err(Error::InvalidCertificate(CertificateError::Revoked))
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, Error> {
                unreachable!("TLS 1.3 only")
            }
            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, Error> {
                unreachable!("certificate rejected before CertificateVerify")
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                self.0.clone()
            }
        }

        let clock = SequentialReader::bind();
        let (port, server) = spawn_reject_ke_server();
        let req = make_loopback_ke_request(port, decode_hex(TEST_CA_DER_HEX));
        let err = perform_handshake_with_tls_builder(&req, &clock, |_, cp, _| {
            let provider = cp.crypto_provider();
            let schemes = provider
                .signature_verification_algorithms
                .supported_schemes();
            let mut config =
                client_config_builder(provider, Arc::new(PreEpochSafeTimeProvider::new(false)))
                    .map_err(KeError::from)?
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(RevokedVerifier(schemes)))
                    .with_no_client_auth();
            config.alpn_protocols = vec![ALPN_NTSKE.to_vec()];
            Ok(TlsConfigBuild {
                config: Arc::new(config),
                initial_backend: KeTrustBackend::Platform,
                fallback_due_to_uninit_android_jni: false,
                #[cfg(target_os = "android")]
                hybrid: None,
            })
        })
        .expect_err("Revoked verdict must fail loopback TLS handshake");
        assert!(
            matches!(
                err.error,
                KeError::Tls(Error::InvalidCertificate(CertificateError::Revoked))
            ),
            "expected KeError::Tls(Revoked), got {err:?}",
        );
        match crate::api::nts::NtsError::from(err) {
            crate::api::nts::NtsError::KeProtocol {
                message,
                trust_backend,
            } => {
                assert!(message.starts_with("TLS: "), "{message}");
                assert!(message.contains("Revoked"), "{message}");
                assert_eq!(trust_backend, Some(crate::api::nts::TrustBackend::Platform));
            }
            other => panic!("Revoked must map to NtsError::KeProtocol, got {other:?}"),
        }
        server.join().expect("revoked loopback server");
    }

    /// End-to-end loopback regression for `read_to_end_capped`: once the
    /// TLS 1.3 handshake and ALPN check have succeeded, a post-handshake
    /// TLS record failure (here a corrupt encrypted application-data
    /// record triggering `rustls::Error::DecryptError`) flows through
    /// `rustls::Stream::read` -> `phase_io_to_ke(e, KeRecordIo)` and must
    /// unwrap into `KeError::Tls` -> `NtsError::KeProtocol` with the
    /// resolved `trust_backend` attached.
    #[test]
    fn loopback_post_handshake_tls_record_failure_surfaces_as_ke_protocol() {
        let leaf_der = CertificateDer::from(decode_hex(TEST_LEAF_DER_HEX));
        let leaf_key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(decode_hex(TEST_LEAF_KEY_DER_HEX)));
        let mut server_cfg = ServerConfig::builder_with_provider(nts_crypto_provider())
            .with_protocol_versions(&[&TLS13])
            .expect("TLS 1.3 server config")
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der], leaf_key)
            .expect("test cert and key load");
        server_cfg.alpn_protocols = vec![ALPN_NTSKE.to_vec()];

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let server = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("accept client");
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let mut conn = ServerConnection::new(Arc::new(server_cfg)).expect("server conn");
            {
                let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
                let mut req_buf = [0u8; 64];
                let n = stream.read(&mut req_buf).expect("read KE request");
                assert!(n > 0, "expected non-empty NTS-KE request");
            }
            // Handshake and client request write have finished; inject a
            // corrupt TLS 1.3 application-data record directly on the
            // socket so `read_to_end_capped` hits `DecryptError`.
            let mut corrupt_record = vec![0x17, 0x03, 0x03, 0x00, 0x20];
            corrupt_record.extend_from_slice(&[0xAA; 32]);
            tcp.write_all(&corrupt_record)
                .expect("write corrupt record");
            let _ = tcp.flush();
        });

        let clock = SequentialReader::bind();
        let req = make_loopback_ke_request(port, decode_hex(TEST_CA_DER_HEX));
        let err = perform_handshake(&req, &clock)
            .expect_err("corrupt post-handshake TLS record must fail handshake");
        assert!(
            matches!(err.error, KeError::Tls(rustls::Error::DecryptError)),
            "expected KeError::Tls(DecryptError), got {err:?}",
        );
        match crate::api::nts::NtsError::from(err) {
            crate::api::nts::NtsError::KeProtocol {
                message,
                trust_backend,
            } => {
                assert!(message.starts_with("TLS: "), "{message}");
                assert_eq!(trust_backend, Some(crate::api::nts::TrustBackend::Custom));
            }
            other => panic!("corrupt TLS record must map to NtsError::KeProtocol, got {other:?}"),
        }
        server.join().expect("corrupt-record loopback server");
    }

    /// Spawn a loopback TLS 1.3 NTS-KE server that reads one client request
    /// and writes `reply` verbatim before closing cleanly.
    pub(crate) fn spawn_raw_ke_reply_server(reply: Vec<u8>) -> (u16, std::thread::JoinHandle<()>) {
        spawn_ke_reply_server_with_post_action(reply, LoopbackPostReply::CleanCloseNotify)
    }

    use crate::nts::test_helpers::capture_thread_logs;

    /// End-to-end loopback regression for `nts-lge4.11`: a real TLS 1.3
    /// NTS-KE server returning a `Server` record with a newline must fail
    /// `perform_handshake` as `KeError::InvalidServer` ->
    /// `NtsError::KeProtocol` with `trust_backend` attached and without
    /// echoing the injected payload into either the error message or any
    /// emitted log record. A valid redirect serves as a positive control
    /// proving the log capture observes `ntp_host=...` whenever `INFO`
    /// logs are compiled in (`log::STATIC_MAX_LEVEL >= LevelFilter::Info`),
    /// falling back to a `WARN`-level probe under release `log-strip`.
    #[test]
    fn loopback_invalid_server_record_surfaces_as_ke_protocol() {
        let clock = SequentialReader::bind();

        // Positive control: a valid Server redirect succeeds and, whenever
        // INFO logging is compiled in (i.e. not stripped by default
        // `log-strip` in `--release` builds), emits `ntp_host=...` to the
        // captured `nts::ke` log stream.
        let valid_host = "ntp.positive-control.example";
        let valid_reply = serialize_message(&[
            Record::new(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            Record::new(
                true,
                RecordKind::AeadAlgorithm(vec![aead::AES_SIV_CMAC_256]),
            ),
            Record::new(false, RecordKind::NewCookie(Zeroizing::new(vec![0xAB; 16]))),
            Record::new(false, RecordKind::Server(valid_host.to_owned())),
            Record::new(true, RecordKind::EndOfMessage),
        ]);
        let (valid_port, valid_server) = spawn_raw_ke_reply_server(valid_reply);
        let valid_req = make_loopback_ke_request(valid_port, decode_hex(TEST_CA_DER_HEX));
        let (valid_res, valid_logs) = capture_thread_logs(|| perform_handshake(&valid_req, &clock));
        let outcome = valid_res.expect("valid Server redirect must succeed");
        assert_eq!(outcome.ntpv4_host, valid_host);
        if log::STATIC_MAX_LEVEL >= log::LevelFilter::Info {
            assert!(
                valid_logs.iter().any(|(level, target, msg)| {
                    *level == log::Level::Info
                        && target == "nts::ke"
                        && msg.contains(&format!("ntp_host={valid_host}"))
                }),
                "log capture positive control failed to observe nts::ke ntp_host={valid_host} in {valid_logs:?}",
            );
        } else if log::STATIC_MAX_LEVEL >= log::LevelFilter::Warn {
            // Under default `--release` `log-strip`, `INFO` logs are compiled
            // out; verify `capture_thread_logs` still captures `WARN` records
            // so any future `warn!`/`error!` leak before validation is caught.
            let (_, warn_logs) = capture_thread_logs(|| {
                log::warn!(target: "nts::ke", "capture-probe");
            });
            assert!(
                warn_logs.iter().any(|(level, target, msg)| {
                    *level == log::Level::Warn && target == "nts::ke" && msg == "capture-probe"
                }),
                "log capture WARN probe failed under release log-strip: {warn_logs:?}",
            );
        }
        valid_server
            .join()
            .expect("valid-server-record loopback server");

        // Negative regression: a Server redirect carrying a newline fails
        // with `InvalidServer` -> `KeProtocol` and never emits the sentinel
        // to the error string or captured logs.
        let bad_prefix = "ntp.example.test";
        let sentinel = "forged-log-sentinel=1";
        let bad_reply = serialize_message(&[
            Record::new(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            Record::new(
                true,
                RecordKind::AeadAlgorithm(vec![aead::AES_SIV_CMAC_256]),
            ),
            Record::new(false, RecordKind::NewCookie(Zeroizing::new(vec![0xAB; 16]))),
            Record::new(
                false,
                RecordKind::Server(format!("{bad_prefix}\n{sentinel}")),
            ),
            Record::new(true, RecordKind::EndOfMessage),
        ]);
        let (bad_port, bad_server) = spawn_raw_ke_reply_server(bad_reply);
        let bad_req = make_loopback_ke_request(bad_port, decode_hex(TEST_CA_DER_HEX));
        let (bad_res, bad_logs) = capture_thread_logs(|| perform_handshake(&bad_req, &clock));
        let err = bad_res.expect_err("newline in Server record must fail handshake");
        assert!(
            matches!(err.error, KeError::InvalidServer),
            "expected KeError::InvalidServer, got {err:?}",
        );
        assert!(
            bad_logs
                .iter()
                .all(|(_, _, msg)| !msg.contains(sentinel) && !msg.contains(bad_prefix)),
            "injected Server payload leaked into handshake logs: {bad_logs:?}",
        );
        assert!(
            bad_logs
                .iter()
                .filter(|(_, target, _)| {
                    target.starts_with("nts::") || target.starts_with("nts_rust")
                })
                .all(|(_, _, msg)| !msg.contains('\n') && !msg.contains("ntp_host=")),
            "unexpected nts log line emitted for invalid Server record: {bad_logs:?}",
        );
        match crate::api::nts::NtsError::from(err) {
            crate::api::nts::NtsError::KeProtocol {
                message,
                trust_backend,
            } => {
                assert!(!message.contains('\n'), "newline leaked: {message:?}");
                assert!(!message.contains(sentinel), "payload leaked: {message:?}");
                assert!(
                    !message.contains(bad_prefix),
                    "host prefix leaked: {message:?}"
                );
                assert_eq!(trust_backend, Some(crate::api::nts::TrustBackend::Custom));
            }
            other => {
                panic!("invalid Server record must map to NtsError::KeProtocol, got {other:?}")
            }
        }
        bad_server
            .join()
            .expect("invalid-server-record loopback server");
    }

    enum LoopbackPostReply {
        /// Flush the reply and immediately close TCP without TLS `close_notify`.
        DropWithoutCloseNotify,
        /// Flush the reply and keep the TLS/TCP stream open until signaled.
        HoldOpen(std::sync::mpsc::Receiver<()>),
        /// Flush the reply and send a clean TLS `close_notify`.
        CleanCloseNotify,
    }

    fn spawn_ke_reply_server_with_post_action(
        reply: Vec<u8>,
        post: LoopbackPostReply,
    ) -> (u16, std::thread::JoinHandle<()>) {
        let leaf_der = CertificateDer::from(decode_hex(TEST_LEAF_DER_HEX));
        let leaf_key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(decode_hex(TEST_LEAF_KEY_DER_HEX)));
        let mut server_cfg = ServerConfig::builder_with_provider(nts_crypto_provider())
            .with_protocol_versions(&[&TLS13])
            .expect("TLS 1.3 server config")
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der], leaf_key)
            .expect("test cert and key load");
        server_cfg.alpn_protocols = vec![ALPN_NTSKE.to_vec()];

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let handle = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("accept client");
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let mut conn = ServerConnection::new(Arc::new(server_cfg)).expect("server conn");
            {
                let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 256];
                loop {
                    let n = stream.read(&mut chunk).expect("read client KE request");
                    assert!(n > 0, "client closed before full KE request");
                    req_buf.extend_from_slice(&chunk[..n]);
                    if crate::nts::records::parse_message(&req_buf).is_ok() {
                        break;
                    }
                }
                stream.write_all(&reply).expect("write KE reply");
                stream.flush().expect("flush KE reply");
            }
            match post {
                LoopbackPostReply::DropWithoutCloseNotify => {
                    drop(tcp);
                }
                LoopbackPostReply::HoldOpen(release_rx) => {
                    release_rx
                        .recv_timeout(Duration::from_secs(10))
                        .expect("client must finish at End of Message before server closes TLS");
                    conn.send_close_notify();
                    let _ = conn.write_tls(&mut tcp);
                }
                LoopbackPostReply::CleanCloseNotify => {
                    conn.send_close_notify();
                    let _ = conn.write_tls(&mut tcp);
                }
            }
        });
        (port, handle)
    }

    fn valid_eom_ke_reply() -> Vec<u8> {
        serialize_message(&[
            Record::new(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            Record::new(
                true,
                RecordKind::AeadAlgorithm(vec![aead::AES_SIV_CMAC_256]),
            ),
            Record::new(false, RecordKind::NewCookie(Zeroizing::new(vec![0x5A; 16]))),
            Record::new(true, RecordKind::EndOfMessage),
        ])
    }

    /// `nts-lge4.7` repro #1: a server that sends a complete NTS-KE response
    /// ending in `EndOfMessage` and drops TCP without TLS `close_notify` must
    /// succeed promptly instead of failing with `UnexpectedEof`.
    #[test]
    fn loopback_eom_succeeds_when_peer_drops_tcp_without_close_notify() {
        let (port, server) = spawn_ke_reply_server_with_post_action(
            valid_eom_ke_reply(),
            LoopbackPostReply::DropWithoutCloseNotify,
        );
        let clock = SequentialReader::bind();
        let req = make_loopback_ke_request(port, decode_hex(TEST_CA_DER_HEX));
        let outcome = perform_handshake(&req, &clock)
            .expect("complete EOM response must succeed without peer close_notify");
        assert_eq!(outcome.aead_id, aead::AES_SIV_CMAC_256);
        assert_eq!(outcome.cookies.len(), 1);
        assert_eq!(outcome.cookies[0].as_slice(), &[0x5A; 16]);
        server.join().expect("drop-without-close-notify server");
    }

    /// `nts-lge4.7` repro #2: a server that sends a complete NTS-KE response
    /// ending in `EndOfMessage` and keeps the TLS connection open must still
    /// succeed promptly instead of stalling until `KeRecordIo` timeout.
    #[test]
    fn loopback_eom_succeeds_promptly_when_peer_holds_connection_open() {
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (port, server) = spawn_ke_reply_server_with_post_action(
            valid_eom_ke_reply(),
            LoopbackPostReply::HoldOpen(release_rx),
        );
        let clock = SequentialReader::bind();
        let req = make_loopback_ke_request(port, decode_hex(TEST_CA_DER_HEX));
        let outcome = perform_handshake(&req, &clock)
            .expect("complete EOM response must return before peer closes TLS");
        assert_eq!(outcome.aead_id, aead::AES_SIV_CMAC_256);
        assert_eq!(outcome.cookies.len(), 1);
        // Only now release the server thread — proving `perform_handshake`
        // returned while the peer was still holding TLS open.
        release_tx
            .send(())
            .expect("server must still be holding the connection open");
        server.join().expect("hold-open server");
    }

    /// `nts-lge4.7`: truncated responses (with or without `close_notify`) and
    /// trailing bytes sent after `EndOfMessage` in the same TLS record must
    /// still fail the handshake.
    #[test]
    fn loopback_eom_still_rejects_truncated_and_trailing_byte_responses() {
        let clock = SequentialReader::bind();
        let complete = valid_eom_ke_reply();
        let truncated = complete[..complete.len() - 4].to_vec();

        // 1. Truncated response + TCP drop without close_notify -> I/O error.
        let (p1, s1) = spawn_ke_reply_server_with_post_action(
            truncated.clone(),
            LoopbackPostReply::DropWithoutCloseNotify,
        );
        let err1 = perform_handshake(
            &make_loopback_ke_request(p1, decode_hex(TEST_CA_DER_HEX)),
            &clock,
        )
        .expect_err("truncated response without close_notify must fail");
        assert!(
            matches!(err1.error, KeError::Io(_)),
            "expected KeError::Io for abrupt truncated stream, got {err1:?}",
        );
        s1.join().expect("truncated drop server");

        // 2. Truncated response + clean close_notify -> MissingTerminator.
        let (p2, s2) =
            spawn_ke_reply_server_with_post_action(truncated, LoopbackPostReply::CleanCloseNotify);
        let err2 = perform_handshake(
            &make_loopback_ke_request(p2, decode_hex(TEST_CA_DER_HEX)),
            &clock,
        )
        .expect_err("truncated response with close_notify must fail");
        assert!(
            matches!(err2.error, KeError::Codec(CodecError::MissingTerminator)),
            "expected MissingTerminator, got {err2:?}",
        );
        s2.join().expect("truncated close_notify server");

        // 3. Trailing bytes after EndOfMessage in the same TLS write -> BodyLengthMismatch.
        let mut with_trailing = complete;
        with_trailing.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (p3, s3) = spawn_ke_reply_server_with_post_action(
            with_trailing,
            LoopbackPostReply::HoldOpen(release_rx),
        );
        let err3 = perform_handshake(
            &make_loopback_ke_request(p3, decode_hex(TEST_CA_DER_HEX)),
            &clock,
        )
        .expect_err("trailing bytes after EOM in same read must fail");
        assert!(
            matches!(
                err3.error,
                KeError::Codec(CodecError::BodyLengthMismatch {
                    actual: 4,
                    expected: 0,
                })
            ),
            "expected BodyLengthMismatch, got {err3:?}",
        );
        release_tx
            .send(())
            .expect("trailing-bytes server must still be holding TLS open");
        s3.join().expect("trailing-bytes server");
    }
}
