use super::*;
use crate::nts::records::aead as aead_ids;

fn test_spec(host: impl Into<String>, port: u16) -> NtsServerSpec {
    NtsServerSpec {
        host: host.into(),
        port,
    }
}

fn spec_4460(host: impl Into<String>) -> NtsServerSpec {
    test_spec(host, 4460)
}

/// Raw reader that answers each call with the next offset, in
/// nanoseconds past a fixed second, and panics once the script runs out
/// so a test cannot pass on a read it did not plan for.
fn scripted_clock<const N: usize>(
    nanos: [i64; N],
) -> impl FnMut() -> Result<crate::nts::boottime::RawSample, ClockFault> + 'static {
    let mut nanos = nanos.into_iter();
    move || {
        Ok(crate::nts::boottime::RawSample::Linux {
            sec: 100,
            nsec: nanos.next().expect("clock read beyond the script"),
        })
    }
}

mod worker_budget {
    use super::*;

    #[test]
    fn worker_budget_counts_queue_time_and_does_not_reanchor_on_admission() {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};
        let _shared = test_sync::shared();
        let mut nanos = [0, 20_000_000, 59_999_000].into_iter();
        with_raw_override(
            move || {
                Ok(RawSample::Linux {
                    sec: 100,
                    nsec: nanos.next().unwrap(),
                })
            },
            || {
                let budget = NtsWorkerBudget::new(60).unwrap();
                assert_eq!(budget.pending_micros().unwrap(), Some(40_000));
                let clock = SequentialReader::bind();
                let deadline = CallBudget::Queued(&budget).admit(&clock).unwrap();
                assert_eq!(deadline.micros(), 100_060_000);
                assert_eq!(budget.pending_micros().unwrap(), None);
            },
        );
    }

    #[test]
    fn worker_budget_rejects_expired_work_with_or_without_the_dart_timer() {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};
        let _shared = test_sync::shared();
        for poll in [false, true] {
            for elapsed in [60_000_000, 61_000_000] {
                let mut nanos = [0, elapsed].into_iter();
                with_raw_override(
                    move || {
                        Ok(RawSample::Linux {
                            sec: 100,
                            nsec: nanos.next().unwrap(),
                        })
                    },
                    || {
                        let budget = NtsWorkerBudget::new(60).unwrap();
                        if poll {
                            assert_eq!(budget.pending_micros().unwrap(), Some(0));
                        }
                        let spec = spec_4460("127.0.0.1");
                        let result = budget.warm_cookies_default(spec, 1, None);
                        assert!(matches!(
                            result,
                            Err(NtsError::Timeout {
                                phase: TimeoutPhase::BridgeSaturation,
                                trust_backend: None,
                            })
                        ));
                    },
                );
            }
        }
    }

    fn admission_regression(err: &NtsError, previous: i64, observed: i64) -> bool {
        matches!(
            err,
            NtsError::ClockFault {
                stage: ClockFaultStage::Admission,
                fault: NtsClockFault::Regression { previous: p, observed: o },
                ..
            } if *p == previous && *o == observed
        )
    }

    #[test]
    fn worker_budget_rejects_a_backwards_poll_that_stays_above_the_anchor() {
        use crate::nts::boottime::{test_sync, with_raw_override};
        // A regression advances the process-wide clock generation.
        let _exclusive = test_sync::exclusive();
        // 60 ms budget polled at +40 ms and then at +20 ms: both are above
        // the +0 ms anchor, but the second is below what the first saw. It
        // must not read as a longer remainder (20 ms, then 40 ms).
        with_raw_override(scripted_clock([0, 40_000_000, 20_000_000]), || {
            let budget = NtsWorkerBudget::new(60).unwrap();
            assert_eq!(budget.pending_micros().unwrap(), Some(20_000));
            let err = budget.pending_micros().unwrap_err();
            assert!(admission_regression(&err, 100_040_000, 100_020_000));
            // The faulted poll retired the call: it neither reports a
            // remainder nor reads the clock again, and the worker that
            // dequeues it later is refused without touching the network.
            assert_eq!(budget.pending_micros().unwrap(), None);
            let spec = spec_4460("127.0.0.1");
            assert!(matches!(
                budget.query_default(spec, 1, None),
                Err(NtsError::Timeout {
                    phase: TimeoutPhase::BridgeSaturation,
                    trust_backend: None,
                })
            ));
        });
    }

    #[test]
    fn worker_admission_rejects_a_backwards_step_after_a_poll_above_the_anchor() {
        use crate::nts::boottime::{test_sync, with_raw_override};
        let _exclusive = test_sync::exclusive();
        // The poll and the worker take different readers; the hand-off must
        // carry the poll's history. Reading +20 ms at admission would
        // otherwise leave 40 ms and start work on a regressed timeline.
        with_raw_override(scripted_clock([0, 40_000_000, 20_000_000]), || {
            let budget = NtsWorkerBudget::new(60).unwrap();
            assert_eq!(budget.pending_micros().unwrap(), Some(20_000));
            let worker = SequentialReader::bind();
            let err = CallBudget::Queued(&budget).admit(&worker).unwrap_err();
            assert!(admission_regression(&err, 100_040_000, 100_020_000));
            // Claimed by the failed admission, so nothing can revive it.
            assert_eq!(budget.pending_micros().unwrap(), None);
            let retry = SequentialReader::bind();
            assert!(matches!(
                CallBudget::Queued(&budget).admit(&retry),
                Err(NtsError::Timeout {
                    phase: TimeoutPhase::BridgeSaturation,
                    trust_backend: None,
                })
            ));
        });
    }

    #[test]
    fn worker_budget_refuses_a_stale_generation_without_reading_the_source() {
        use crate::nts::boottime::{
            generation, invalidate_generation, test_sync, with_raw_override, RawSample,
        };
        use std::{cell::Cell, rc::Rc};
        let _exclusive = test_sync::exclusive();
        let reads = Rc::new(Cell::new(0u32));
        let counted = Rc::clone(&reads);
        with_raw_override(
            move || {
                counted.set(counted.get() + 1);
                // Only the two constructions below may read the source. Any
                // later read is a source fault, and a fault retires whichever
                // generation is live.
                if counted.get() <= 2 {
                    Ok(RawSample::Linux { sec: 100, nsec: 0 })
                } else {
                    Err(ClockFault::SyscallFailed { errno: 5 })
                }
            },
            || {
                let polled = NtsWorkerBudget::new(60).unwrap();
                let admitted = NtsWorkerBudget::new(60).unwrap();
                let anchored = polled.started.generation();
                // A bridge reset while both jobs sit in the native queue.
                let live = invalidate_generation();
                assert_ne!(live, anchored);
                let stale = |err: &NtsError| {
                    matches!(
                        err,
                        NtsError::ClockFault {
                            stage: ClockFaultStage::Admission,
                            fault: NtsClockFault::GenerationChanged { expected, observed },
                            generation,
                            ..
                        } if *expected == anchored && *observed == live && *generation == anchored
                    )
                };
                // The timer's poll binds a reader to the live generation.
                let err = polled.pending_micros().unwrap_err();
                assert!(stale(&err), "{err:?}");
                // So does the worker that finally dequeues the job.
                let worker = SequentialReader::bind();
                assert_eq!(worker.generation(), live);
                let err = CallBudget::Queued(&admitted).admit(&worker).unwrap_err();
                assert!(stale(&err), "{err:?}");
                // Neither touched the source, so neither could retire the new
                // generation, and both calls stay retired.
                assert_eq!(reads.get(), 2);
                assert_eq!(generation(), live);
                assert_eq!(polled.pending_micros().unwrap(), None);
                assert_eq!(admitted.pending_micros().unwrap(), None);
            },
        );
    }

    #[test]
    fn worker_budget_rejects_a_reading_below_the_anchor() {
        use crate::nts::boottime::{test_sync, with_raw_override};
        let _exclusive = test_sync::exclusive();
        with_raw_override(scripted_clock([30_000_000, 10_000_000]), || {
            let budget = NtsWorkerBudget::new(60).unwrap();
            let err = budget.pending_micros().unwrap_err();
            assert!(admission_regression(&err, 100_030_000, 100_010_000));
            assert_eq!(budget.pending_micros().unwrap(), None);
        });
    }

    #[test]
    fn worker_budget_accepts_equal_readings_across_polls_and_admission() {
        use crate::nts::boottime::{test_sync, with_raw_override};
        let _shared = test_sync::shared();
        with_raw_override(
            scripted_clock([0, 40_000_000, 40_000_000, 40_000_000]),
            || {
                let budget = NtsWorkerBudget::new(60).unwrap();
                assert_eq!(budget.pending_micros().unwrap(), Some(20_000));
                assert_eq!(budget.pending_micros().unwrap(), Some(20_000));
                let worker = SequentialReader::bind();
                let deadline = CallBudget::Queued(&budget).admit(&worker).unwrap();
                assert_eq!(deadline.micros(), 100_060_000);
                assert_eq!(budget.pending_micros().unwrap(), None);
            },
        );
    }

    #[test]
    fn worker_admission_waits_for_a_poll_that_already_passed_the_claim_check() {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};
        use std::sync::{atomic::Ordering, mpsc, Arc};
        use std::time::Duration;
        let _shared = test_sync::shared();
        let (budget_tx, budget_rx) = mpsc::channel();
        let (reading_tx, reading_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (admitted_tx, admitted_rx) = mpsc::channel::<()>();
        // The poll runs on its own thread so its raw reader can park mid-read.
        let poller = std::thread::spawn(move || {
            let mut reads = 0;
            with_raw_override(
                move || {
                    reads += 1;
                    match reads {
                        1 => Ok(RawSample::Linux { sec: 100, nsec: 0 }),
                        2 => {
                            // Past the claim check, inside the read.
                            reading_tx.send(()).unwrap();
                            release_rx.recv().unwrap();
                            Ok(RawSample::Linux {
                                sec: 100,
                                nsec: 20_000_000,
                            })
                        }
                        _ => panic!("a poll read the clock after the worker's hand-off"),
                    }
                },
                || {
                    let budget = Arc::new(NtsWorkerBudget::new(60).unwrap());
                    budget_tx.send(Arc::clone(&budget)).unwrap();
                    let first = budget.pending_micros().unwrap();
                    admitted_rx.recv().unwrap();
                    (first, budget.pending_micros().unwrap())
                },
            )
        });
        let budget = budget_rx.recv().unwrap();
        reading_rx.recv().unwrap();
        let worker = {
            let budget = Arc::clone(&budget);
            // The raw-reader seam is per thread, so the worker gets its own
            // script: a reading past the 60 ms deadline. Neither thread touches
            // the real boot clock, so the test cannot depend on host uptime.
            std::thread::spawn(move || {
                with_raw_override(scripted_clock([100_000_000]), || {
                    let clock = SequentialReader::bind();
                    CallBudget::Queued(&budget).admit(&clock).map(|_| ())
                })
            })
        };
        // Admission may not claim between a poll's check and its read, or that
        // reading would land after the hand-off, where the worker's own reader
        // never sees it.
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !budget.claimed.load(Ordering::Acquire),
            "admission claimed the call while a poll was mid-read"
        );
        release_tx.send(()).unwrap();
        // Its scripted reading is past the deadline, so it ends in a timeout.
        // Only the ordering is under test.
        assert!(matches!(
            worker.join().unwrap(),
            Err(NtsError::Timeout {
                phase: TimeoutPhase::BridgeSaturation,
                ..
            })
        ));
        assert!(budget.claimed.load(Ordering::Acquire));
        admitted_tx.send(()).unwrap();
        // The poll that read first still reports its remainder; once admission
        // has claimed the call, a later poll hands over without reading.
        assert_eq!(poller.join().unwrap(), (Some(40_000), None));
    }

    #[test]
    fn worker_budget_polls_from_many_threads_never_report_a_false_regression() {
        use crate::nts::boottime::test_sync;
        let _shared = test_sync::shared();
        let budget = NtsWorkerBudget::new(u32::MAX).unwrap();
        // Readers on different threads must publish readings in the order
        // they were taken, or the shared history reports a regression the
        // clock never had. Every poll here races the other threads' polls.
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..2_000 {
                        assert!(matches!(budget.pending_micros(), Ok(Some(_))));
                    }
                });
            }
        });
    }
}

mod validation {
    use super::*;

    #[test]
    fn validate_rejects_empty_host() {
        let err = validate(&spec_4460(String::new())).unwrap_err();
        assert!(matches!(err, NtsError::InvalidSpec(_)), "got {err:?}");
    }

    #[test]
    fn validate_rejects_zero_port() {
        let err = validate(&test_spec("h", 0)).unwrap_err();
        assert!(matches!(err, NtsError::InvalidSpec(_)), "got {err:?}");
    }

    /// A host the TLS layer cannot use as a server name is bad caller input,
    /// the same class as an empty host, and is `InvalidSpec` up front rather
    /// than a `KeProtocol` failure after the handshake has started.
    #[test]
    fn validate_rejects_a_host_that_is_not_a_valid_tls_server_name() {
        let too_long_label = format!("{}.example.com", "a".repeat(64));
        for host in [
            "bad host",
            " ",
            " example.com",
            "example.com ",
            "http://example.com",
            "example.com:4460",
            "[::1]",
            "a..b",
            "-lead.com",
            "b\u{fc}cher.de",
            "tab\there",
            too_long_label.as_str(),
        ] {
            let err = validate(&spec_4460(host.to_owned())).unwrap_err();
            match err {
                NtsError::InvalidSpec(m) => {
                    assert_eq!(m, INVALID_HOST_MESSAGE, "{host:?}");
                    assert!(m.contains("valid TLS server name"), "{m}");
                    assert!(
                        m.contains("punycode"),
                        "say how to fix a non-ASCII name: {m}"
                    );
                }
                other => panic!("{host:?}: expected InvalidSpec, got {other:?}"),
            }
        }
    }

    /// Everything a real NTS-KE server can be reached by must still pass,
    /// including shapes that look odd but that the TLS layer accepts.
    #[test]
    fn validate_accepts_hosts_the_tls_layer_accepts() {
        let longest_label = format!("{}.example.com", "a".repeat(63));
        for host in [
            "time.cloudflare.com",
            "UPPER.Example.COM",
            "localhost",
            "a",
            "example.com.",
            "xn--bcher-kva.de",
            "host_with_underscore",
            "127.0.0.1",
            "::1",
            "2001:db8::1",
            longest_label.as_str(),
        ] {
            validate(&spec_4460(host.to_owned()))
                .unwrap_or_else(|e| panic!("{host:?} must be accepted: {e:?}"));
        }
    }

    /// `validate` must refuse exactly the hosts the handshake refuses. The
    /// handshake builds its server name with `ServerName::try_from`, and so
    /// does `validate`, so the two verdicts cannot diverge; this pins that
    /// across the awkward shapes so a future change to either side is caught.
    #[test]
    fn validate_agrees_with_the_handshake_server_name_parser() {
        let long_label = format!("{}.example.com", "a".repeat(64));
        let hosts = [
            "time.cloudflare.com",
            "127.0.0.1",
            "::1",
            "[::1]",
            "bad host",
            "example.com.",
            "a..b",
            "-lead.com",
            "trail-.com",
            "host_with_underscore",
            "http://example.com",
            "example.com:4460",
            "b\u{fc}cher.de",
            "xn--bcher-kva.de",
            "999.1.1.1",
            "1.2.3",
            "UPPER.Example.COM",
            "tab\there",
            long_label.as_str(),
        ];
        for host in hosts {
            let validated = validate(&spec_4460(host.to_owned())).is_ok();
            let handshake_accepts = ServerName::try_from(host).is_ok();
            assert_eq!(validated, handshake_accepts, "{host:?}");
        }
    }

    /// Both entry points classify it as `InvalidSpec` and leave no cache entry.
    /// (That the check runs first, rather than being mapped late by the
    /// handshake, is pinned by the cached-session test below.)
    #[test]
    fn query_and_warm_report_an_invalid_host_as_invalid_spec() {
        let table = SessionTable::new();
        let spec = || spec_4460("bad host");
        let policy = || HandshakePolicy::standard(KeTrustMode::BundledOnly);

        match super::nts_query_inner(&table, spec(), 1000, 1, policy(), false, None) {
            Err(NtsError::InvalidSpec(m)) => assert_eq!(m, INVALID_HOST_MESSAGE),
            other => panic!("query: expected InvalidSpec, got {other:?}"),
        }
        match super::nts_warm_cookies_inner(&table, spec(), 1000, 1, policy(), false, None) {
            Err(NtsError::InvalidSpec(m)) => assert_eq!(m, INVALID_HOST_MESSAGE),
            other => panic!("warm: expected InvalidSpec, got {other:?}"),
        }
        assert!(
            table.map.lock().unwrap().is_empty(),
            "an invalid host must not leave a session-table entry"
        );
    }

    /// The check runs before the session cache is consulted, so a bad host
    /// can never be served from, or reach, an established session. A cache
    /// entry cannot exist for such a host in practice; planting one is how
    /// to tell "rejected up front" from "rejected later by the handshake",
    /// because the late path would have found it and carried on.
    #[test]
    fn an_invalid_host_is_rejected_before_the_session_cache_is_consulted() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = SessionTable::new();
        let host = "bad host";
        let spec = || spec_4460(host.to_owned());
        table.install(
            &spec(),
            make_test_session_with_cookies(host, 4460, next_session_generation(), 1),
        );
        let policy = || HandshakePolicy::standard(KeTrustMode::BundledOnly);

        match super::nts_query_inner(&table, spec(), 1000, 1, policy(), false, None) {
            Err(NtsError::InvalidSpec(m)) => assert_eq!(m, INVALID_HOST_MESSAGE),
            other => panic!("query: expected InvalidSpec before the cache, got {other:?}"),
        }
        match super::nts_warm_cookies_inner(&table, spec(), 1000, 1, policy(), false, None) {
            Err(NtsError::InvalidSpec(m)) => assert_eq!(m, INVALID_HOST_MESSAGE),
            other => panic!("warm: expected InvalidSpec before the cache, got {other:?}"),
        }
    }

    #[test]
    fn nts_client_rejects_an_invalid_host_via_validate() {
        let client = NtsClient::new();
        let spec = spec_4460("http://example.com");
        match client.query(spec, 1000, 1, None) {
            Err(NtsError::InvalidSpec(m)) => assert_eq!(m, INVALID_HOST_MESSAGE),
            other => panic!("expected InvalidSpec, got {other:?}"),
        }
    }

    /// A caller that reaches the handshake without `validate` still gets the
    /// same classification, not `KeProtocol`.
    #[test]
    fn handshake_time_invalid_server_name_maps_to_invalid_spec() {
        match NtsError::from(KeError::InvalidServerName) {
            NtsError::InvalidSpec(m) => assert_eq!(m, INVALID_HOST_MESSAGE),
            other => panic!("expected InvalidSpec, got {other:?}"),
        }
    }

    /// Unlike `KeError::InvalidServerName` (bad caller input -> `InvalidSpec`),
    /// a malformed `Server` redirect record sent by the NTS-KE server is a
    /// server protocol violation and must map to `NtsError::KeProtocol` with
    /// trust-backend attribution, before any NTP resolution or I/O.
    #[test]
    fn invalid_server_record_maps_to_ke_protocol_before_ntp_io() {
        use crate::nts::ke::tests::loopback_preferred_aeads::{
            spawn_raw_ke_reply_server, test_ca_der, TEST_VERIFY_TIME_MS,
        };
        use crate::nts::records::aead::AES_SIV_CMAC_256;
        use crate::nts::records::{serialize_message, Record, RecordKind, NEXT_PROTO_NTPV4};

        match NtsError::from(KeError::InvalidServer) {
            NtsError::KeProtocol {
                message,
                trust_backend: None,
                cert_reason: None,
            } => {
                assert!(message.contains("§4.1.7"), "{message}");
            }
            other => panic!("expected KeProtocol, got {other:?}"),
        }

        let reply = serialize_message(&[
            Record::new(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            Record::new(true, RecordKind::AeadAlgorithm(vec![AES_SIV_CMAC_256])),
            Record::new(
                false,
                RecordKind::NewCookie(zeroize::Zeroizing::new(vec![0xCC; 16])),
            ),
            Record::new(
                false,
                RecordKind::Server("ntp.example.test\nforged=1".to_owned()),
            ),
            Record::new(true, RecordKind::EndOfMessage),
        ]);
        let (port, server) = spawn_raw_ke_reply_server(reply);

        let table = SessionTable::new();
        let spec = test_spec("127.0.0.1", port);
        let policy = HandshakePolicy::standard(TrustMode::Custom(test_ca_der()).into());
        let res = nts_query_inner_using(
            &table,
            spec,
            5_000,
            64,
            policy,
            false,
            Some(VerificationTime::Exact(TEST_VERIFY_TIME_MS)),
            |_host, _port| panic!("NTP DNS lookup must not run after an invalid Server record"),
        );
        match res {
            Err(NtsError::KeProtocol {
                message,
                trust_backend,
                cert_reason: None,
            }) => {
                assert!(!message.contains('\n'), "newline leaked: {message:?}");
                assert!(!message.contains("forged"), "payload leaked: {message:?}");
                assert_eq!(trust_backend, Some(TrustBackend::Custom));
            }
            other => panic!("expected KeProtocol before NTP I/O, got {other:?}"),
        }
        assert!(
            lock_recover(&table.map).is_empty(),
            "invalid Server record must not install a cached session"
        );
        server.join().expect("server thread");
    }

    /// `ntsWarmCookies` / `NtsClient.warmCookies` must also reject a malformed
    /// RFC 8915 §4.1.7 `Server` record as `NtsError::KeProtocol` with
    /// `trust_backend` attached, zero leaked payload bytes, and no cached
    /// session installed.
    #[test]
    fn warm_cookies_invalid_server_record_maps_to_ke_protocol() {
        use crate::nts::ke::tests::loopback_preferred_aeads::{
            spawn_raw_ke_reply_server, test_ca_der, TEST_VERIFY_TIME_MS,
        };
        use crate::nts::records::aead::AES_SIV_CMAC_256;
        use crate::nts::records::{serialize_message, Record, RecordKind, NEXT_PROTO_NTPV4};

        let reply = serialize_message(&[
            Record::new(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            Record::new(true, RecordKind::AeadAlgorithm(vec![AES_SIV_CMAC_256])),
            Record::new(
                false,
                RecordKind::NewCookie(zeroize::Zeroizing::new(vec![0xCC; 16])),
            ),
            Record::new(
                false,
                RecordKind::Server("ntp.example.test\nforged=1".to_owned()),
            ),
            Record::new(true, RecordKind::EndOfMessage),
        ]);
        let (port, server) = spawn_raw_ke_reply_server(reply);

        let table = SessionTable::new();
        let spec = test_spec("127.0.0.1", port);
        let policy = HandshakePolicy::standard(TrustMode::Custom(test_ca_der()).into());
        let res = nts_warm_cookies_inner(
            &table,
            spec,
            5_000,
            64,
            policy,
            false,
            Some(VerificationTime::Exact(TEST_VERIFY_TIME_MS)),
        );
        match res {
            Err(NtsError::KeProtocol {
                message,
                trust_backend,
                cert_reason: None,
            }) => {
                assert!(!message.contains('\n'), "newline leaked: {message:?}");
                assert!(!message.contains("forged"), "payload leaked: {message:?}");
                assert!(
                    !message.contains("ntp.example.test"),
                    "host prefix leaked: {message:?}"
                );
                assert_eq!(trust_backend, Some(TrustBackend::Custom));
            }
            other => panic!("expected KeProtocol from warm_cookies, got {other:?}"),
        }
        assert!(
            lock_recover(&table.map).is_empty(),
            "invalid Server record must not install a cached session during warm_cookies"
        );
        server.join().expect("server thread");
    }

    /// End-to-end loopback regression for the 254-byte absolute FQDN boundary
    /// (255 DNS wire octets per RFC 1035 §2.3.4): `nts_query_inner_using` must
    /// accept the redirect, cache the session, and pass the exact 254-byte host
    /// with its trailing root dot verbatim to the NTP DNS lookup closure.
    #[test]
    fn max_length_absolute_fqdn_server_record_reaches_ntp_lookup_verbatim() {
        use crate::nts::ke::tests::loopback_preferred_aeads::{
            spawn_raw_ke_reply_server, test_ca_der, TEST_VERIFY_TIME_MS,
        };
        use crate::nts::records::aead::AES_SIV_CMAC_256;
        use crate::nts::records::{serialize_message, Record, RecordKind, NEXT_PROTO_NTPV4};

        let max_abs_fqdn = format!(
            "{}.{}.{}.{}.",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        );
        assert_eq!(max_abs_fqdn.len(), 254);

        let reply = serialize_message(&[
            Record::new(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            Record::new(true, RecordKind::AeadAlgorithm(vec![AES_SIV_CMAC_256])),
            Record::new(
                false,
                RecordKind::NewCookie(zeroize::Zeroizing::new(vec![0xDD; 16])),
            ),
            Record::new(false, RecordKind::Server(max_abs_fqdn.clone())),
            Record::new(false, RecordKind::Port(4123)),
            Record::new(true, RecordKind::EndOfMessage),
        ]);
        let (port, server) = spawn_raw_ke_reply_server(reply);

        let observed: Arc<Mutex<Option<(String, u16)>>> = Arc::new(Mutex::new(None));
        let observed_for_lookup = Arc::clone(&observed);
        let table = SessionTable::new();
        let spec = test_spec("127.0.0.1", port);
        let policy = HandshakePolicy::standard(TrustMode::Custom(test_ca_der()).into());
        let res = nts_query_inner_using(
            &table,
            spec,
            5_000,
            64,
            policy,
            false,
            Some(VerificationTime::Exact(TEST_VERIFY_TIME_MS)),
            move |host, ntp_port| {
                *lock_recover(&observed_for_lookup) = Some((host.to_owned(), ntp_port));
                Err(std::io::Error::other(
                    "stop after capturing redirected NTP host",
                ))
            },
        );
        match res {
            Err(NtsError::Network { trust_backend, .. }) => {
                assert_eq!(trust_backend, Some(TrustBackend::Custom));
            }
            other => {
                panic!("expected Network error from injected NTP lookup closure, got {other:?}")
            }
        }
        assert_eq!(
            *lock_recover(&observed),
            Some((max_abs_fqdn.clone(), 4123)),
            "254-byte absolute FQDN redirect must reach NTP lookup with trailing dot preserved",
        );
        let cached_hosts: Vec<String> = lock_recover(&table.map)
            .values()
            .map(|s| s.ntpv4_host.clone())
            .collect();
        assert_eq!(cached_hosts, vec![max_abs_fqdn]);
        server.join().expect("server thread");
    }

    /// End-to-end loopback regression for RFC 8915 §4.1.7 (`nts-lge4.10` /
    /// `NTS-264`): NTPv4 Server Negotiation domain names must be treated as
    /// FQDNs at DNS lookup time (appending a trailing `.` when absent so OS
    /// resolver search lists cannot redirect them), while already-dotted FQDNs
    /// and IPv4/IPv6 literals are looked up verbatim and the cached
    /// `Session.ntpv4_host` always keeps the server's value unchanged.
    #[test]
    fn server_record_resolution_follows_rfc8915_fqdn_rules() {
        use crate::nts::ke::tests::loopback_preferred_aeads::{
            spawn_raw_ke_reply_server, test_ca_der, TEST_VERIFY_TIME_MS,
        };
        use crate::nts::records::aead::AES_SIV_CMAC_256;
        use crate::nts::records::{serialize_message, Record, RecordKind, NEXT_PROTO_NTPV4};

        let cases = [
            ("ntp.redirect.example", "ntp.redirect.example."),
            ("ntp", "ntp."),
            ("ntp.redirect.example.", "ntp.redirect.example."),
            ("192.0.2.42", "192.0.2.42"),
            ("2001:db8::42", "2001:db8::42"),
        ];
        for (server_record, expected_lookup_host) in cases {
            let reply = serialize_message(&[
                Record::new(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
                Record::new(true, RecordKind::AeadAlgorithm(vec![AES_SIV_CMAC_256])),
                Record::new(
                    false,
                    RecordKind::NewCookie(zeroize::Zeroizing::new(vec![0xCC; 16])),
                ),
                Record::new(false, RecordKind::Server(server_record.to_owned())),
                Record::new(false, RecordKind::Port(4123)),
                Record::new(true, RecordKind::EndOfMessage),
            ]);
            let (port, server) = spawn_raw_ke_reply_server(reply);

            let observed: Arc<Mutex<Option<(String, u16)>>> = Arc::new(Mutex::new(None));
            let observed_for_lookup = Arc::clone(&observed);
            let table = SessionTable::new();
            let spec = test_spec("127.0.0.1", port);
            let policy = HandshakePolicy::standard(TrustMode::Custom(test_ca_der()).into());
            let res = nts_query_inner_using(
                &table,
                spec,
                5_000,
                64,
                policy,
                false,
                Some(VerificationTime::Exact(TEST_VERIFY_TIME_MS)),
                move |host, ntp_port| {
                    *lock_recover(&observed_for_lookup) = Some((host.to_owned(), ntp_port));
                    Err(std::io::Error::other(
                        "stop after capturing redirected NTP host",
                    ))
                },
            );
            match res {
                Err(NtsError::Network {
                    message,
                    trust_backend,
                    cause,
                }) => {
                    assert_eq!(trust_backend, Some(TrustBackend::Custom));
                    assert_eq!(cause, NetworkErrorCause::DnsFailure);
                    assert!(
                    message.contains(&format!("{server_record}:4123")),
                    "error message should preserve canonical server record {server_record}: {message}",
                );
                }
                other => {
                    panic!(
                    "expected Network error from injected NTP lookup for {server_record}, got {other:?}"
                )
                }
            }
            assert_eq!(
                *lock_recover(&observed),
                Some((expected_lookup_host.to_owned(), 4123)),
                "Server record {server_record:?} must resolve as {expected_lookup_host:?}",
            );
            let cached_hosts: Vec<String> = lock_recover(&table.map)
                .values()
                .map(|s| s.ntpv4_host.clone())
                .collect();
            assert_eq!(
                cached_hosts,
                vec![server_record.to_owned()],
                "cached ntpv4_host must remain unchanged for {server_record:?}",
            );
            server.join().expect("server thread");
        }
    }

    /// Unit pins for [`ntp_lookup_host`] (RFC 8915 §4.1.7): Server-record
    /// domain names get a trailing `.` unless already dotted or an IP literal;
    /// non-Server-record fallback lookups always pass through unchanged.
    #[test]
    fn ntp_lookup_host_appends_trailing_dot_only_for_server_record_domain_names() {
        use std::borrow::Cow;

        assert_eq!(
            ntp_lookup_host("ntp.example.com", true),
            Cow::Owned::<str>("ntp.example.com.".to_owned()),
        );
        assert_eq!(
            ntp_lookup_host("ntp", true),
            Cow::Owned::<str>("ntp.".to_owned()),
        );
        let max_253 = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        );
        assert_eq!(max_253.len(), 253);
        let fqdn_254 = format!("{max_253}.");
        assert_eq!(
            ntp_lookup_host(&max_253, true),
            Cow::Owned::<str>(fqdn_254.clone()),
        );
        assert!(matches!(
            ntp_lookup_host(&fqdn_254, true),
            Cow::Borrowed(s) if s == fqdn_254
        ));
        for verbatim_from_server in ["ntp.example.com.", "192.0.2.1", "2001:db8::1", "::1", ""] {
            assert!(
                matches!(
                    ntp_lookup_host(verbatim_from_server, true),
                    Cow::Borrowed(s) if s == verbatim_from_server
                ),
                "expected borrowed verbatim host for {verbatim_from_server:?}",
            );
        }
        for verbatim_non_server in ["localhost", "ntp.example.com", "127.0.0.1", "::1"] {
            assert!(
                matches!(
                    ntp_lookup_host(verbatim_non_server, false),
                    Cow::Borrowed(s) if s == verbatim_non_server
                ),
                "non-Server-record lookup must stay verbatim for {verbatim_non_server:?}",
            );
        }
    }

    /// `None` and any in-range non-negative epoch-ms value for both `Exact`
    /// and `AtLeast` must pass `validate_verification_time`. The year-9999
    /// ceiling is inclusive.
    #[test]
    fn validate_verification_time_accepts_none_and_in_range_variants() {
        assert_eq!(validate_verification_time(None).unwrap(), None);
        for ms in [0, 1_700_000_000_000, MAX_VERIFICATION_TIME_MS] {
            assert_eq!(
                validate_verification_time(Some(VerificationTime::Exact(ms))).unwrap(),
                Some(VerificationTimePolicy::Exact(UnixTime::since_unix_epoch(
                    Duration::from_secs((ms as u64) / 1000)
                ))),
            );
            assert_eq!(
                validate_verification_time(Some(VerificationTime::AtLeast(ms))).unwrap(),
                Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
                    Duration::from_secs((ms as u64).div_ceil(1000))
                ))),
            );
        }
    }

    /// Sub-second millisecond handling: `Exact` truncates down to whole
    /// seconds (historic behaviour), whereas `AtLeast` rounds UP to whole
    /// seconds so `effective_now >= floor` always holds.
    #[test]
    fn validate_verification_time_rounds_at_least_up_and_exact_down() {
        assert_eq!(
            validate_verification_time(Some(VerificationTime::Exact(1_999))).unwrap(),
            Some(VerificationTimePolicy::Exact(UnixTime::since_unix_epoch(
                Duration::from_secs(1)
            ))),
        );
        assert_eq!(
            validate_verification_time(Some(VerificationTime::AtLeast(0))).unwrap(),
            Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
                Duration::from_secs(0)
            ))),
        );
        assert_eq!(
            validate_verification_time(Some(VerificationTime::AtLeast(1))).unwrap(),
            Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
                Duration::from_secs(1)
            ))),
        );
        assert_eq!(
            validate_verification_time(Some(VerificationTime::AtLeast(1_000))).unwrap(),
            Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
                Duration::from_secs(1)
            ))),
        );
        assert_eq!(
            validate_verification_time(Some(VerificationTime::AtLeast(1_001))).unwrap(),
            Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
                Duration::from_secs(2)
            ))),
        );
    }

    /// Negative timestamps cannot denote a real instant for either variant.
    #[test]
    fn validate_verification_time_rejects_negative() {
        for vt in [
            VerificationTime::Exact(-1),
            VerificationTime::Exact(i64::MIN),
            VerificationTime::AtLeast(-1),
            VerificationTime::AtLeast(i64::MIN),
        ] {
            let err = validate_verification_time(Some(vt)).unwrap_err();
            assert!(matches!(err, NtsError::InvalidSpec(_)), "{vt:?} -> {err:?}");
        }
    }

    /// Timestamps above the year-9999 ceiling must be rejected for both variants.
    #[test]
    fn validate_verification_time_rejects_above_maximum() {
        for vt in [
            VerificationTime::Exact(MAX_VERIFICATION_TIME_MS + 1),
            VerificationTime::Exact(i64::MAX),
            VerificationTime::AtLeast(MAX_VERIFICATION_TIME_MS + 1),
            VerificationTime::AtLeast(i64::MAX),
        ] {
            let err = validate_verification_time(Some(vt)).unwrap_err();
            assert!(matches!(err, NtsError::InvalidSpec(_)), "{vt:?} -> {err:?}");
        }
    }

    /// Pins the FFI-default behaviour for `dns_concurrency_cap`: a `0`
    /// from Dart is the agreed sentinel for "use the built-in default",
    /// matching `timeout_ms`. Regressing this would silently let a
    /// pathological caller pass `0` and saturate the resolver pool
    /// (since `try_acquire_slot` with `cap = 0` always rejects).
    #[test]
    fn effective_dns_concurrency_cap_substitutes_default_when_zero() {
        assert_eq!(
            effective_dns_concurrency_cap(0),
            DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS,
        );
        assert_eq!(effective_dns_concurrency_cap(1), 1);
        assert_eq!(effective_dns_concurrency_cap(32), 32);
    }

    #[test]
    fn effective_timeout_substitutes_default_when_zero() {
        assert_eq!(
            effective_timeout(0),
            Duration::from_millis(DEFAULT_TIMEOUT_MS.into())
        );
        assert_eq!(effective_timeout(1234), Duration::from_millis(1234));
    }

    #[test]
    fn test_trust_mode_redaction() {
        let bytes = b"secret-custom-roots".to_vec();
        let expected_len = bytes.len();
        let mode = TrustMode::Custom(bytes);
        let debug = format!("{:?}", mode);
        assert!(debug.contains(&format!("Custom(<REDACTED: {expected_len} bytes>)")));
        assert!(!debug.contains("secret-custom-roots"));
    }
}

/// Pins the cross-layer contract between the Rust-side defaults
/// (`DEFAULT_TIMEOUT_MS` here, `DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS` in
/// `rust/src/nts/dns.rs`) and the Dart wrapper constants that expose
/// the same numeric values to consumers (`kDefaultTimeoutMs` and
/// `kDefaultDnsConcurrencyCap` in `lib/src/api/nts.dart`).
///
/// The Dart wrapper rejects `0` for either argument and steers
/// callers to pass `kDefault*` instead, so the Rust-side 0-as-default
/// sentinel handled by [`effective_timeout`] and
/// [`effective_dns_concurrency_cap`] is unreachable from Dart callers.
/// The two layers therefore agree on the effective value only as long
/// as the literal numerics agree. There is no compile-time link
/// between them (the Dart constants are not code-generated from the
/// Rust ones), so a change to either side that is not mirrored on the
/// other silently drifts the Dart-documented default away from the
/// Rust runtime default.
///
/// This test plus its companion in `test/api_smoke_test.dart`
/// (`'exported defaults expose the actual numeric values'`) catch
/// that drift on both sides: tightening one constant without updating
/// the other breaks the test on the changed side, forcing the
/// developer to consider the other layer before merging.
#[test]
fn defaults_match_dart_wrapper_constants() {
    assert_eq!(
        DEFAULT_TIMEOUT_MS, 5_000,
        "DEFAULT_TIMEOUT_MS must equal kDefaultTimeoutMs in lib/src/api/nts.dart; \
         update both sides in lockstep",
    );
    assert_eq!(
        DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS, 4,
        "DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS must equal kDefaultDnsConcurrencyCap in \
         lib/src/api/nts.dart; update both sides in lockstep",
    );
}

mod ntp_wire_and_timestamps {
    use super::*;

    #[test]
    fn ntp64_round_trips_through_micros() {
        // 2026-04-25T00:00:00Z = 1777334400 unix seconds = 3986323200 NTP seconds.
        let ntp = 3_986_323_200u64 << 32;
        assert_eq!(ntp64_to_unix_micros(ntp), 1_777_334_400 * 1_000_000);
    }

    #[test]
    fn ntp64_decodes_subsecond_fraction() {
        // Raw era zero: 0.5s after the NTP epoch -> -2208988799.5 Unix seconds.
        let ntp = 1u64 << 31; // top bit of low 32 set => 0.5s frac, secs=0.
        let micros = ntp64_to_unix_micros(ntp);
        assert_eq!(
            micros,
            -(NTP_TO_UNIX_EPOCH_SECS as i64) * 1_000_000 + 500_000
        );
    }

    #[test]
    fn unix_duration_round_trips_to_ntp64() {
        let d = Duration::new(1_777_334_400, 250_000_000); // 2026-04-25, 0.25s.
        let ntp = unix_duration_to_ntp64(d);
        let micros = ntp64_to_unix_micros(ntp);
        assert_eq!(micros, 1_777_334_400 * 1_000_000 + 250_000);
    }

    #[test]
    fn pre_epoch_fallback_is_non_zero_and_monotonic() {
        let clock = SequentialReader::bind();
        let first = pre_epoch_fallback_ntp64(&clock).expect("first token");
        assert_ne!(
            first, 0,
            "an all-zero transmit timestamp is the weak origin-echo token \
         this fallback exists to avoid",
        );
        // Busy-wait past the microsecond quantum so the second reading is
        // strictly later; the encoding preserves that ordering.
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_millis(2) {
            std::hint::spin_loop();
        }
        assert!(
            pre_epoch_fallback_ntp64(&clock).expect("second token") > first,
            "fallback must advance so successive queries do not collide",
        );
    }

    #[test]
    fn pre_epoch_token_clamps_a_zero_reading_and_orders_by_input() {
        // A reading of zero is what the encoding's clamp exists for.
        assert_eq!(pre_epoch_token_ntp64(0), 1);
        assert_eq!(pre_epoch_token_ntp64(-5), 1);
        // One microsecond apart on either side of a whole second.
        assert!(pre_epoch_token_ntp64(999_999) < pre_epoch_token_ntp64(1_000_000));
        assert!(pre_epoch_token_ntp64(1_000_000) < pre_epoch_token_ntp64(1_000_001));
    }

    #[test]
    fn pre_epoch_fallback_stays_below_the_unix_epoch() {
        // The token is elapsed boot time, not a date. Check the raw seconds
        // field here, before any era is chosen for exchange arithmetic.
        let clock = SequentialReader::bind();
        let secs_ntp = pre_epoch_fallback_ntp64(&clock).expect("token") >> 32;
        assert!(
            secs_ntp < NTP_TO_UNIX_EPOCH_SECS,
            "fallback encoded {secs_ntp} NTP seconds, which reads as a \
         post-1970 wall-clock time in era zero",
        );
    }

    #[test]
    fn pre_epoch_fallback_reports_a_retired_reader_instead_of_falling_back() {
        // The strict path's no-fallback contract covers this branch too:
        // a reader whose generation was retired gets the fault, not a
        // token from the legacy `Instant`-anchored timeline.
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        let clock = SequentialReader::bind();
        crate::nts::boottime::invalidate_generation();
        assert!(matches!(
            pre_epoch_fallback_ntp64(&clock),
            Err(ClockFault::GenerationChanged { .. })
        ));
    }

    #[test]
    fn ntp_era_window_covers_both_sides_of_rollover_and_has_fixed_limits() {
        const ROLLOVER: u64 = 2_085_978_496;
        const ERA: u64 = 1 << 32;
        for (unix, expected) in [
            (0, 0),
            (ROLLOVER - 1, ROLLOVER - 1),
            (ROLLOVER, ROLLOVER),
            (ROLLOVER + 1, ROLLOVER + 1),
            (ERA - 1, ERA - 1),
            (ERA, 0), // The first unsupported second aliases 1970.
        ] {
            let wire = unix_duration_to_ntp64(Duration::from_secs(unix));
            let mut header = crate::nts::ntp::NtpHeader::client_request(wire);
            header.receive_timestamp = wire;
            assert_eq!(
                on_wire_statistics(wire, wire, &header),
                (expected as i64 * 1_000_000, 0, 0),
                "Unix second {unix}"
            );
        }
    }

    #[test]
    fn ntp_era_unfolds_all_four_stamps_across_rollover() {
        // Exact binary fractions relative to 2036-02-07 06:28:16 UTC:
        // T1 = -750 ms, T2 = -250 ms, T3 = +125 ms, T4 = +375 ms.
        let ts = |ms| unix_duration_to_ntp64(Duration::from_millis(ms));
        let rollover = 2_085_978_496_000;
        let mut header = crate::nts::ntp::NtpHeader::client_request(ts(rollover + 125));
        header.receive_timestamp = ts(rollover - 250);
        assert_eq!(
            on_wire_statistics(ts(rollover - 750), ts(rollover + 375), &header),
            (2_085_978_496_125_000, 125_000, 750_000)
        );
    }

    #[test]
    fn ntp_era_delay_does_not_rely_on_both_clocks_wrapping_together() {
        // Only T1 crosses the boundary relative to the other three stamps.
        // If both pairs wrapped, two wrong differences could cancel in δ.
        let ts = |ms| unix_duration_to_ntp64(Duration::from_millis(ms));
        let rollover = 2_085_978_496_000;
        let mut header = crate::nts::ntp::NtpHeader::client_request(ts(rollover + 250));
        header.receive_timestamp = ts(rollover + 125);
        assert_eq!(
            on_wire_statistics(ts(rollover - 125), ts(rollover + 500), &header),
            (2_085_978_496_250_000, 0, 500_000)
        );
    }

    #[test]
    fn ntp_era_server_time_does_not_follow_a_reset_device_clock() {
        // The device thinks it is 1970. Its two stamps are still 500 ms apart.
        let ts = |ms| unix_duration_to_ntp64(Duration::from_millis(ms));
        let mut header = crate::nts::ntp::NtpHeader::client_request(ts(2_085_978_497_125));
        header.receive_timestamp = ts(2_085_978_497_000);
        assert_eq!(
            on_wire_statistics(ts(0), ts(500), &header),
            (2_085_978_497_125_000, 2_085_978_496_812_500, 375_000)
        );
    }

    #[test]
    fn on_wire_statistics_computes_rfc5905_offset_and_peer_delay() {
        // T1 = 100 ms, T2 = 160 ms, T3 = 161 ms, T4 = 110 ms (all offsets
        // into the same Unix second): server clock 55 ms ahead, 10 ms
        // round trip of which 1 ms was server processing.
        let base = Duration::new(1_777_334_400, 0);
        let ts = |ms: u64| unix_duration_to_ntp64(base + Duration::from_millis(ms));
        // Reuse the zeroed client-request constructor and overwrite the
        // two server-side timestamps the arithmetic reads.
        let mut header = crate::nts::ntp::NtpHeader::client_request(ts(161));
        header.receive_timestamp = ts(160);
        let (t3, offset, peer_delay) = on_wire_statistics(ts(100), ts(110), &header);
        assert_eq!(t3, ntp64_to_unix_micros(ts(161)));
        // θ = ((160−100)+(161−110))/2 = 55.5 ms
        assert_eq!(offset, 55_500);
        // δ = (110−100)−(161−160) = 9 ms
        assert_eq!(peer_delay, 9_000);
    }

    #[test]
    fn windows_awake_round_trip_distinguishes_sleep_from_network_delay() {
        use crate::nts::boottime::windows_awake_elapsed;

        // Script unbiased 100 ns ticks with an unrelated epoch and a fractional
        // microsecond. Subtract first, then floor the interval, not each stamp.
        let start = 1_000_009;
        let suspended = |boot_us, ticks| {
            let awake = windows_awake_elapsed(start, start + ticks);
            suspended_in_flight(
                boot_us,
                i64::try_from(awake.as_micros()).unwrap(),
                SUSPEND_IN_FLIGHT_TOLERANCE_MICROS,
            )
        };
        assert!(!suspended(12_001, 120_009_u64));
        assert!(!suspended(62_000, 120_009));
        assert!(suspended(62_001, 120_009));
        // A slow but awake exchange is not a suspend.
        assert!(!suspended(1_012_000, 10_120_000));
        assert!(suspended(1_012_000, 120_009));
    }

    /// Deterministic regression guard for the capture-point alignment
    /// (nts-362p / NTS-153). Before 9.2, T1 was stamped ahead of the UDP
    /// bind while `round_trip_micros` was anchored at the `send` that
    /// follows it, so δ carried the whole setup interval — bind plus the
    /// NTPv4-host DNS lookup — that the round trip excluded, and ran
    /// consistently *above* the round trip.
    ///
    /// Rather than measure a live exchange (where scheduler preemption
    /// makes any tight wall-clock bound flaky — see the wide slack in
    /// `assert_cloudflare_time_sample`), inject a known setup delay into
    /// the timestamps and assert the arithmetic's ordering both ways:
    /// with T1 stamped before that delay δ exceeds the round trip, and
    /// with T1 stamped after it δ falls within. That is the whole content
    /// of the fix, isolated from the network.
    #[test]
    fn aligned_capture_points_keep_peer_delay_within_round_trip() {
        let base = Duration::new(1_777_334_400, 0);
        let ts = |ms: u64| unix_duration_to_ntp64(base + Duration::from_millis(ms));

        // A 20 ms setup interval (bind + NTPv4-host DNS), then a 30 ms
        // exchange of which the server spent 2 ms processing.
        const SETUP_MS: u64 = 20;
        let send_ms = SETUP_MS;
        let recv_ms = send_ms + 30;
        // `round_trip_micros` is anchored at the send either way — it is
        // measured monotonically from `send_at`, so the setup interval is
        // never inside it.
        let round_trip_micros = 30_000;

        let mut header = crate::nts::ntp::NtpHeader::client_request(ts(send_ms + 17));
        header.receive_timestamp = ts(send_ms + 15);

        // Pre-9.2 ordering: T1 stamped at call entry, before the setup.
        let (_, _, delay_before_bind) = on_wire_statistics(ts(0), ts(recv_ms), &header);
        assert!(
            delay_before_bind > round_trip_micros,
            "pre-9.2 capture order must put δ ({delay_before_bind} µs) above \
         the round trip ({round_trip_micros} µs) — if it does not, this \
         test no longer reproduces the bug it guards",
        );

        // 9.2 ordering: T1 stamped after the bind, immediately before the
        // C2S seal that the send follows.
        let (_, _, delay_after_bind) = on_wire_statistics(ts(send_ms), ts(recv_ms), &header);
        assert!(
            delay_after_bind > 0 && delay_after_bind <= round_trip_micros,
            "aligned capture points must put δ ({delay_after_bind} µs) inside \
         the (0, {round_trip_micros}] selection window",
        );

        // The whole content of the fix: moving the T1 stamp below the bind
        // removes exactly the setup interval from δ. The 1 µs tolerance
        // absorbs the NTP64 fixed-point quantisation of the four stamps.
        let removed = delay_before_bind - delay_after_bind;
        assert!(
            (removed - SETUP_MS as i64 * 1_000).abs() <= 1,
            "aligning the capture points must remove the injected {SETUP_MS} ms \
         setup interval from δ, removed {removed} µs",
        );
        // What remains between δ and the round trip is the server's own
        // processing time (T3−T2 = 2 ms), which is exactly what δ exists
        // to exclude.
        assert!(
            (round_trip_micros - delay_after_bind - 2_000).abs() <= 1,
            "aligned δ ({delay_after_bind} µs) must sit below the round trip \
         ({round_trip_micros} µs) by the server's 2 ms processing time",
        );
    }

    /// Production-path guard for the capture point itself
    /// (nts-362p / NTS-153).
    ///
    /// The sibling `aligned_capture_points_keep_peer_delay_within_round_trip`
    /// pins the *arithmetic* by handing `on_wire_statistics` both T1
    /// candidates directly, so it stays green if the `system_time_to_ntp64()`
    /// call moves back above the UDP bind — the very edit this
    /// release makes. This test closes that gap by reading T1 off the wire
    /// on the real `nts_query_inner` path.
    ///
    /// The setup interval is made large and known by injecting a resolver
    /// that sleeps `SETUP` before returning the loopback faux server's
    /// address (`nts_query_inner_using`, the same seam shape as
    /// `bind_connected_udp_using`). Everything else — the
    /// `system_time_to_ntp64()` stamp, the bind, the C2S seal, the
    /// write-timeout re-arm, the send — stays in its production position,
    /// so the ordering is what is under test rather than a faked clock.
    ///
    /// The assertion is an *ordering* one, not a duration one: the T1 the
    /// client authenticated into the request must follow the instant
    /// `connect` returned, which `bind_connected_udp_using` stamps through
    /// a `#[cfg(test)]` marker. Anchoring on the *bind* rather than on the
    /// resolver's return is what makes the test match its name — the
    /// socket bind, both `set_*_timeout` calls, and the `connect` all run
    /// after the lookup returns, so a T1 stamped anywhere in that interval
    /// would put bind cost back into δ while a resolver-anchored assertion
    /// stayed green. Nothing here bounds how long any step takes, so
    /// preemption anywhere in the call — which the release notes explicitly
    /// treat as a healthy cause of δ exceeding the round trip — cannot make
    /// this flake.
    #[test]
    fn t1_is_stamped_after_the_udp_bind_on_the_production_path() {
        use crate::nts::ntp::{NtpHeader, HEADER_LEN};

        let _shared = crate::nts::boottime::test_sync::shared();

        const SETUP: Duration = Duration::from_millis(400);

        // The marker is thread-local and this test reads its own call's
        // stamp; clear any residue so a stale value cannot satisfy the
        // assertion if the call under test never binds at all.
        let _ = take_udp_connect_stamp();

        let faux_server = UdpSocket::bind("127.0.0.1:0").expect("bind faux server");
        faux_server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set faux server read timeout");
        let server_port = faux_server.local_addr().expect("local addr").port();
        let host = "127.0.0.1";

        // A private table keeps the pre-installed session off the default
        // singleton's, so this test cannot perturb the live probes.
        let table = SessionTable::new();
        let key = format!("{host}:{server_port}");
        let generation = next_session_generation();
        let mut session = make_test_session(host, server_port, generation);
        session.jar.put_many([vec![0xE1; 32]]);
        table
            .map
            .lock()
            .expect("session table poisoned")
            .insert(SessionKey::unpinned(&key), session);

        // Capture T1 off the wire, then reply with the request unmodified.
        // Mode is still CLIENT (3), so the query fails with `NtpProtocol`
        // after the send — which is all this test needs, since it asserts
        // on the request's own T1 rather than on a sample.
        let handler = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (n, src) = faux_server
                .recv_from(&mut buf)
                .expect("faux server recv_from");
            faux_server
                .send_to(&buf[..n], src)
                .expect("faux server send_to");
            let header: [u8; HEADER_LEN] =
                buf[..HEADER_LEN].try_into().expect("header-sized prefix");
            NtpHeader::from_bytes(&header).transmit_timestamp
        });

        let spec = test_spec(host.to_owned(), server_port);
        let call_started =
            system_time_to_ntp64(&SequentialReader::bind()).expect("call start stamp");
        let result = nts_query_inner_using(
            &table,
            spec,
            // The echo is discarded, so the query runs to this deadline.
            1_500,
            64,
            HandshakePolicy::standard(KeTrustMode::BundledOnly),
            false,
            None,
            move |_host, _port| {
                std::thread::sleep(SETUP);
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], server_port))])
            },
        );
        let wire_t1 = handler.join().expect("faux server thread panicked");

        // The echoed CLIENT-mode reply is rejected after the send. Asserting
        // the shape keeps a future refactor from turning this into a test
        // that silently never reached the wire at all.
        match result {
            Err(NtsError::NtpProtocol { .. }) => {}
            other => panic!("expected NtsError::NtpProtocol after the send, got {other:?}"),
        }

        // The instant `connect` returned, i.e. the end of the whole UDP
        // bind rather than of the lookup alone. Everything the fix moved
        // below the T1 stamp completes by here, so it is the exact ordering
        // reference the assertion needs — and no duration ceiling.
        let connected = take_udp_connect_stamp().expect("UDP connect stamp was never recorded");
        let call_started_us = ntp64_to_unix_micros(call_started);
        let connected_us = ntp64_to_unix_micros(connected);
        let t1_us = ntp64_to_unix_micros(wire_t1);
        let setup_us = SETUP.as_micros() as i64;

        // The whole test: T1 is stamped after the bind completes, so it
        // cannot precede the connect. Pre-9.2 ordering stamped T1 within
        // microseconds of `call_started`, i.e. roughly `setup_us` *before*
        // this reference.
        assert!(
            t1_us >= connected_us,
            "T1 was stamped {} µs before the UDP connect returned \
         (T1 {} µs into the call, connect {} µs in, the injected \
         resolver having slept {setup_us} µs) — the stamp is above the \
         UDP bind, which is the pre-9.2 ordering this release fixed",
            connected_us - t1_us,
            t1_us - call_started_us,
            connected_us - call_started_us,
        );
    }

    #[test]
    fn ntp_short_converts_16_16_fixed_point_to_micros() {
        assert_eq!(ntp_short_to_micros(0), 0);
        // 1.0 s exactly.
        assert_eq!(ntp_short_to_micros(1 << 16), 1_000_000);
        // 0.5 s: frac = 0x8000.
        assert_eq!(ntp_short_to_micros(0x8000), 500_000);
        // Max representable: 65535 + 65535/65536 s.
        assert_eq!(
            ntp_short_to_micros(u32::MAX),
            65_535 * 1_000_000 + (65_535 * 1_000_000) / 65_536
        );
        // One LSB = 1/65536 s ≈ 15.26 µs, floored to 15.
        assert_eq!(ntp_short_to_micros(1), 15);
    }

    #[test]
    fn ntp_short_signed_clamps_negative_root_delay_to_zero() {
        // Positive values pass through unchanged.
        assert_eq!(ntp_short_signed_to_micros(0), 0);
        assert_eq!(ntp_short_signed_to_micros(1 << 16), 1_000_000);
        // Largest positive signed value: 32767 + 65535/65536 s.
        assert_eq!(
            ntp_short_signed_to_micros(0x7FFF_FFFF),
            32_767 * 1_000_000 + (65_535 * 1_000_000) / 65_536
        );
        // Sign bit set (negative in signed 16.16): clamps to 0 instead of
        // misdecoding as a huge positive delay.
        assert_eq!(ntp_short_signed_to_micros(0x8000_0000), 0);
        assert_eq!(ntp_short_signed_to_micros(u32::MAX), 0);
    }
}

mod udp_connect {
    use super::*;

    /// Bind a local IPv4 echo socket and verify `bind_connected_udp_using`
    /// resolves `127.0.0.1`, picks a matching-family local socket, and
    /// completes a round trip. This is the address-family-matching
    /// regression guard for [`bind_connected_udp_using`] on the IPv4 leg.
    #[test]
    fn bind_connected_udp_handles_ipv4_loopback() {
        let echo = UdpSocket::bind("127.0.0.1:0").expect("bind echo");
        let echo_port = echo.local_addr().expect("local addr").port();

        // Generous cap so the suite's parallel slow-DNS tests
        // (which leak detached workers for ~2 s) cannot saturate the
        // global pool out from under this test. Pool-cap behaviour
        // itself is covered by `dns::tests::cap_exhaustion_returns_saturation_and_updates_only_refused`.
        let clock = SequentialReader::bind();
        let UdpBindOutcome { socket, .. } = bind_connected_udp_using(
            &clock,
            "127.0.0.1",
            echo_port,
            NtpAddress::Lookup {
                ke_peer: None,
                from_server_record: false,
            },
            deadline_after(&clock, Duration::from_secs(2)),
            64,
            system_lookup,
        )
        .expect("bind_connected_udp");
        assert!(matches!(
            socket.local_addr().expect("local addr"),
            SocketAddr::V4(_)
        ));
        socket.send(b"ping").expect("send");
        let mut buf = [0u8; 16];
        let (n, src) = echo.recv_from(&mut buf).expect("recv");
        assert_eq!(&buf[..n], b"ping");
        assert!(matches!(src, SocketAddr::V4(_)));
    }

    /// IPv6 loopback variant. Skipped at runtime if the host kernel has
    /// no `::1` interface (e.g. some minimal CI images) — that's the
    /// only legitimate reason to skip rather than fail. The whole point
    /// of this fix is to support hosts like Netnod that publish only
    /// AAAA records, and `::1` exercises the same code path.
    #[test]
    fn bind_connected_udp_handles_ipv6_loopback() {
        let echo = match UdpSocket::bind("[::1]:0") {
            Ok(s) => s,
            Err(e) => {
                eprintln!("skipping: host lacks IPv6 loopback support ({e})");
                return;
            }
        };
        let echo_port = echo.local_addr().expect("local addr").port();

        let clock = SequentialReader::bind();
        let UdpBindOutcome { socket, .. } = bind_connected_udp_using(
            &clock,
            "::1",
            echo_port,
            NtpAddress::Lookup {
                ke_peer: None,
                from_server_record: false,
            },
            deadline_after(&clock, Duration::from_secs(2)),
            64,
            system_lookup,
        )
        .expect("bind_connected_udp");
        assert!(matches!(
            socket.local_addr().expect("local addr"),
            SocketAddr::V6(_)
        ));
        socket.send(b"ping6").expect("send");
        let mut buf = [0u8; 16];
        let (n, src) = echo.recv_from(&mut buf).expect("recv");
        assert_eq!(&buf[..n], b"ping6");
        assert!(matches!(src, SocketAddr::V6(_)));
    }

    /// RFC 8915 §4.1.7: with no NTPv4 Server record the NTP server is at
    /// the KE server's IP, so the UDP leg sends there without looking the
    /// host up. Looking it up again is what let a query reach the KE
    /// server over IPv4 and then send NTP to the same host's dead IPv6
    /// address (NTS-198). The injected lookup records whether it ran.
    #[test]
    fn bind_connected_udp_sends_to_the_ke_peer_without_a_lookup() {
        let echo = UdpSocket::bind("127.0.0.1:0").expect("bind echo");
        let echo_port = echo.local_addr().expect("local addr").port();
        let looked_up = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&looked_up);

        let clock = SequentialReader::bind();
        let UdpBindOutcome { socket, dns_micros } = bind_connected_udp_using(
            &clock,
            "dual-stack.invalid",
            echo_port,
            NtpAddress::KePeer(SocketAddr::from(([127, 0, 0, 1], 4460))),
            deadline_after(&clock, Duration::from_secs(2)),
            64,
            move |_host, _port| {
                flag.store(true, Ordering::SeqCst);
                Ok(Vec::new())
            },
        )
        .expect("bind to the KE peer");

        assert!(
            !looked_up.load(Ordering::SeqCst),
            "the NTP host must not be looked up"
        );
        assert_eq!(dns_micros, 0);
        assert_eq!(
            socket.peer_addr().expect("peer"),
            SocketAddr::from(([127, 0, 0, 1], echo_port)),
        );
        socket.send(b"ping").expect("send");
        let mut buf = [0u8; 16];
        let (n, _) = echo.recv_from(&mut buf).expect("recv");
        assert_eq!(&buf[..n], b"ping");
    }

    /// A link-local KE peer is only reachable through its interface scope,
    /// so the UDP leg must keep the whole peer address and replace just
    /// the port. The scope here names no real interface: the bind either
    /// connects and reports the scope back, or fails with an error that
    /// names the candidate it tried. Either way the scope must still be on
    /// the address.
    #[test]
    fn bind_connected_udp_keeps_the_ke_peers_ipv6_scope() {
        let peer = SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0xabcd),
            4460,
            0,
            4242,
        ));
        let mut expected = peer;
        expected.set_port(123);

        let clock = SequentialReader::bind();
        match bind_connected_udp_using(
            &clock,
            "link-local.invalid",
            123,
            NtpAddress::KePeer(peer),
            deadline_after(&clock, Duration::from_secs(2)),
            64,
            system_lookup,
        ) {
            Ok(UdpBindOutcome { socket, .. }) => {
                assert_eq!(socket.peer_addr().expect("peer"), expected);
            }
            Err(NtsError::Network { message, .. }) => assert!(
                message.contains(&expected.to_string()),
                "the candidate lost its scope: {message}",
            ),
            Err(other) => panic!("expected a bind or a Network error, got {other:?}"),
        }
    }

    /// Run `bind_connected_udp_using` with a Server-record lookup and a strict
    /// clock scripted by read index, so the resolver worker's startup is the
    /// only thing that costs time: reads 0 (the test's own anchor) and 1 (the
    /// pre-start check) see the anchor, and every later read, starting with the
    /// post-start check, sees `late_ms` elapsed of a 5 s budget. `hold_lookup`
    /// keeps the lookup unresolved until the call returns. Returns the outcome
    /// and how long the call really took.
    fn udp_dns_startup_case(
        late_ms: i64,
        hold_lookup: bool,
    ) -> (Result<UdpBindOutcome, NtsError>, Duration) {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};
        let _exclusive = test_sync::exclusive();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let reads = std::cell::Cell::new(0);
        let outcome = with_raw_override(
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
                let deadline = deadline_after(&clock, Duration::from_secs(5));
                let started = Instant::now();
                let result = bind_connected_udp_using(
                    &clock,
                    "udp-dns-startup.test",
                    123,
                    NtpAddress::Lookup {
                        ke_peer: None,
                        from_server_record: false,
                    },
                    deadline,
                    4,
                    move |_, _| {
                        if hold_lookup {
                            let _ = held.recv_timeout(Duration::from_secs(5));
                        }
                        Ok(vec![SocketAddr::from(([127, 0, 0, 1], 9))])
                    },
                );
                (result, started.elapsed())
            },
        );
        drop(release);
        outcome
    }

    /// The UDP leg reads the deadline again after the resolver worker has
    /// started and before it waits, so startup time is charged to the budget.
    /// Reusing the pre-start remainder would wait the full 5 s in the first case
    /// and bind a socket in the second, where the budget was already spent.
    #[test]
    fn udp_dns_wait_uses_the_budget_left_after_worker_startup() {
        // 100 ms are left once the worker has started: the held lookup must
        // time out after about that long, nowhere near the original 5 s.
        let (result, elapsed) = udp_dns_startup_case(4_900, true);
        assert!(
            matches!(
                result,
                Err(NtsError::Timeout {
                    phase: TimeoutPhase::DnsTimeout,
                    ..
                })
            ),
            "{result:?}"
        );
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        // Startup used the whole budget: no wait, and no socket is bound even
        // though the lookup would have answered at once.
        let (result, _) = udp_dns_startup_case(5_000, false);
        assert!(
            matches!(
                result,
                Err(NtsError::Timeout {
                    phase: TimeoutPhase::DnsTimeout,
                    ..
                })
            ),
            "{result:?}"
        );
    }

    /// With a Server record the NTP host is looked up, and the addresses
    /// in the KE connection's family go first: a UDP `connect` sends
    /// nothing, so a dead address is only noticed when the `recv` times
    /// out. The lookup returns IPv6 first, as resolvers usually do, and
    /// the KE peer is IPv4, so the socket must connect to the IPv4
    /// address. Skipped without an IPv6 loopback, where the IPv6
    /// candidate would fail for an unrelated reason.
    #[test]
    fn bind_connected_udp_tries_the_ke_peer_family_first_after_a_server_record() {
        let echo6 = match UdpSocket::bind("[::1]:0") {
            Ok(s) => s,
            Err(e) => {
                eprintln!("skipping: host lacks IPv6 loopback support ({e})");
                return;
            }
        };
        let echo4 = UdpSocket::bind("127.0.0.1:0").expect("bind echo");
        let addr6 = echo6.local_addr().expect("local addr");
        let addr4 = echo4.local_addr().expect("local addr");

        let clock = SequentialReader::bind();
        let UdpBindOutcome { socket, .. } = bind_connected_udp_using(
            &clock,
            "ntp.redirect.invalid",
            addr4.port(),
            NtpAddress::Lookup {
                ke_peer: Some(IpAddr::from([127, 0, 0, 1])),
                from_server_record: true,
            },
            deadline_after(&clock, Duration::from_secs(2)),
            64,
            move |_host, _port| Ok(vec![addr6, addr4]),
        )
        .expect("bind to the redirect target");

        assert_eq!(socket.peer_addr().expect("peer"), addr4);
    }

    /// The session's `NtpAddress` follows RFC 8915 §4.1.7: the KE peer's
    /// address when the response named no NTPv4 server, a lookup ordered
    /// by the KE peer's family when it did, and a plain lookup when the
    /// peer is unknown. A scoped IPv6 peer keeps its scope.
    #[test]
    fn ntp_address_from_handshake_follows_the_server_record() {
        let peer = SocketAddr::from(([198, 51, 100, 4], 4460));
        assert_eq!(
            NtpAddress::from_handshake(Some(peer), false),
            NtpAddress::KePeer(peer),
        );
        let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            4460,
            0,
            7,
        ));
        match NtpAddress::from_handshake(Some(scoped), false) {
            NtpAddress::KePeer(SocketAddr::V6(a)) => assert_eq!(a.scope_id(), 7),
            other => panic!("expected the scoped KE peer, got {other:?}"),
        }
        assert_eq!(
            NtpAddress::from_handshake(Some(peer), true),
            NtpAddress::Lookup {
                ke_peer: Some(peer.ip()),
                from_server_record: true,
            },
        );
        assert_eq!(
            NtpAddress::from_handshake(None, true),
            NtpAddress::Lookup {
                ke_peer: None,
                from_server_record: true,
            },
        );
        assert_eq!(
            NtpAddress::from_handshake(None, false),
            NtpAddress::Lookup {
                ke_peer: None,
                from_server_record: false,
            },
        );
    }
}

/// Build a throwaway `Session` for cookie-jar plumbing tests.
///
/// Uses AES-SIV-CMAC-256 because it's the RFC 8915 §5.1 baseline
/// and `AeadKey::from_keying_material` will accept any 32-byte
/// blob. Most callers only exercise the session-table bookkeeping
/// around `deposit_cookies` and never touch the keys.
///
/// `t1_is_stamped_after_the_udp_bind_on_the_production_path` is the
/// exception: it drives `build_client_request` and so does seal with
/// the C2S key above. That works because sealing needs only a
/// well-formed key of the right length, and nothing in that test
/// opens the reply — the faux server echoes the request back
/// unmodified and the query is expected to fail on the CLIENT-mode
/// header. A future caller that needs a *verifiable* round trip
/// cannot use the all-zero material here on both ends without
/// asserting the two sides agree, which this helper does not
/// establish.
fn make_test_session(host: &str, ntpv4_port: u16, generation: u64) -> Session {
    crate::nts::boottime::test_sync::assert_held_for("make_test_session");
    let key_material = [0u8; 32];
    let c2s_key = AeadKey::from_keying_material(aead_ids::AES_SIV_CMAC_256, &key_material)
        .expect("32-byte SIV key");
    let s2c_key = AeadKey::from_keying_material(aead_ids::AES_SIV_CMAC_256, &key_material)
        .expect("32-byte SIV key");
    Session {
        generation,
        aead_id: aead_ids::AES_SIV_CMAC_256,
        c2s_key,
        s2c_key,
        ntpv4_host: host.to_owned(),
        ntpv4_port,
        ntp_address: NtpAddress::Lookup {
            ke_peer: None,
            from_server_record: false,
        },
        jar: CookieJar::new(),
        meta: HandshakeMeta {
            trust_backend: TrustBackend::Platform,
            ke_warnings: Vec::new(),
            tls_key_exchange_group: None,
            tls_cipher_suite: None,
        },
        atime: SequentialReader::bind().instant().expect("test clock"),
        retire_on_android_platform_init: false,
        peer_chain: None,
    }
}

mod session_eviction {
    use super::*;

    /// Sanity check on the generation oracle: every call must return a
    /// distinct value. If this ever regresses (e.g. someone swaps the
    /// counter for a hash of the spec), the race-fix invariant in
    /// `deposit_cookies` collapses silently.
    #[test]
    fn next_session_generation_is_unique() {
        let a = next_session_generation();
        let b = next_session_generation();
        let c = next_session_generation();
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert_ne!(a, c);
    }

    /// Happy path: when the cached session's generation still matches the
    /// `QueryContext`, fresh cookies land in the jar as before.
    #[test]
    fn deposit_cookies_writes_when_generation_matches() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let key = "deposit-match.invalid:4460";
        let gen = next_session_generation();
        let session = make_test_session("deposit-match.invalid", 123, gen);
        sessions()
            .lock()
            .expect("session table poisoned")
            .insert(SessionKey::unpinned(key), session);

        deposit_cookies(
            key,
            gen,
            vec![Zeroizing::new(vec![1, 2, 3]), Zeroizing::new(vec![4, 5, 6])],
        );

        let guard = sessions().lock().expect("session table poisoned");
        let s = guard
            .get(&SessionKey::unpinned(key))
            .expect("session present");
        assert_eq!(
            s.cookies_remaining(),
            2,
            "expected both cookies to land in the matched session's jar"
        );
        // Drop the lock before we mutate the table again.
        drop(guard);
        sessions()
            .lock()
            .expect("session table poisoned")
            .remove(&SessionKey::unpinned(key));
    }

    /// Pins the single-queue jar invariant (bd nts-r11f.9) at the shape
    /// that motivated it: a KE response carrying a Server record (RFC
    /// 8915 §4.1.7) leaves the session filed under the KE `host:port`
    /// while `ntpv4_host` names the redirect target. Under the previous
    /// host-keyed jar, a deposit under one of those two hosts and a draw
    /// under the other stranded the cookies behind a second key and
    /// presented a phantom empty jar — no type error, no panic. With one
    /// queue the mismatch is unrepresentable, so this asserts the
    /// round-trip end to end rather than merely that a count is
    /// non-zero.
    #[test]
    fn deposit_and_draw_round_trip_when_ke_and_ntpv4_hosts_diverge() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let key = "ke-endpoint.invalid:4460";
        let gen = next_session_generation();
        // `make_test_session` names the NTPv4 host; the table key above
        // names the KE endpoint. The two deliberately differ.
        let session = make_test_session("ntp-redirect-target.invalid", 123, gen);
        sessions()
            .lock()
            .expect("session table poisoned")
            .insert(SessionKey::unpinned(key), session);

        deposit_cookies(key, gen, vec![Zeroizing::new(vec![7, 7, 7])]);

        let mut guard = sessions().lock().expect("session table poisoned");
        let s = guard
            .get_mut(&SessionKey::unpinned(key))
            .expect("session present");
        assert_eq!(
            s.cookies_remaining(),
            1,
            "a deposit against a redirected session must be visible to the draw"
        );
        assert_eq!(
            s.jar.take(),
            Some(Zeroizing::new(vec![7, 7, 7])),
            "the deposited cookie itself must come back out"
        );
        drop(guard);
        sessions()
            .lock()
            .expect("session table poisoned")
            .remove(&SessionKey::unpinned(key));
    }

    /// Race-fix invariant: when a concurrent handshake replaces the
    /// cached session between checkout and deposit, the in-flight
    /// query's cookies are bound to the old C2S/S2C keys and must be
    /// discarded — depositing them into the new session would cause
    /// every future query to fail authentication and trigger another
    /// (wasted) re-handshake.
    #[test]
    fn deposit_cookies_drops_when_session_replaced() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let key = "deposit-mismatch.invalid:4460";
        // Stand up an "old" session and snapshot its generation as a
        // simulated `QueryContext.session_generation`. Generations come
        // from the real oracle so this test exercises the same
        // uniqueness guarantee `establish_session` relies on.
        let stale_generation = next_session_generation();
        let old = make_test_session("deposit-mismatch.invalid", 123, stale_generation);
        sessions()
            .lock()
            .expect("session table poisoned")
            .insert(SessionKey::unpinned(key), old);

        // Simulate `nts_warm_cookies` (or another `checkout` re-handshake)
        // landing while the original query was on the wire: replace the
        // entry under the same key with a session whose generation has
        // advanced.
        let fresh_generation = next_session_generation();
        assert_ne!(
            stale_generation, fresh_generation,
            "fresh handshake must mint a distinct generation"
        );
        let fresh = make_test_session("deposit-mismatch.invalid", 123, fresh_generation);
        sessions()
            .lock()
            .expect("session table poisoned")
            .insert(SessionKey::unpinned(key), fresh);

        // Deposit with the *stale* generation — must be a no-op.
        deposit_cookies(
            key,
            stale_generation,
            vec![Zeroizing::new(vec![0xAA; 16]); 4],
        );

        let guard = sessions().lock().expect("session table poisoned");
        let s = guard
            .get(&SessionKey::unpinned(key))
            .expect("session present");
        assert_eq!(
            s.cookies_remaining(),
            0,
            "stale-generation cookies must not poison the new session's jar",
        );
        assert_eq!(
            s.generation, fresh_generation,
            "fresh session must still be the one cached",
        );
        drop(guard);
        sessions()
            .lock()
            .expect("session table poisoned")
            .remove(&SessionKey::unpinned(key));
    }

    /// If the session was evicted entirely (no entry at the key), a
    /// late deposit is a quiet no-op rather than a panic. This was
    /// already the behaviour pre-fix; the regression test pins it
    /// explicitly so the new generation check can't accidentally
    /// reintroduce a panic on the missing-entry path.
    #[test]
    fn deposit_cookies_is_noop_when_session_missing() {
        let key = "deposit-missing.invalid:4460";
        // Ensure no leftover from another test.
        sessions()
            .lock()
            .expect("session table poisoned")
            .remove(&SessionKey::unpinned(key));
        // Any generation ID will do — the entry is absent.
        deposit_cookies(key, 1, vec![Zeroizing::new(vec![1, 2, 3])]);
        // No assertion needed beyond "did not panic"; verify the table
        // really is empty for this key.
        let guard = sessions().lock().expect("session table poisoned");
        assert!(guard.get(&SessionKey::unpinned(key)).is_none());
    }

    /// Happy path for the fail-fast eviction: when the cached session's
    /// generation matches the in-flight query's snapshot, a tag-mismatch
    /// failure removes the entry so the next `checkout` performs a
    /// fresh KE handshake instead of draining the rest of the now-stale
    /// cookie pool through identical authentication failures.
    #[test]
    fn evict_session_drops_entry_when_generation_matches() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let key = "evict-match.invalid:4460";
        let gen = next_session_generation();
        let mut session = make_test_session("evict-match.invalid", 123, gen);
        // Pre-seed the jar so we can assert the *whole* entry is gone,
        // not just its cookie queue.
        session
            .jar
            .put_many([vec![1u8; 16], vec![2; 16], vec![3; 16]]);
        sessions()
            .lock()
            .expect("session table poisoned")
            .insert(SessionKey::unpinned(key), session);

        evict_session(key, gen);

        let guard = sessions().lock().expect("session table poisoned");
        assert!(
            guard.get(&SessionKey::unpinned(key)).is_none(),
            "matching-generation eviction must drop the entry, jar and keys with it",
        );
    }

    /// Race-fix invariant: if a concurrent re-handshake replaced the
    /// cached session between checkout and the failed exchange, the
    /// in-flight failure belongs to the *old* keys; the freshly-rotated
    /// session must survive. Without this guard a single transient
    /// authentication error would force every concurrent caller for
    /// the same host through a redundant re-handshake.
    #[test]
    fn evict_session_preserves_entry_on_generation_mismatch() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let key = "evict-mismatch.invalid:4460";
        let stale_generation = next_session_generation();
        // The in-flight query thinks it's still on this generation.
        sessions().lock().expect("session table poisoned").insert(
            SessionKey::unpinned(key),
            make_test_session("evict-mismatch.invalid", 123, stale_generation),
        );
        // Concurrent re-handshake lands while the original query was on
        // the wire: replace the entry with one whose generation has
        // advanced.
        let fresh_generation = next_session_generation();
        assert_ne!(
            stale_generation, fresh_generation,
            "generation oracle must hand out distinct values",
        );
        sessions().lock().expect("session table poisoned").insert(
            SessionKey::unpinned(key),
            make_test_session("evict-mismatch.invalid", 123, fresh_generation),
        );

        // The stale-generation eviction must be a no-op.
        evict_session(key, stale_generation);

        let guard = sessions().lock().expect("session table poisoned");
        let s = guard
            .get(&SessionKey::unpinned(key))
            .expect("fresh session must survive");
        assert_eq!(
            s.generation, fresh_generation,
            "stale-generation eviction must not drop the freshly-rotated session",
        );
        drop(guard);
        sessions()
            .lock()
            .expect("session table poisoned")
            .remove(&SessionKey::unpinned(key));
    }

    /// A late eviction against an already-evicted (or never-installed)
    /// entry is a quiet no-op rather than a panic. Companion to the
    /// `deposit_cookies_is_noop_when_session_missing` regression guard;
    /// pins the same property for the symmetric eviction path.
    #[test]
    fn evict_session_is_noop_when_session_missing() {
        let key = "evict-missing.invalid:4460";
        // Ensure no leftover from another test.
        sessions()
            .lock()
            .expect("session table poisoned")
            .remove(&SessionKey::unpinned(key));
        // Any generation ID will do — the entry is absent.
        evict_session(key, 1);
        let guard = sessions().lock().expect("session table poisoned");
        assert!(guard.get(&SessionKey::unpinned(key)).is_none());
    }

    /// End-to-end coverage for `nts_query`'s fail-fast eviction on
    /// AEAD authentication failure. Pre-installs a session pointing
    /// at a loopback faux server, then has the faux server reply
    /// with the client's own packet but with the LI/VN/Mode byte
    /// flipped from CLIENT (3) to SERVER (4). The mode check
    /// passes, but the AEAD-sealed AAD covers the *original* byte,
    /// so `s2c_key.open_packet` fails on a tag mismatch — surfaced
    /// as `NtsError::Authentication` and routed through
    /// `evict_on_rekey_signal`. The cached entry must be gone after the
    /// call returns so the caller's next `checkout` performs a
    /// fresh KE handshake instead of draining the rest of the
    /// now-stale cookie pool through identical failures and the
    /// per-source exponential backoff that produces the multi-hour
    /// recovery stall downstream consumers observed.
    struct DefaultTableFauxUdpOutcome {
        result: Result<NtsTimeSample, NtsError>,
        installed_generation: u64,
        remaining_generation: Option<u64>,
    }

    fn run_default_table_faux_udp_query(
        cookie_byte: u8,
        timeout_ms: u32,
        build_reply: impl FnOnce(&[u8]) -> Vec<u8> + Send + 'static,
    ) -> DefaultTableFauxUdpOutcome {
        struct SessionCleanup(SessionKey);
        impl Drop for SessionCleanup {
            fn drop(&mut self) {
                lock_recover(&default_session_table().map).remove(&self.0);
            }
        }

        let _shared = crate::nts::boottime::test_sync::shared();
        let faux_server = UdpSocket::bind("127.0.0.1:0").expect("bind faux server");
        faux_server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set faux server read timeout");
        let server_port = faux_server.local_addr().expect("local addr").port();
        let host = "127.0.0.1";
        let key = SessionKey::unpinned(&format!("{host}:{server_port}"));

        // Defensive cleanup in case a prior test crashed mid-run, plus RAII
        // cleanup on exit or panic so this test never leaks global state.
        sessions()
            .lock()
            .expect("session table poisoned")
            .remove(&key);
        let _cleanup = SessionCleanup(key.clone());

        let installed_generation = next_session_generation();
        let mut session = make_test_session(host, server_port, installed_generation);
        session.jar.put_many([vec![cookie_byte; 32]]);
        sessions()
            .lock()
            .expect("session table poisoned")
            .insert(key.clone(), session);

        let handler = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (n, src) = faux_server
                .recv_from(&mut buf)
                .expect("faux server recv_from");
            let reply = build_reply(&buf[..n]);
            faux_server
                .send_to(&reply, src)
                .expect("faux server send_to");
        });

        let result = nts_query(test_spec(host, server_port), timeout_ms, 64, None);
        handler.join().expect("faux server thread panicked");

        let remaining_generation = sessions()
            .lock()
            .expect("session table poisoned")
            .get(&key)
            .map(|entry| entry.generation);
        DefaultTableFauxUdpOutcome {
            result,
            installed_generation,
            remaining_generation,
        }
    }

    #[test]
    fn nts_query_evicts_session_on_aead_authentication_failure() {
        let out = run_default_table_faux_udp_query(0xAB, 2_000, |req| {
            // Flip mode bits in the LI/VN/Mode byte: CLIENT (3) ->
            // SERVER (4). The AEAD-sealed AAD covers the original
            // byte, so the client's S2C open will fail on a tag
            // mismatch — same shape as a real server-side master
            // key rotation.
            let mut reply = req.to_vec();
            reply[0] = (reply[0] & !0b0000_0111) | 0b0000_0100;
            reply
        });

        match out.result {
            Err(NtsError::Authentication { .. }) => {}
            other => panic!("expected NtsError::Authentication, got {other:?}"),
        }
        assert!(
            out.remaining_generation.is_none(),
            "fail-fast eviction must remove the session entry on AEAD authentication failure",
        );
    }

    /// Companion to the AEAD-eviction test: a non-AEAD protocol
    /// failure (server reply still in CLIENT mode, caught by
    /// `UnexpectedMode` before AEAD verify even runs) surfaces as
    /// `NtsError::NtpProtocol` and must NOT evict the session. The
    /// cached keys are still in sync with whatever the server
    /// holds, and a redundant re-handshake on every transient
    /// wire-shape glitch would defeat the whole point of the
    /// cookie pool.
    #[test]
    fn nts_query_preserves_session_on_non_authentication_failure() {
        // Echo the request back unmodified — mode is still CLIENT (3), which
        // `parse_server_response` rejects with `UnexpectedMode` before reaching
        // AEAD verify. The reply is discarded, so the query runs to its deadline.
        let out = run_default_table_faux_udp_query(0xCD, 1_000, <[u8]>::to_vec);

        match out.result {
            Err(NtsError::NtpProtocol { .. }) => {}
            other => panic!("expected NtsError::NtpProtocol, got {other:?}"),
        }
        assert_eq!(
            out.remaining_generation,
            Some(out.installed_generation),
            "non-authentication failures must leave the same cached session generation intact",
        );
    }

    /// End-to-end coverage for `nts_query`'s eviction on a
    /// standards-compliant RFC 8915 §5.7 NTSN Kiss-of-Death response.
    /// Pre-installs a session pointing at a loopback faux server, then
    /// has the faux server reply with a stratum-0 / `reference_id`=NTSN
    /// packet that echoes the request's Unique Identifier and contains
    /// no Authenticator (the shape a real server sends when its master
    /// key has rotated and the cookie can no longer be unwrapped).
    ///
    /// The previous AEAD-only eviction path missed this shape entirely:
    /// `parse_server_response` rejected it as `MissingAuthenticator`
    /// (mapped to `NtsError::NtpProtocol`) so the cached session
    /// survived and the caller would keep draining identical failures
    /// through the cookie pool. The new `NtpError::StaleCookie` arm
    /// surfaces the matching-UID NTSN distinctly and routes it through
    /// the same generation-guarded eviction as the AEAD path.
    #[test]
    fn nts_query_evicts_session_on_ntsn_kod_with_matching_uid() {
        use crate::nts::ntp::{ext_type, parse_extensions, HEADER_LEN};

        let out = run_default_table_faux_udp_query(0xEF, 2_000, |req| {
            // Recover the client's Unique Identifier so the reply can echo it
            // (RFC 8915 §5.7's MUST). Any other UID falls through to
            // MissingAuthenticator instead of StaleCookie.
            let exts = parse_extensions(&req[HEADER_LEN..]).expect("parse client extensions");
            let client_uid = exts
                .iter()
                .find(|ext| ext.field_type == ext_type::UNIQUE_IDENTIFIER)
                .expect("client request must include a Unique Identifier")
                .body
                .clone();
            crate::nts::test_helpers::craft_unauthenticated_ntsn(Some(&client_uid))
        });

        // The unauthenticated NTSN routes through `From<NtpError>` to
        // `NtpProtocol` for the Dart-facing diagnostic, but eviction
        // already fired pre-conversion inside `evict_on_rekey_signal`.
        match out.result {
            Err(NtsError::NtpProtocol {
                message: msg,
                kiss_code: Some(code),
                ..
            }) if msg.contains("NTSN") && code == "NTSN" => {}
            other => panic!("expected NtpProtocol(StaleCookie) for NTSN reply, got {other:?}"),
        }
        assert!(
            out.remaining_generation.is_none(),
            "RFC 8915 §5.7 NTSN with matching UID must evict the cached session",
        );
    }

    /// Off-path-attacker guard at the integration layer: an
    /// NTSN-shaped reply that does NOT echo the request's Unique
    /// Identifier carries no trust signal and must NOT evict the
    /// session. Pinning this here (not just in the parser unit
    /// tests) guarantees the integration path also refuses to act
    /// on a UID-mismatched NAK.
    #[test]
    fn nts_query_preserves_session_on_ntsn_kod_with_wrong_uid() {
        // Build an NTSN reply with a *different* UID — the shape an off-path
        // attacker would forge without observing our request. The reply is
        // discarded, so the query runs to its deadline.
        let out = run_default_table_faux_udp_query(0x12, 1_000, |_| {
            crate::nts::test_helpers::craft_unauthenticated_ntsn(Some(&[0xA5u8; 32]))
        });

        // Wrong-UID NTSN falls through to `MissingAuthenticator` in
        // the parser, which maps to `NtpProtocol` and bypasses the
        // eviction match arm.
        match out.result {
            Err(NtsError::NtpProtocol { .. }) => {}
            other => panic!("expected NtpProtocol for wrong-UID NTSN, got {other:?}"),
        }
        assert_eq!(
            out.remaining_generation,
            Some(out.installed_generation),
            "wrong-UID NTSN must not evict (no authenticity signal)",
        );
    }
}

/// Loopback exchanges in which the genuine reply is not the first datagram to
/// arrive (RFC 8915 §5.7: a packet that fails validation is discarded).
mod receive_loop {
    use super::*;
    use crate::nts::ntp::{ext_type, parse_extensions, NtpHeader, HEADER_LEN};
    use crate::nts::test_helpers::{craft_response_with, craft_unauthenticated_ntsn};

    /// What the server answers with, built from the request's UID and T1.
    struct Request {
        uid: Vec<u8>,
        t1: u64,
    }

    impl Request {
        /// Sealed under the all-zero keys of [`make_test_session`].
        fn genuine(&self) -> Vec<u8> {
            self.sealed(0, |_| {})
        }

        fn sealed(&self, key_byte: u8, tweak: impl FnOnce(&mut NtpHeader)) -> Vec<u8> {
            let key = AeadKey::from_keying_material(aead_ids::AES_SIV_CMAC_256, &[key_byte; 32])
                .expect("32-byte SIV key");
            craft_response_with(&self.uid, &[&[7; 64]], &key, &[], |h| {
                h.origin_timestamp = self.t1;
                tweak(h);
            })
        }
    }

    struct Outcome {
        result: Result<NtsTimeSample, NtsError>,
        session_kept: bool,
        took: Duration,
    }

    /// Run one query against a server that sends `replies` in order, pausing
    /// for each entry's delay first.
    fn exchange(
        timeout_ms: u32,
        replies: impl FnOnce(&Request) -> Vec<(Duration, Vec<u8>)> + Send + 'static,
    ) -> Outcome {
        let _shared = crate::nts::boottime::test_sync::shared();
        let server = UdpSocket::bind("127.0.0.1:0").expect("bind server");
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("server read timeout");
        let port = server.local_addr().expect("server addr").port();
        let client = NtsClient::new();
        let key = SessionKey::unpinned(&format!("127.0.0.1:{port}"));
        let mut session = make_test_session("127.0.0.1", port, next_session_generation());
        session.jar.put_many([vec![0xEF; 64]]);
        lock_recover(&client.table.map).insert(key.clone(), session);
        let handler = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (n, src) = server.recv_from(&mut buf).expect("server recv");
            let header: [u8; HEADER_LEN] = buf[..HEADER_LEN].try_into().expect("header");
            let request = Request {
                uid: parse_extensions(&buf[HEADER_LEN..n])
                    .expect("request extensions")
                    .into_iter()
                    .find(|e| e.field_type == ext_type::UNIQUE_IDENTIFIER)
                    .expect("request UID")
                    .body,
                t1: NtpHeader::from_bytes(&header).transmit_timestamp,
            };
            for (delay, reply) in replies(&request) {
                thread::sleep(delay);
                // The client may have stopped listening by now.
                let _ = server.send_to(&reply, src);
            }
        });
        let started = Instant::now();
        let result = client.query(test_spec("127.0.0.1", port), timeout_ms, 64, None);
        let took = started.elapsed();
        handler.join().expect("server thread");
        let session_kept = lock_recover(&client.table.map).contains_key(&key);
        Outcome {
            result,
            session_kept,
            took,
        }
    }

    const NOW: Duration = Duration::ZERO;

    #[test]
    fn a_genuine_reply_wins_over_any_datagram_discarded_before_it() {
        type Forge = fn(&Request) -> Vec<u8>;
        let forgeries: [(&str, Forge); 7] = [
            ("empty", |_| Vec::new()),
            ("too short", |_| vec![0; 4]),
            ("oversized", |_| vec![0xFF; 4096]),
            ("no authenticator", |r| r.genuine()[..84].to_vec()),
            ("NTSN for another request", |_| {
                craft_unauthenticated_ntsn(Some(&[0xA5; 32]))
            }),
            ("NTSN for this request", |r| {
                craft_unauthenticated_ntsn(Some(&r.uid))
            }),
            ("failed tag", |r| r.sealed(9, |_| {})),
        ];
        for (name, forge) in forgeries {
            let out = exchange(2_000, move |r| vec![(NOW, forge(r)), (NOW, r.genuine())]);
            let sample = out.result.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(sample.fresh_cookies, 1, "{name}");
            assert!(out.session_kept, "{name} must not evict the session");
        }
    }

    #[test]
    fn the_accepted_reply_supplies_the_round_trip() {
        let pause = Duration::from_millis(60);
        let out = exchange(2_000, move |r| {
            vec![(NOW, vec![0; 4]), (pause, r.genuine())]
        });
        let rtt = out.result.expect("genuine reply").round_trip_micros;
        assert!(rtt >= 60_000, "round trip {rtt} us belongs to the junk");
    }

    #[test]
    fn an_unanswered_rekey_signal_evicts_after_the_grace_period() {
        type Forge = fn(&Request) -> Vec<u8>;
        let signals: [(Forge, Option<&str>); 2] = [
            (|r| craft_unauthenticated_ntsn(Some(&r.uid)), Some("NTSN")),
            (|r| r.sealed(9, |_| {}), None),
        ];
        for (forge, code) in signals {
            // Junk first: the signal must still decide the outcome. Repeats
            // after it must not extend the wait.
            let out = exchange(5_000, move |r| {
                let mut replies = vec![(NOW, vec![0; 4]), (NOW, forge(r))];
                replies.extend((0..8).map(|_| (Duration::from_millis(100), forge(r))));
                // The known limit of the grace period: a genuine reply this
                // late does not save the session.
                replies.push((NOW, r.genuine()));
                replies
            });
            match (&out.result, code) {
                (Err(NtsError::NtpProtocol { kiss_code, .. }), Some(code)) => {
                    assert_eq!(kiss_code.as_deref(), Some(code));
                }
                (Err(NtsError::Authentication { .. }), None) => {}
                (other, _) => panic!("unexpected outcome {other:?}"),
            }
            assert!(!out.session_kept, "a rekey signal must evict");
            assert!(
                out.took >= REKEY_SIGNAL_GRACE,
                "gave up after {:?}",
                out.took
            );
            assert!(
                out.took < REKEY_SIGNAL_GRACE * 3,
                "waited {:?} of a 5 s budget",
                out.took
            );
        }
    }

    #[test]
    fn a_genuine_reply_inside_the_grace_period_keeps_the_session() {
        let out = exchange(5_000, |r| {
            vec![
                (NOW, craft_unauthenticated_ntsn(Some(&r.uid))),
                (REKEY_SIGNAL_GRACE / 4, r.genuine()),
            ]
        });
        assert!(out.result.is_ok(), "{:?}", out.result);
        assert!(out.session_kept);
    }

    #[test]
    fn an_authenticated_rejection_is_final() {
        type Tweak = fn(&mut NtpHeader);
        let rejections: [(&str, Tweak, Option<&str>); 4] = [
            (
                "RATE",
                |h| {
                    h.stratum = 0;
                    h.reference_id = *b"RATE";
                },
                Some("RATE"),
            ),
            (
                "authenticated NTSN",
                |h| {
                    h.stratum = 0;
                    h.reference_id = *b"NTSN";
                },
                Some("NTSN"),
            ),
            ("unsynchronized", |h| h.stratum = 16, None),
            ("wrong origin timestamp", |h| h.origin_timestamp ^= 1, None),
        ];
        for (name, tweak, code) in rejections {
            let out = exchange(5_000, move |r| {
                vec![(NOW, r.sealed(0, tweak)), (NOW, r.genuine())]
            });
            match &out.result {
                Err(NtsError::NtpProtocol { kiss_code, .. }) => {
                    assert_eq!(kiss_code.as_deref(), code, "{name}");
                }
                other => panic!("{name}: {other:?}"),
            }
            // Only NTSN says anything about the cookie and its keys.
            assert_eq!(out.session_kept, code != Some("NTSN"), "{name}");
            assert!(out.took < REKEY_SIGNAL_GRACE, "{name}: {:?}", out.took);
        }
    }

    #[test]
    fn junk_alone_reports_the_rejection_at_the_deadline() {
        let out = exchange(300, |_| vec![(NOW, vec![0; 4]); 3]);
        match &out.result {
            Err(NtsError::NtpProtocol {
                message, kiss_code, ..
            }) => {
                assert!(message.contains("48-byte header"), "{message}");
                assert_eq!(*kiss_code, None);
            }
            other => panic!("expected the rejection, got {other:?}"),
        }
        assert!(out.session_kept);
        assert!(out.took >= Duration::from_millis(290), "{:?}", out.took);
    }

    #[test]
    fn a_malformed_nonce_does_not_shorten_the_wait_or_evict_the_session() {
        fn exchange_gcm_siv(
            timeout_ms: u32,
            replies: impl FnOnce(&Request, &AeadKey) -> Vec<(Duration, Vec<u8>)> + Send + 'static,
        ) -> Outcome {
            let _shared = crate::nts::boottime::test_sync::shared();
            let server = UdpSocket::bind("127.0.0.1:0").expect("bind server");
            server
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("server read timeout");
            let port = server.local_addr().expect("server addr").port();
            let client = NtsClient::new();
            let key = SessionKey::unpinned(&format!("127.0.0.1:{port}"));
            let mut session = make_test_session("127.0.0.1", port, next_session_generation());
            let gcm_key = AeadKey::from_keying_material(aead_ids::AES_256_GCM_SIV, &[0u8; 32])
                .expect("32-byte GCM-SIV key");
            session.aead_id = aead_ids::AES_256_GCM_SIV;
            session.c2s_key = gcm_key.clone();
            session.s2c_key = gcm_key.clone();
            session.jar.put_many([vec![0xEF; 64]]);
            lock_recover(&client.table.map).insert(key.clone(), session);
            let handler = thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let (n, src) = server.recv_from(&mut buf).expect("server recv");
                let header: [u8; HEADER_LEN] = buf[..HEADER_LEN].try_into().expect("header");
                let request = Request {
                    uid: parse_extensions(&buf[HEADER_LEN..n])
                        .expect("request extensions")
                        .into_iter()
                        .find(|e| e.field_type == ext_type::UNIQUE_IDENTIFIER)
                        .expect("request UID")
                        .body,
                    t1: NtpHeader::from_bytes(&header).transmit_timestamp,
                };
                for (delay, reply) in replies(&request, &gcm_key) {
                    thread::sleep(delay);
                    let _ = server.send_to(&reply, src);
                }
            });
            let started = Instant::now();
            let result = client.query(test_spec("127.0.0.1", port), timeout_ms, 64, None);
            let took = started.elapsed();
            handler.join().expect("server thread");
            let session_kept = lock_recover(&client.table.map).contains_key(&key);
            Outcome {
                result,
                session_kept,
                took,
            }
        }

        fn bad_nonce_packet(r: &Request) -> Vec<u8> {
            use crate::nts::ntp::{encode_authenticator_body, encode_extension, mode, VERSION_4};
            let mut header = NtpHeader::client_request(0);
            header.li_vn_mode = (VERSION_4 << 3) | mode::SERVER;
            header.stratum = 1;
            header.origin_timestamp = r.t1;
            let mut pkt = header.to_bytes().to_vec();
            pkt.extend_from_slice(&encode_extension(ext_type::UNIQUE_IDENTIFIER, &r.uid));
            let mut bad_nonce = [0u8; 1];
            getrandom::fill(&mut bad_nonce).expect("generate malformed nonce");
            let auth = encode_authenticator_body(&bad_nonce, &[0u8; 16], 0).expect("1-byte nonce");
            pkt.extend_from_slice(&encode_extension(ext_type::NTS_AUTHENTICATOR, &auth));
            pkt
        }

        // A genuine reply arriving past REKEY_SIGNAL_GRACE still wins and
        // keeps the session.
        let past_grace = REKEY_SIGNAL_GRACE + Duration::from_millis(150);
        let out = exchange_gcm_siv(2_000, move |r, key| {
            let genuine = craft_response_with(&r.uid, &[&[7; 64]], key, &[], |h| {
                h.origin_timestamp = r.t1;
            });
            vec![(NOW, bad_nonce_packet(r)), (past_grace, genuine)]
        });
        assert!(out.result.is_ok(), "{:?}", out.result);
        assert!(out.session_kept);

        // With no genuine reply, wait the full deadline (past the 500 ms
        // grace period), keep the session, and surface non-refusal
        // NtpProtocol rather than Authentication.
        let out = exchange_gcm_siv(800, move |r, _| vec![(NOW, bad_nonce_packet(r))]);
        assert!(
            matches!(
                &out.result,
                Err(NtsError::NtpProtocol {
                    message,
                    kiss_code: None,
                    ..
                }) if message.contains("nonce")
            ),
            "{:?}",
            out.result
        );
        assert!(out.session_kept);
        assert!(out.took >= Duration::from_millis(750), "{:?}", out.took);
    }

    #[test]
    fn a_short_ciphertext_does_not_shorten_the_wait_or_evict_the_session() {
        fn short_ct_packet(r: &Request) -> Vec<u8> {
            use crate::nts::ntp::{encode_authenticator_body, encode_extension, mode, VERSION_4};
            let mut header = NtpHeader::client_request(0);
            header.li_vn_mode = (VERSION_4 << 3) | mode::SERVER;
            header.stratum = 1;
            header.origin_timestamp = r.t1;
            let mut pkt = header.to_bytes().to_vec();
            pkt.extend_from_slice(&encode_extension(ext_type::UNIQUE_IDENTIFIER, &r.uid));
            let mut nonce = [0u8; 16];
            getrandom::fill(&mut nonce).expect("generate test nonce");
            let auth = encode_authenticator_body(&nonce, &[0u8; 4], 0).expect("short ciphertext");
            pkt.extend_from_slice(&encode_extension(ext_type::NTS_AUTHENTICATOR, &auth));
            pkt
        }

        // A genuine reply arriving past REKEY_SIGNAL_GRACE still wins and
        // keeps the session.
        let past_grace = REKEY_SIGNAL_GRACE + Duration::from_millis(150);
        let out = exchange(2_000, move |r| {
            vec![(NOW, short_ct_packet(r)), (past_grace, r.genuine())]
        });
        assert!(out.result.is_ok(), "{:?}", out.result);
        assert!(out.session_kept);

        // Without a genuine reply, wait the full deadline, keep the
        // session, and surface MalformedAuthenticator as non-refusal
        // NtpProtocol.
        let out = exchange(800, move |r| vec![(NOW, short_ct_packet(r))]);
        assert!(
            matches!(
                &out.result,
                Err(NtsError::NtpProtocol {
                    message,
                    kiss_code: None,
                    ..
                }) if message.contains("malformed")
            ),
            "{:?}",
            out.result
        );
        assert!(out.session_kept);
        assert!(out.took >= Duration::from_millis(750), "{:?}", out.took);
    }

    #[test]
    fn a_reply_stamped_at_or_after_rekey_grace_is_rejected() {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};
        let _exclusive = test_sync::exclusive();

        let server = UdpSocket::bind("127.0.0.1:0").expect("bind server");
        let client = UdpSocket::bind("127.0.0.1:0").expect("bind client");
        client
            .connect(server.local_addr().expect("server addr"))
            .expect("connect client");
        let client_addr = client.local_addr().expect("client addr");

        let key = AeadKey::from_keying_material(aead_ids::AES_SIV_CMAC_256, &[0u8; 32])
            .expect("32-byte SIV key");
        let uid = vec![0x42u8; 32];
        let t1 = 0xDEAD_BEEF_CAFE_F00Du64;
        let forged_ntsn = craft_unauthenticated_ntsn(Some(&uid));
        let genuine = craft_response_with(&uid, &[&[7; 64]], &key, &[], |h| {
            h.origin_timestamp = t1;
        });
        server
            .send_to(&forged_ntsn, client_addr)
            .expect("send ntsn");
        server.send_to(&genuine, client_addr).expect("send genuine");

        // Clock reads:
        // 1: start (0 ms) -> call deadline is 5000 ms
        // 2: iter 1 elapsed_since (0 ms)
        // 3: iter 1 receipt for NTSN (10 ms) -> rekey grace deadline is 510 ms
        // 4: iter 2 elapsed_since (500 ms -> 10 ms remain, arm_recv succeeds)
        // 5: iter 2 receipt for late genuine reply (510 ms == grace deadline,
        //    still well before the 5000 ms call deadline)
        let mut ms_reads = [0i64, 0, 10, 500, 510].into_iter();
        let result = with_raw_override(
            move || {
                let ms = ms_reads.next().expect("unexpected extra clock read");
                Ok(RawSample::Linux {
                    sec: 100 + ms / 1_000,
                    nsec: (ms % 1_000) * 1_000_000,
                })
            },
            || {
                let clock = SequentialReader::bind();
                let timeout = Duration::from_secs(5);
                let started = clock.instant().expect("start");
                let deadline = started.checked_add(timeout).expect("deadline");
                let req = SentRequest {
                    clock: &clock,
                    socket: &client,
                    deadline,
                    sent_at: started,
                    send_at: AwakeInstant::now(),
                    uid: &uid,
                    transmit_timestamp: t1,
                    s2c_key: &key,
                };
                req.receive()
            },
        );
        assert!(
            matches!(result, Err(NoReply::Rejected(NtpError::StaleCookie))),
            "expected StaleCookie rejection at grace boundary, got {}",
            match result {
                Ok(_) => "Ok(VerifiedReply)".to_owned(),
                Err(NoReply::Rejected(e)) => format!("Err(Rejected({e:?}))"),
                Err(NoReply::Failed(e)) => format!("Err(Failed({e:?}))"),
            }
        );
    }

    #[test]
    fn ntp_aead_error_mapping_keeps_tag_failures_terminal_and_invalid_nonce_recoverable() {
        use crate::nts::aead::AeadError;
        assert!(matches!(
            NtsError::from(NtpError::Aead(AeadError::OpenFailed)),
            NtsError::Authentication { .. }
        ));
        assert!(matches!(
            NtsError::from(NtpError::Aead(AeadError::SealFailed)),
            NtsError::Authentication { .. }
        ));
        assert!(matches!(
            NtsError::from(NtpError::Aead(AeadError::InvalidNonceLength {
                actual: 1,
                expected: 12,
            })),
            NtsError::NtpProtocol {
                kiss_code: None,
                ..
            }
        ));
    }

    #[test]
    fn silence_is_still_a_timeout() {
        let out = exchange(200, |_| Vec::new());
        assert!(
            matches!(
                out.result,
                Err(NtsError::Timeout {
                    phase: TimeoutPhase::Ntp,
                    trust_backend: Some(TrustBackend::Platform),
                })
            ),
            "{:?}",
            out.result
        );
        assert!(out.session_kept);
    }
}

mod udp_deadline_and_errors {
    use super::*;

    /// A hostname that resolves to nothing maps to a structured
    /// `NtsError::Network` rather than panicking. We use the
    /// `.invalid` reserved TLD (RFC 6761 §6.4) so the test never
    /// hits a real DNS responder.
    #[test]
    fn bind_connected_udp_reports_dns_failure() {
        let clock = SequentialReader::bind();
        let err = bind_connected_udp_using(
            &clock,
            "no-such-host.invalid",
            123,
            NtpAddress::Lookup {
                ke_peer: None,
                from_server_record: false,
            },
            deadline_after(&clock, Duration::from_millis(500)),
            64,
            system_lookup,
        )
        .expect_err("must fail");
        match err {
            NtsError::Network {
                message: msg,
                cause,
                ..
            } => {
                assert_eq!(cause, NetworkErrorCause::DnsFailure);
                assert!(
                    msg.contains("no-such-host.invalid"),
                    "expected hostname in error, got {msg}",
                );
            }
            other => panic!("expected NtsError::Network, got {other:?}"),
        }
    }

    #[test]
    fn bind_connected_udp_empty_address_list_reports_dns_failure() {
        let clock = SequentialReader::bind();
        let err = bind_connected_udp_using(
            &clock,
            "empty.invalid",
            123,
            NtpAddress::Lookup {
                ke_peer: None,
                from_server_record: false,
            },
            deadline_after(&clock, Duration::from_secs(1)),
            64,
            |_host, _port| Ok(vec![]),
        )
        .expect_err("empty address list must fail");
        match err {
            NtsError::Network {
                message,
                cause,
                trust_backend: None,
            } => {
                assert_eq!(cause, NetworkErrorCause::DnsFailure);
                assert!(message.contains("no addresses resolved"), "{message}");
            }
            _ => panic!("expected NtsError::Network with DnsFailure"),
        }
    }

    #[test]
    fn ke_error_and_io_error_map_every_network_cause() {
        use std::io::ErrorKind;

        match NtsError::from(KeError::Dns(std::io::Error::other("lookup-failed"))) {
            NtsError::Network {
                message,
                cause,
                trust_backend: None,
            } => {
                assert_eq!(cause, NetworkErrorCause::DnsFailure);
                assert!(message.contains("lookup-failed"), "{message}");
            }
            _ => panic!("KeError::Dns must map to NtsError::Network"),
        }

        let cases = [
            (
                "network_unreachable",
                ErrorKind::NetworkUnreachable,
                NetworkErrorCause::Unreachable,
            ),
            (
                "host_unreachable",
                ErrorKind::HostUnreachable,
                NetworkErrorCause::Unreachable,
            ),
            (
                "network_down",
                ErrorKind::NetworkDown,
                NetworkErrorCause::Unreachable,
            ),
            (
                "addr_not_available",
                ErrorKind::AddrNotAvailable,
                NetworkErrorCause::Unreachable,
            ),
            (
                "connection_refused",
                ErrorKind::ConnectionRefused,
                NetworkErrorCause::Refused,
            ),
            (
                "connection_reset",
                ErrorKind::ConnectionReset,
                NetworkErrorCause::ConnectionLost,
            ),
            (
                "connection_aborted",
                ErrorKind::ConnectionAborted,
                NetworkErrorCause::ConnectionLost,
            ),
            (
                "broken_pipe",
                ErrorKind::BrokenPipe,
                NetworkErrorCause::ConnectionLost,
            ),
            (
                "unexpected_eof",
                ErrorKind::UnexpectedEof,
                NetworkErrorCause::ConnectionLost,
            ),
            (
                "permission_denied",
                ErrorKind::PermissionDenied,
                NetworkErrorCause::Other,
            ),
        ];

        for (label, kind, expected) in cases {
            match NtsError::from(KeError::Io(std::io::Error::new(kind, label))) {
                NtsError::Network { message, cause, .. } => {
                    assert_eq!(cause, expected, "{label}");
                    assert!(message.contains(label), "{label}: {message}");
                }
                _ => panic!("{label}: expected NtsError::Network from KeError::Io"),
            }
            match NtsError::from(std::io::Error::new(kind, label)) {
                NtsError::Network { message, cause, .. } => {
                    assert_eq!(cause, expected, "{label}");
                    assert!(message.contains(label), "{label}: {message}");
                }
                _ => panic!("{label}: expected NtsError::Network from io::Error"),
            }
        }
    }

    #[test]
    fn connect_udp_candidates_applies_multi_address_cause_precedence() {
        use std::io::ErrorKind;

        let clock = SequentialReader::bind();
        let deadline = UdpDeadline::at(&clock, deadline_after(&clock, Duration::from_secs(1)));
        let cases = [
            (
                "unreachable_then_refused",
                vec![ErrorKind::NetworkUnreachable, ErrorKind::ConnectionRefused],
                NetworkErrorCause::Refused,
            ),
            (
                "refused_then_unreachable",
                vec![ErrorKind::ConnectionRefused, ErrorKind::NetworkUnreachable],
                NetworkErrorCause::Refused,
            ),
            (
                "other_then_unreachable",
                vec![ErrorKind::PermissionDenied, ErrorKind::HostUnreachable],
                NetworkErrorCause::Unreachable,
            ),
            (
                "unreachable_then_other",
                vec![ErrorKind::HostUnreachable, ErrorKind::PermissionDenied],
                NetworkErrorCause::Unreachable,
            ),
            (
                "refused_then_connection_lost",
                vec![ErrorKind::ConnectionRefused, ErrorKind::ConnectionReset],
                NetworkErrorCause::ConnectionLost,
            ),
            (
                "connection_lost_then_refused",
                vec![ErrorKind::ConnectionReset, ErrorKind::ConnectionRefused],
                NetworkErrorCause::ConnectionLost,
            ),
            (
                "single_unreachable",
                vec![ErrorKind::NetworkUnreachable],
                NetworkErrorCause::Unreachable,
            ),
            (
                "single_refused",
                vec![ErrorKind::ConnectionRefused],
                NetworkErrorCause::Refused,
            ),
            (
                "single_connection_lost",
                vec![ErrorKind::BrokenPipe],
                NetworkErrorCause::ConnectionLost,
            ),
            (
                "single_other",
                vec![ErrorKind::PermissionDenied],
                NetworkErrorCause::Other,
            ),
        ];

        for (label, kinds, expected) in cases {
            let candidates: Vec<SocketAddr> = (0..kinds.len())
                .map(|i| SocketAddr::from(([192, 0, 2, (i + 1) as u8], 123)))
                .collect();
            let mut idx = 0usize;
            let err =
                connect_udp_candidates(&deadline, "multi.invalid", 123, &candidates, |_, a| {
                    let kind = kinds[idx];
                    idx += 1;
                    Err(UdpAttemptFailure::Io {
                        context: format!("connect {a}"),
                        err: std::io::Error::new(kind, label),
                    })
                })
                .expect_err("all candidates fail");
            match err {
                NtsError::Network { message, cause, .. } => {
                    assert_eq!(cause, expected, "{label}");
                    assert!(
                        message.contains("failed to bind/connect any of"),
                        "{label}: {message}"
                    );
                    assert!(message.contains(label), "{label}: {message}");
                }
                _ => panic!("{label}: expected NtsError::Network"),
            }
        }
    }

    #[test]
    fn bind_connected_udp_preserves_lookup_timeout_and_saturation_phases() {
        for (kind, expected_phase) in [
            (std::io::ErrorKind::TimedOut, TimeoutPhase::DnsTimeout),
            (std::io::ErrorKind::WouldBlock, TimeoutPhase::DnsSaturation),
        ] {
            let clock = SequentialReader::bind();
            let err = bind_connected_udp_using(
                &clock,
                "example.invalid",
                123,
                NtpAddress::Lookup {
                    ke_peer: None,
                    from_server_record: false,
                },
                deadline_after(&clock, Duration::from_secs(1)),
                64,
                move |_host, _port| Err(std::io::Error::new(kind, "lookup fault")),
            )
            .expect_err("lookup fault must fail");
            assert!(
                matches!(
                    err,
                    NtsError::Timeout {
                        phase,
                        trust_backend: None,
                    } if phase == expected_phase
                ),
                "expected Timeout({expected_phase:?}) for {kind:?}, got {err:?}",
            );
        }
    }

    /// Slow-DNS regression guard for [`bind_connected_udp_using`]. Injects a
    /// resolver that blocks past the budget and asserts the call
    /// returns `NtsError::Timeout { phase: TimeoutPhase::DnsTimeout, trust_backend: None }` (not
    /// `NtsError::Network`) well inside the cap. Pinning the phase
    /// tag here is what consumers of the post-`nts-r2l` API rely on
    /// to attribute the failure to a stalled `getaddrinfo` rather
    /// than to a downstream NTP or KE step. Companion to
    /// `dns::tests::slow_resolver_*` and
    /// `nts::ke::tests::connect_with_timeout_surfaces_slow_dns_*`; see
    /// `nts-6ka` for the full set of injection points.
    #[test]
    fn bind_connected_udp_surfaces_slow_dns_as_timeout() {
        let budget = Duration::from_millis(50);
        let clock = SequentialReader::bind();
        let started = Instant::now();
        let result = bind_connected_udp_using(
            &clock,
            "ignored.invalid",
            0,
            NtpAddress::Lookup {
                ke_peer: None,
                from_server_record: false,
            },
            deadline_after(&clock, budget),
            64,
            |_host, _port| {
                std::thread::sleep(Duration::from_secs(2));
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], 0))])
            },
        );
        let elapsed = started.elapsed();

        match result {
            Err(NtsError::Timeout {
                phase: TimeoutPhase::DnsTimeout,
                trust_backend: None,
            }) => {}
            other => panic!("slow-DNS path must surface as Timeout(DnsTimeout), got {other:?}",),
        }
        let cap = budget * 5;
        assert!(
            elapsed < cap,
            "bind_connected_udp_using took {elapsed:?} (> {cap:?}); \
         resolver budget did not propagate",
        );
    }

    /// Pins the `UdpDeadline::remaining_or_timeout` contract: once the
    /// anchored instant has passed, the helper short-circuits with
    /// `NtsError::Timeout(_)` rather than handing back a zero-length
    /// `Duration` (which the platform would reject when fed to
    /// `set_read_timeout`). The connect/bind path in
    /// `bind_connected_udp_using` relies on this to surface budget
    /// exhaustion as a phase-tagged `Timeout` instead of
    /// `NtsError::Network`.
    #[test]
    fn udp_deadline_remaining_or_timeout_after_expiry() {
        let clock = SequentialReader::bind();
        let d = UdpDeadline::new(&clock, Duration::from_micros(1)).expect("strict clock");
        std::thread::sleep(Duration::from_millis(10));
        let remaining = d.remaining().expect("expiry is not a fault");
        assert!(remaining.is_zero(), "expired deadline must report zero");
        match d.remaining_or_timeout(TimeoutPhase::Ntp) {
            Err(NtsError::Timeout {
                phase: TimeoutPhase::Ntp,
                trust_backend: None,
            }) => {}
            other => panic!("expired deadline must yield Timeout(Ntp), got {other:?}"),
        }
    }

    /// Drives `bind_connected_udp_using` against a 127.0.0.1 echo
    /// socket but injects a resolver that consumes the bulk of the
    /// budget before returning. The post-bind `set_read_timeout` /
    /// `set_write_timeout` calls must see the *remaining* budget, not
    /// the caller's original `timeout`. We pin both bounds on the
    /// resulting socket: strictly less than the original budget (the
    /// regression this test guards against would re-arm the full
    /// duration) and strictly positive (a zero-length deadline would
    /// short-circuit before bind). Companion to nts-zf2.
    #[test]
    fn bind_connected_udp_socket_timeouts_reflect_remaining_budget() {
        let echo = UdpSocket::bind("127.0.0.1:0").expect("bind echo");
        let echo_addr = echo.local_addr().expect("local addr");
        let echo_port = echo_addr.port();

        let budget = Duration::from_millis(500);
        let dns_consumes = Duration::from_millis(200);
        let clock = SequentialReader::bind();
        let UdpBindOutcome { socket, .. } = bind_connected_udp_using(
            &clock,
            "ignored.invalid",
            echo_port,
            NtpAddress::Lookup {
                ke_peer: None,
                from_server_record: false,
            },
            deadline_after(&clock, budget),
            64,
            move |_host, _port| {
                std::thread::sleep(dns_consumes);
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], echo_port))])
            },
        )
        .expect("bind_connected_udp_using");

        let read_t = socket
            .read_timeout()
            .expect("read_timeout call ok")
            .expect("read timeout set");
        let write_t = socket
            .write_timeout()
            .expect("write_timeout call ok")
            .expect("write timeout set");

        // The original `timeout` was 500 ms and the resolver burned
        // 200 ms of it; the post-bind socket timeouts must therefore
        // be strictly less than 500 ms (and not zero). Allow
        // generous slack on the upper bound so this test is robust
        // to scheduling jitter on slow CI runners while still
        // catching the regression — re-arming the full `timeout`
        // would land the socket timeout at exactly 500 ms.
        #[expect(
            clippy::unchecked_time_subtraction,
            reason = "test-local: `budget` is the locally-constructed 500 ms \
                  timeout from the prior assertion block, well above the \
                  50 ms slack subtrahend; underflow is impossible by \
                  construction"
        )]
        let upper_bound = budget - Duration::from_millis(50);
        assert!(
            read_t > Duration::ZERO && read_t < upper_bound,
            "read_timeout {read_t:?} must be in (0, {upper_bound:?}); \
         original budget was {budget:?} and DNS consumed ~{dns_consumes:?}",
        );
        assert!(
            write_t > Duration::ZERO && write_t < upper_bound,
            "write_timeout {write_t:?} must be in (0, {upper_bound:?}); \
         original budget was {budget:?} and DNS consumed ~{dns_consumes:?}",
        );
    }

    #[derive(Clone, Copy, Debug)]
    enum UdpArmDir {
        Read,
        Write,
    }

    impl UdpArmDir {
        fn set(self, socket: &UdpSocket, timeout: Option<Duration>) {
            match self {
                Self::Read => socket.set_read_timeout(timeout).expect("set_read_timeout"),
                Self::Write => socket
                    .set_write_timeout(timeout)
                    .expect("set_write_timeout"),
            }
        }

        fn get(self, socket: &UdpSocket) -> Duration {
            match self {
                Self::Read => socket
                    .read_timeout()
                    .expect("read_timeout call ok")
                    .expect("read timeout still set"),
                Self::Write => socket
                    .write_timeout()
                    .expect("write_timeout call ok")
                    .expect("write timeout still set"),
            }
        }

        fn arm(self, dl: &UdpDeadline<'_>, socket: &UdpSocket) -> Result<Duration, NtsError> {
            match self {
                Self::Read => dl.arm_read(socket),
                Self::Write => dl.arm_write(socket),
            }
        }
    }

    /// Asserts `UdpDeadline::arm_write` and `arm_read` shrink the socket
    /// timeouts to track the call-wide anchor.
    #[test]
    fn udp_deadline_arm_shrinks_socket_timeout() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        for dir in [UdpArmDir::Write, UdpArmDir::Read] {
            let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
            let bind_time_value = Duration::from_secs(5);
            dir.set(&socket, Some(bind_time_value));

            let total = Duration::from_millis(500);
            let (remaining, armed) =
                crate::nts::boottime::with_raw_override(scripted_clock([0, 200_000_000]), || {
                    let clock = SequentialReader::bind();
                    let dl = UdpDeadline::new(&clock, total).expect("anchor deadline");
                    let remaining = dir.arm(&dl, &socket).expect("non-zero remaining yields Ok");
                    (remaining, dir.get(&socket))
                });
            assert_eq!(remaining, Duration::from_millis(300), "{dir:?}");
            assert_eq!(
                armed, remaining,
                "{dir:?}: socket timeout must reflect the helper's returned remaining",
            );
            assert!(
                armed < bind_time_value,
                "{dir:?}: re-armed timeout {armed:?} must be strictly less than \
             the seeded bind-time value {bind_time_value:?}",
            );
            assert!(
                armed < total,
                "{dir:?}: re-armed timeout {armed:?} must be strictly less than total {total:?}",
            );
        }
    }

    /// Expired-budget arm of `UdpDeadline::arm_write` and `arm_read`. Must
    /// fail with `Timeout(Ntp)` and leave the socket untouched.
    #[test]
    fn udp_deadline_arm_short_circuits_after_expiry() {
        let _shared = crate::nts::boottime::test_sync::shared();
        for dir in [UdpArmDir::Write, UdpArmDir::Read] {
            let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
            let initial = Duration::from_secs(5);
            dir.set(&socket, Some(initial));

            let clock = SequentialReader::bind();
            let dl = UdpDeadline::at(&clock, BootInstant::from_micros(0));
            match dir.arm(&dl, &socket) {
                Err(NtsError::Timeout {
                    phase: TimeoutPhase::Ntp,
                    trust_backend: None,
                }) => {}
                other => panic!("{dir:?}: expired deadline must yield Timeout(Ntp), got {other:?}"),
            }
            let got = dir.get(&socket);
            assert_eq!(
                got, initial,
                "{dir:?}: expired short-circuit must not re-arm the socket; got {got:?}",
            );
        }
    }

    /// Pins `From<KeError> for NtsError` for every variant of the
    /// `KeTimeoutPhase` taxonomy. The mapping is the load-bearing
    /// hand-off between the KE layer's phase-tagged failure shape and
    /// the public Dart-facing `NtsError::Timeout(TimeoutPhase)`
    /// surface; a regression that drops one of the variants would
    /// silently re-route the failure through `KeProtocol` (the
    /// catch-all arm) and lose the attribution. The pre-existing
    /// `connect_with_timeout_*` and `bind_connected_udp_*` tests cover
    /// `Connect` and `DnsTimeout` end-to-end; this mapping test
    /// closes the residual gap on `DnsSaturation`, `Tls`, and
    /// `KeRecordIo`, and pins the full set together so the taxonomy
    /// is checked exhaustively in one place.
    #[test]
    fn ke_phase_timeout_maps_to_nts_timeout_for_every_phase() {
        let cases = [
            (KeTimeoutPhase::DnsSaturation, TimeoutPhase::DnsSaturation),
            (KeTimeoutPhase::DnsTimeout, TimeoutPhase::DnsTimeout),
            (KeTimeoutPhase::Connect, TimeoutPhase::Connect),
            (KeTimeoutPhase::Tls, TimeoutPhase::Tls),
            (KeTimeoutPhase::KeRecordIo, TimeoutPhase::KeRecordIo),
        ];
        for (ke_phase, expected) in cases {
            let mapped = NtsError::from(KeError::PhaseTimeout(ke_phase));
            match mapped {
                NtsError::Timeout { phase: got, .. } => assert_eq!(
                    got, expected,
                    "KeTimeoutPhase::{ke_phase:?} mapped to NtsError::Timeout({got:?}); \
                 expected NtsError::Timeout({expected:?})",
                ),
                other => panic!(
                    "KeTimeoutPhase::{ke_phase:?} produced {other:?}; \
                 expected NtsError::Timeout({expected:?})",
                ),
            }
        }
    }

    /// Pins `From<io::Error> for NtsError` for the UDP send/recv
    /// path. Both `TimedOut` (the standard read/write-timeout
    /// signal) and `WouldBlock` (the socket-non-blocking edge case
    /// some platforms surface for an expired SO_RCVTIMEO) must land
    /// on `Timeout(Ntp)` — that conversion site is reached only by
    /// `socket.send` / `socket.recv` in `nts_query` (the KE pipeline
    /// has its own phase-aware funnel, see the rustdoc on the
    /// `From<io::Error>` impl), so `Ntp` is the only correct tag.
    #[test]
    fn io_error_timed_out_or_would_block_maps_to_timeout_ntp() {
        for kind in [std::io::ErrorKind::TimedOut, std::io::ErrorKind::WouldBlock] {
            let io_err = std::io::Error::from(kind);
            match NtsError::from(io_err) {
                NtsError::Timeout {
                    phase: TimeoutPhase::Ntp,
                    trust_backend: None,
                } => {}
                other => panic!(
                    "io::Error of {kind:?} mapped to {other:?}; \
                 expected NtsError::Timeout(Ntp)",
                ),
            }
        }
    }

    /// End-to-end UDP send/recv-timeout regression. Binds a real
    /// `UdpSocket` against an unbound loopback port, arms a tight
    /// `SO_RCVTIMEO`, and proves that the `io::Error` the kernel
    /// returns from `recv` flows through `From<io::Error> for
    /// NtsError` as `Timeout(Ntp)`. This is the integration-level
    /// counterpart to the mapping unit test above and pins the
    /// "actual UDP send/recv timeout" path the public API surfaces
    /// to callers diagnosing a stalled NTPv4 round-trip.
    #[test]
    fn udp_recv_timeout_surfaces_as_timeout_ntp() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind UDP socket");
        // Connect to a port we own but never read from, so any send
        // is silently absorbed and the recv has nothing to read.
        let absorber = UdpSocket::bind("127.0.0.1:0").expect("bind absorber");
        let absorber_addr = absorber.local_addr().expect("absorber local_addr");
        socket.connect(absorber_addr).expect("connect to absorber");
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("set_read_timeout");

        let mut buf = [0u8; 16];
        let started = Instant::now();
        let io_err = socket
            .recv(&mut buf)
            .expect_err("recv with no peer must time out");
        let elapsed = started.elapsed();
        assert!(
            matches!(
                io_err.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock,
            ),
            "recv produced {:?} (kind {:?}); expected TimedOut/WouldBlock",
            io_err,
            io_err.kind(),
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "recv took {elapsed:?}; SO_RCVTIMEO did not fire",
        );
        match NtsError::from(io_err) {
            NtsError::Timeout {
                phase: TimeoutPhase::Ntp,
                trust_backend: None,
            } => {}
            other => panic!(
                "UDP recv timeout mapped to {other:?}; \
             expected NtsError::Timeout(Ntp)",
            ),
        }
    }

    /// Pins the `From<KePhaseTimings> for PhaseTimings` mapping.
    /// The Dart-facing struct is reconstructed inside `nts_query` and
    /// `nts_warm_cookies` from the KE-side breakdown; if a future
    /// edit drops or reorders one of the four micro fields the
    /// caller-visible timing dashboard would silently lose a phase.
    #[test]
    fn from_ke_phase_timings_for_phase_timings_preserves_all_micro_fields() {
        let ke = KePhaseTimings {
            dns_micros: 11,
            connect_micros: 22,
            tls_handshake_micros: 33,
            ke_record_io_micros: 44,
        };
        let pt: PhaseTimings = ke.into();
        assert_eq!(pt.dns_micros, 11);
        assert_eq!(pt.connect_micros, 22);
        assert_eq!(pt.tls_handshake_micros, 33);
        assert_eq!(pt.ke_record_io_micros, 44);
    }

    /// `Display for NtsError` is the format consumers see when an
    /// error escapes the public API as a string. The `Timeout` arm
    /// must include the phase tag verbatim — without it the new
    /// taxonomy is invisible to anything reading
    /// `format!("{e}")` rather than matching the enum directly.
    #[test]
    fn display_renders_timeout_with_phase_tag() {
        for phase in [
            TimeoutPhase::DnsSaturation,
            TimeoutPhase::DnsTimeout,
            TimeoutPhase::Connect,
            TimeoutPhase::Tls,
            TimeoutPhase::KeRecordIo,
            TimeoutPhase::Ntp,
        ] {
            let rendered = format!(
                "{}",
                NtsError::Timeout {
                    phase,
                    trust_backend: None
                }
            );
            let tag = format!("{phase:?}");
            assert!(
                rendered.contains(&tag),
                "Display for Timeout({phase:?}) was {rendered:?}; \
             expected to contain {tag:?}",
            );
        }
    }

    /// Pins the non-timeout half of `From<KeError> for NtsError`:
    /// `KeError::Io` must surface as `NtsError::Network` with the
    /// underlying diagnostic preserved, not collapsed into a
    /// timeout. The phase-timeout half is exhausted by
    /// `ke_phase_timeout_maps_to_nts_timeout_for_every_phase`; this
    /// one guards against a future edit that mistakenly routes a
    /// real I/O failure (NXDOMAIN, ECONNREFUSED, …) through the
    /// timeout taxonomy.
    #[test]
    fn from_ke_error_io_routes_to_network_with_diagnostic() {
        let io = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "kex-refused");
        match NtsError::from(KeError::Io(io)) {
            NtsError::Network { message: msg, .. } => assert!(
                msg.contains("kex-refused"),
                "Network message {msg:?} dropped the underlying diagnostic",
            ),
            other => panic!("KeError::Io mapped to {other:?}; expected NtsError::Network",),
        }
    }

    /// Pins the call-wide budget contract enforced by
    /// [`UdpDeadline::remaining_or_timeout`] between the KE phases and the
    /// UDP-setup leg. Using an absolute deadline with microsecond precision,
    /// once the clock meets or exceeds the deadline the method short-circuits
    /// with `Timeout(Ntp)` rather than handing back `Duration::ZERO` (which
    /// would let `bind_connected_udp_using` re-anchor a near-zero deadline
    /// and emit a misleading `DnsTimeout` tag for what is in fact a post-KE
    /// budget exhaustion). A positive remainder propagates through unchanged,
    /// including a one-microsecond boundary.
    #[test]
    fn udp_deadline_remaining_or_timeout_short_circuits_at_or_past_deadline() {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};
        let _shared = test_sync::shared();
        let sample = |sec| Ok(RawSample::Linux { sec, nsec: 0 });
        let clock = SequentialReader::bind();
        with_raw_override(
            {
                let mut readings = [100, 101, 101].into_iter();
                move || sample(readings.next().unwrap())
            },
            || {
                let dl = UdpDeadline::at(&clock, BootInstant::from_micros(100_000_000));
                assert!(matches!(
                    dl.remaining_or_timeout(TimeoutPhase::Ntp),
                    Err(NtsError::Timeout {
                        phase: TimeoutPhase::Ntp,
                        trust_backend: None,
                    })
                ));
                assert!(matches!(
                    dl.remaining_or_timeout(TimeoutPhase::Ntp),
                    Err(NtsError::Timeout {
                        phase: TimeoutPhase::Ntp,
                        trust_backend: None,
                    })
                ));
                let ok = UdpDeadline::at(&clock, BootInstant::from_micros(101_000_001));
                assert_eq!(
                    ok.remaining_or_timeout(TimeoutPhase::Ntp).unwrap(),
                    Duration::from_micros(1)
                );
            },
        );
    }
}

mod client_table {
    use super::*;

    // --- per-instance NtsClient / SessionTable cache layer ----------
    //
    // The `default_session_table` shim above already pins the
    // checkout / deposit_cookies / evict_session invariants against
    // the process-wide table; the tests in this section pin the
    // *per-instance* invariants the public `NtsClient` handle relies
    // on: lifecycle (`install`, `invalidate`, `clear`), per-instance
    // isolation (a fresh `SessionTable` shares no state with another
    // fresh `SessionTable` or with the default table), and the
    // `bool` return contract on `invalidate`. These tests use plain
    // `make_test_session` rather than running a real NTS-KE
    // handshake, mirroring how the existing cache-layer tests
    // exercise the deposit/evict paths without standing up a live KE
    // responder.

    /// Per-instance lifecycle: `install` adds an entry, `invalidate`
    /// returns `true` on hit and removes it, `invalidate` on a
    /// missing key returns `false` and is a no-op, and `clear`
    /// drops every remaining entry in one call.
    #[test]
    fn session_table_install_invalidate_clear_round_trip() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = SessionTable::new();
        let spec_a = spec_4460("table-rt-a.invalid");
        let spec_b = spec_4460("table-rt-b.invalid");

        let key_a = session_key(&spec_a);
        let key_b = session_key(&spec_b);

        // Install A and B; both visible under their own keys.
        table.install(&spec_a, make_test_session("table-rt-a.invalid", 123, 1));
        table.install(&spec_b, make_test_session("table-rt-b.invalid", 124, 2));
        {
            let g = table.map.lock().expect("test session table poisoned");
            assert!(
                g.contains_key(&SessionKey::unpinned(&key_a)),
                "spec A must be cached"
            );
            assert!(
                g.contains_key(&SessionKey::unpinned(&key_b)),
                "spec B must be cached"
            );
        }

        // Invalidate A: returns true, A is gone, B survives.
        assert!(
            table.invalidate(&spec_a),
            "invalidate on a present entry must return true"
        );
        {
            let g = table.map.lock().expect("test session table poisoned");
            assert!(
                !g.contains_key(&SessionKey::unpinned(&key_a)),
                "spec A must be evicted"
            );
            assert!(
                g.contains_key(&SessionKey::unpinned(&key_b)),
                "spec B must survive A's eviction"
            );
        }

        // Re-invalidate A: now a no-op that returns false.
        assert!(
            !table.invalidate(&spec_a),
            "invalidate on a missing entry must return false (no-op)"
        );

        // Clear drops everything.
        table.clear();
        let g = table.map.lock().expect("test session table poisoned");
        assert!(
            g.is_empty(),
            "clear must drop every entry; remaining keys: {:?}",
            g.keys().collect::<Vec<_>>()
        );
    }

    /// Per-instance isolation: two fresh `SessionTable`s share no
    /// state, and neither shares with the process-wide default
    /// table. Pins acceptance criterion 3 from `nts-2dd` at the
    /// cache layer (the public `NtsClient` wrapper inherits this
    /// invariant by construction since each `NtsClient::new` mints
    /// a fresh `SessionTable`).
    #[test]
    fn session_table_instances_are_independent() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let a = SessionTable::new();
        let b = SessionTable::new();
        let spec = spec_4460("table-iso.invalid");
        let key = session_key(&spec);

        a.install(&spec, make_test_session("table-iso.invalid", 200, 1));

        // B must be empty for this key.
        {
            let g = b.map.lock().expect("test session table poisoned");
            assert!(
                !g.contains_key(&SessionKey::unpinned(&key)),
                "B must not see A's installed session",
            );
        }
        // A must still hold the entry it installed.
        {
            let g = a.map.lock().expect("test session table poisoned");
            assert!(
                g.contains_key(&SessionKey::unpinned(&key)),
                "A must still hold its own entry"
            );
        }
        // The default table must also not see A's entry. Wrapped in
        // an explicit clear so a stale entry from a previous test on
        // the default table cannot mask the assertion. The eviction
        // below is harmless even if the entry was never present.
        default_session_table().invalidate(&spec);
        {
            let g = default_session_table()
                .map
                .lock()
                .expect("default session table poisoned");
            assert!(
                !g.contains_key(&SessionKey::unpinned(&key)),
                "default table must not see entries installed in a fresh SessionTable",
            );
        }

        // Symmetric cleanup so a parallel test on `a` does not see
        // the stub session we left behind here.
        a.clear();
    }

    /// `NtsClient::invalidate` and `NtsClient::clear` are thin
    /// pass-throughs to the owned `SessionTable`. Pins the
    /// `bool` return value on `invalidate` and the empty-after-clear
    /// invariant at the public-handle layer so a future refactor
    /// that drops the delegation surfaces here as well as in the
    /// `SessionTable` tests above.
    #[test]
    fn nts_client_invalidate_and_clear_pass_through_to_table() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let client = NtsClient::new();
        let spec = spec_4460("client-pass-through.invalid");
        let key = session_key(&spec);

        // Empty client: invalidate returns false, no panic, table
        // still empty.
        assert!(
            !client.invalidate(spec.clone()),
            "invalidate on a fresh client must return false",
        );

        // Install via the inner table, then invalidate via the
        // public method. Returns true; the entry is gone.
        client.table.install(
            &spec,
            make_test_session("client-pass-through.invalid", 1, 1),
        );
        assert!(
            client.invalidate(spec.clone()),
            "invalidate on an installed entry must return true",
        );
        {
            let g = client.table.map.lock().expect("client table poisoned");
            assert!(
                !g.contains_key(&SessionKey::unpinned(&key)),
                "entry must be evicted"
            );
        }

        // `clear` drops everything in one call. Install several
        // entries first so a single-entry clear cannot pass by
        // accident.
        for i in 0..3u16 {
            let s = test_spec(format!("client-clear-{i}.invalid"), 4460 + i);
            client
                .table
                .install(&s, make_test_session(&s.host, 1, (10 + i).into()));
        }
        client.clear();
        let g = client.table.map.lock().expect("client table poisoned");
        assert!(
            g.is_empty(),
            "clear must drop every entry; remaining: {:?}",
            g.keys().collect::<Vec<_>>()
        );
    }

    /// `validate` rejects an empty host / zero port before any cache
    /// or network work happens, on both the per-client surface
    /// (`NtsClient::query`, `NtsClient::warm_cookies`) and the
    /// top-level free function (`nts_warm_cookies`). Companions to
    /// the existing pre-3.1 validation tests for `nts_query`.
    ///
    /// Operationally redundant because the four delegation paths all
    /// land in the same `validate(&spec)?` line in the `_inner`
    /// helpers; pinning each call site individually is what gives
    /// codecov a covered patch line on the per-client method bodies
    /// and on the top-level `nts_warm_cookies` 1-line delegation,
    /// which would otherwise stay uncovered until the first happy-
    /// path Rust unit test (currently only the live integration
    /// probes against real NTS endpoints, gated behind `--ignored`).
    #[test]
    fn entry_points_reject_invalid_spec_via_validate() {
        let client = NtsClient::new();
        for (label, result) in [
            (
                "NtsClient::query",
                client.query(spec_4460(String::new()), 1000, 1, None).err(),
            ),
            (
                "NtsClient::warm_cookies",
                client
                    .warm_cookies(test_spec("ok.invalid", 0), 1000, 1, None)
                    .err(),
            ),
            (
                "nts_warm_cookies",
                nts_warm_cookies(spec_4460(String::new()), 1000, 1, None).err(),
            ),
        ] {
            assert!(
                matches!(result, Some(NtsError::InvalidSpec(_))),
                "{label}: expected InvalidSpec, got {result:?}",
            );
        }
    }

    /// End-to-end fail-fast eviction routed through `NtsClient::query`
    /// rather than the top-level `nts_query`. Mirrors the shape of
    /// `nts_query_evicts_session_on_aead_authentication_failure`
    /// (which exercises the same path through the process-wide
    /// default client) but pre-installs the session in the
    /// per-client table and asserts the eviction happened on
    /// *this* client's table — not the default. Pins:
    ///
    /// 1. `NtsClient::query` actually delegates to `nts_query_inner`
    ///    against `self.table` rather than against the default
    ///    table.
    /// 2. The fail-fast eviction landed on the per-client table:
    ///    after the call, the entry is gone from the client's
    ///    table, and the default table still does not see one for
    ///    this `host:port`.
    #[test]
    fn nts_client_query_evicts_session_on_aead_failure_in_client_table() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let faux_server = UdpSocket::bind("127.0.0.1:0").expect("bind faux server");
        faux_server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set faux server read timeout");
        let server_port = faux_server.local_addr().expect("local addr").port();
        let host = "127.0.0.1";
        let key = format!("{host}:{server_port}");

        let client = NtsClient::new();
        let generation = next_session_generation();
        let mut session = make_test_session(host, server_port, generation);
        session.jar.put_many([vec![0xAB; 32]]);
        client
            .table
            .map
            .lock()
            .expect("client table poisoned")
            .insert(SessionKey::unpinned(&key), session);

        let spec = test_spec(host.to_owned(), server_port);
        expect_loopback_auth_failure(&client, spec, faux_server, None);

        // Eviction landed on the client's own table.
        let g = client.table.map.lock().expect("client table poisoned");
        assert!(
            g.get(&SessionKey::unpinned(&key)).is_none(),
            "fail-fast eviction must remove the entry from the per-client table",
        );
        drop(g);

        // And the default table was not touched (we never installed
        // anything there for this `host:port`, and the per-client
        // call should not have leaked into it).
        let g = default_session_table()
            .map
            .lock()
            .expect("default session table poisoned");
        assert!(
            g.get(&SessionKey::unpinned(&key)).is_none(),
            "per-client query must not touch the default table",
        );
    }
}

fn expect_loopback_auth_failure(
    client: &NtsClient,
    spec: NtsServerSpec,
    faux_server: UdpSocket,
    verification_time: Option<VerificationTime>,
) {
    let handler = std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let (n, src) = faux_server
            .recv_from(&mut buf)
            .expect("faux server recv_from");
        // Same mode-bit flip as the default-client test: forces
        // the AEAD verify in `parse_server_response` to trip a
        // tag mismatch and raise `NtpError::Aead`, which is the
        // canonical rekey signal `nts_query_inner` evicts on.
        buf[0] = (buf[0] & !0b0000_0111) | 0b0000_0100;
        faux_server
            .send_to(&buf[..n], src)
            .expect("faux server send_to");
    });
    let result = client.query(spec, 2_000, 64, verification_time);
    handler.join().expect("faux server thread panicked");
    match result {
        Err(NtsError::Authentication { .. }) => {}
        other => panic!("expected NtsError::Authentication, got {other:?}"),
    }
}

mod live_probes {
    use super::*;

    // ------------------------------------------------------------------
    // Live integration probes — `nts-dbg` Avenue 0.
    //
    // These tests perform real NTS-KE handshakes and authenticated NTPv4
    // exchanges against Cloudflare's public endpoint
    // (`time.cloudflare.com`). They are the happy-path coverage layer
    // flagged by `nts-dbg`: the prior `#[ignore]`d single probe gave the
    // code paths zero codecov contribution, leaving `nts_query_inner` and
    // `nts_warm_cookies_inner` at ~70% line coverage with the gap entirely
    // in the post-handshake success arms. The four probes below cover the
    // `nts_query` / `NtsClient::query` and `nts_warm_cookies` /
    // `NtsClient::warm_cookies` quartet, each through the retry wrapper.
    //
    // Transient-vs-fatal classification: `Network` and `Timeout` are the
    // only variants that retry. Everything else (`KeProtocol`,
    // `NtpProtocol`, `Authentication`, `NoCookies`,
    // `TrustBackendUnavailable`, `Internal`, `InvalidSpec`) panics
    // immediately with the full diagnostic — those signal real protocol or
    // crate-level bugs, not network weather, and silencing them under
    // retry would erase the entire reason for running against a live
    // server. Three attempts with 500ms / 1000ms backoff keeps total
    // added wall-clock under 2s on the happy path and bounded on flakes.
    // ------------------------------------------------------------------

    /// Returns `true` for `NtsError` variants that we treat as network
    /// weather rather than a real failure — `Network` (TCP/UDP I/O,
    /// connection failure) and `Timeout` (any phase tripped its deadline).
    /// Every other variant indicates a protocol-level or crate-level
    /// problem the live probes should surface, not paper over.
    fn is_transient_nts_error(err: &NtsError) -> bool {
        matches!(err, NtsError::Network { .. } | NtsError::Timeout { .. })
    }

    /// Retry `f` up to three times on `is_transient_nts_error` failures
    /// with 500ms / 1000ms back-off between attempts. Returns the success
    /// value on the first non-transient outcome; panics with the full
    /// diagnostic on any non-transient error, or — after the third
    /// transient failure exhausts the budget — panics with the *trail*
    /// of every transient error observed across the three attempts, in
    /// attempt order. The trail distinguishes a sustained Cloudflare
    /// outage (three matching errors) from a single bad sample followed
    /// by recovery flicker (mixed shapes) during the `nts-dbg` Avenue 0
    /// flake-rate measurement window. `label` is included in stderr
    /// retry notices and in the final panic message so test logs name
    /// the probe.
    fn retry_on_transient<T, F>(label: &str, mut f: F) -> T
    where
        F: FnMut() -> Result<T, NtsError>,
    {
        const ATTEMPTS: u32 = 3;
        let mut attempt: u32 = 0;
        let mut history: Vec<NtsError> = Vec::with_capacity(ATTEMPTS as usize);
        loop {
            attempt += 1;
            match f() {
                Ok(v) => return v,
                Err(e) if !is_transient_nts_error(&e) => {
                    panic!(
                    "{label} failed on attempt {attempt}/{ATTEMPTS} with non-transient error: {e:?}",
                );
                }
                Err(e) if attempt >= ATTEMPTS => {
                    history.push(e);
                    panic!(
                    "{label} exhausted {ATTEMPTS} retry attempts; transient error trail: {history:?}",
                );
                }
                Err(e) => {
                    eprintln!(
                    "{label}: transient failure on attempt {attempt}/{ATTEMPTS}: {e:?}; retrying",
                );
                    history.push(e);
                    std::thread::sleep(Duration::from_millis(500 * attempt as u64));
                }
            }
        }
    }

    /// Helper: assert that an `NtsTimeSample` from Cloudflare's public
    /// endpoint has the expected shape. Centralised so both query-shaped
    /// probes (top-level `nts_query` and `NtsClient::query`) share one
    /// assertion vocabulary.
    ///
    /// Numerical lower bounds (`round_trip_micros >= 1_000`,
    /// `fresh_cookies >= 1`) were measured against `time.cloudflare.com`
    /// on 2026-05-16 (15 fresh-KE samples from a developer machine,
    /// nts-dx2 sampling harness): RTT min 26 116 µs, median 31 467 µs,
    /// max 39 770 µs (26-40 ms range, all ≥ 26× the chosen 1 000 µs
    /// floor); `fresh_cookies` was exactly 2 on every sample. The RTT
    /// floor catches "calculation collapsed to ~0" regressions without
    /// flaking on either developer-machine variance or GHA-runner-to-
    /// Cloudflare variance (a Linux runner co-located with a Cloudflare
    /// PoP would still see > 1 000 µs by an order of magnitude). The
    /// `fresh_cookies >= 1` bound is the substantive protocol minimum
    /// (without at least one fresh cookie, every subsequent query would
    /// re-handshake); a hard pin to 2 would catch a regression in
    /// Cloudflare's cookie-buffer policy but would also flake the day
    /// Cloudflare moves to 1 or 3, so the soft floor is preferred.
    fn assert_cloudflare_time_sample(sample: &NtsTimeSample) {
        assert!(
            OFFERED_AEAD_IDS.contains(&sample.aead_id),
            "Cloudflare negotiated unexpected IANA AEAD id {} (offered: {:?})",
            sample.aead_id,
            OFFERED_AEAD_IDS,
        );
        assert!(
            sample.tls_key_exchange_group.is_some(),
            "live Cloudflare sample must report a negotiated TLS key-exchange group",
        );
        assert!(
            sample.tls_cipher_suite.is_some(),
            "live Cloudflare sample must report a negotiated TLS cipher suite",
        );
        assert!(sample.server_stratum > 0 && sample.server_stratum < 16);
        assert!(
            sample.round_trip_micros >= 1_000,
            "round_trip_micros {} µs is implausibly low for a real Cloudflare \
         query (measured min ~26 ms on 2026-05-16); RTT calculation may \
         have collapsed to ~0",
            sample.round_trip_micros,
        );
        // RFC 8915 caps cookies-out at 8; Cloudflare currently returns 2
        // (measured 2026-05-16), but the substantive invariant is "at
        // least one fresh cookie was delivered" — without that, the
        // session jar drains across queries and every subsequent query
        // re-handshakes.
        assert!(
            sample.fresh_cookies >= 1 && sample.fresh_cookies <= 8,
            "fresh_cookies = {} outside the expected 1..=8 range",
            sample.fresh_cookies,
        );
        // Sanity: server time should be within ±5 minutes of local time.
        let now_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_micros() as i64);
        assert!(
            (sample.utc_unix_micros - now_us).abs() < 5 * 60 * 1_000_000,
            "server time {}us local time {}us",
            sample.utc_unix_micros,
            now_us,
        );
        // RFC 5905 §8 statistics. With a roughly-synced local clock the
        // true offset is bounded by the same ±5-minute sanity window as
        // the transmit timestamp above.
        assert!(
            sample.offset_micros.abs() < 5 * 60 * 1_000_000,
            "offset {} µs outside the ±5 min sanity window",
            sample.offset_micros,
        );
        // Peer delay excludes server processing time, so it should track
        // the locally measured round trip closely. The slack stays wide
        // deliberately: this is a live network test on a shared CI runner,
        // and the production path permits arbitrary preemption between T1
        // and the send, which inflates δ where the round trip is immune —
        // a loaded host can lose tens of milliseconds to the run queue on
        // a perfectly healthy exchange. Tightening this to the seal cost
        // measured on a quiet host would make the suite fail on
        // scheduler pressure rather than on a regression. The capture-point
        // alignment that made δ ≤ RTT the ordinary case is pinned
        // deterministically by
        // `aligned_capture_points_keep_peer_delay_within_round_trip`; this
        // bound only catches a gross live-path breakage.
        assert!(
            sample.peer_delay_micros > 0
                && sample.peer_delay_micros <= sample.round_trip_micros + 100_000,
            "peer_delay {} µs implausible against round_trip {} µs",
            sample.peer_delay_micros,
            sample.round_trip_micros,
        );
        // Stratum-1..15 servers report finite root metrics; Cloudflare's
        // stratum-3ish fleet reports small positive values. Allow zero
        // (a stratum-1 with a perfect reference reports root_delay 0)
        // but reject the pathological "whole seconds" range.
        assert!(
            (0..10_000_000).contains(&sample.root_delay_micros),
            "root_delay {} µs outside [0, 10 s)",
            sample.root_delay_micros,
        );
        assert!(
            (0..10_000_000).contains(&sample.root_dispersion_micros),
            "root_dispersion {} µs outside [0, 10 s)",
            sample.root_dispersion_micros,
        );
        // Real server clocks report precision as a negative log₂-seconds
        // exponent (e.g. -20 ≈ 0.95 µs granularity).
        assert!(
            sample.server_precision < 0,
            "server_precision {} is not negative",
            sample.server_precision,
        );
    }

    /// Live integration probe — real NTS-KE handshake and authenticated
    /// NTPv4 exchange against `time.cloudflare.com` via the top-level
    /// `nts_query` function (default-client path). Promoted out of
    /// `#[ignore]` by `nts-dbg`: the standard CI runner has outbound
    /// TCP/4460 + UDP/123 to Cloudflare, and transient network blips are
    /// absorbed by `retry_on_transient` so a flake re-runs rather than
    /// failing the suite. A protocol-level error (KE record validation,
    /// AEAD verify, etc.) is not retried — that signals a real bug.
    ///
    /// Deliberately a single-call probe. The default singleton's session
    /// table is shared with `nts_warm_cookies_live_cloudflare` (and any
    /// future free-fn live probe), so a "second call reuses cached
    /// session" assertion here would be order-dependent: whichever live
    /// probe ran first would prime the cache for the others. The
    /// per-client reuse semantics are tested deterministically by
    /// `nts_query_live_cloudflare_via_client` below, which owns its own
    /// session table.
    #[test]
    fn nts_query_live_cloudflare() {
        let spec = test_spec("time.cloudflare.com", DEFAULT_KE_PORT);
        let sample = retry_on_transient("nts_query cloudflare", || {
            nts_query(spec.clone(), 10_000, 0, None)
        });
        assert_cloudflare_time_sample(&sample);
    }

    /// Live probe through the per-client API surface: `NtsClient::query`
    /// against `time.cloudflare.com` on a fresh client whose session table
    /// is independent of the default singleton's. Exercises the same
    /// post-handshake success arms as `nts_query_live_cloudflare` but
    /// drives them through the method delegation path, which `nts-dbg`
    /// flagged as separately uncovered in codecov even though it shares
    /// `nts_query_inner` with the free function.
    ///
    /// Doubles as the deterministic cache-reuse probe: the second call
    /// asserts that all KE-phase timings are zero, which is the
    /// observable signal of a cache hit (the cached-session branch skips
    /// connect / TLS / KE-record-IO entirely). Safe to assert strictly
    /// here — the per-client `SessionTable` has its own singleflight
    /// `inflight` map, so no other test in the suite can land as a leader
    /// or waiter against this client's table.
    #[test]
    fn nts_query_live_cloudflare_via_client() {
        // Stamped state (`Session::atime`) is kept across calls: hold the
        // test-sync share so no concurrent test advances the generation
        // underneath it and retires the cached session as foreign.
        let _shared = crate::nts::boottime::test_sync::shared();
        let spec = test_spec("time.cloudflare.com", DEFAULT_KE_PORT);
        let client = NtsClient::new();
        let sample = retry_on_transient("NtsClient::query cloudflare (fresh)", || {
            client.query(spec.clone(), 10_000, 0, None)
        });
        assert_cloudflare_time_sample(&sample);

        let sample2 = retry_on_transient("NtsClient::query cloudflare (reuse)", || {
            client.query(spec.clone(), 10_000, 0, None)
        });
        assert_cloudflare_time_sample(&sample2);
        // Cache-hit signal: the cached-session branch skips connect /
        // TLS / KE-record-IO. `dns_micros` may be non-zero on the second
        // call (the UDP-path NTPv4-host lookup still runs), so don't
        // assert it.
        assert_eq!(
            sample2.phase_timings.connect_micros, 0,
            "second per-client query must hit the cache (connect_micros)",
        );
        assert_eq!(
            sample2.phase_timings.tls_handshake_micros, 0,
            "second per-client query must hit the cache (tls_handshake_micros)",
        );
        assert_eq!(
            sample2.phase_timings.ke_record_io_micros, 0,
            "second per-client query must hit the cache (ke_record_io_micros)",
        );
    }

    /// Live probe of `nts_warm_cookies` (top-level free function) against
    /// `time.cloudflare.com`. `nts_warm_cookies` always runs a fresh KE
    /// handshake (no cached-session short-circuit), so this exercises the
    /// KE-only path without a subsequent NTPv4 exchange — coverage that
    /// the query-shaped probes above do not provide.
    ///
    /// `fresh_cookies > 0` is the substantive interop signal: a
    /// successful KE handshake against Cloudflare always returns at least
    /// one cookie. We deliberately do *not* assert on `phase_timings`
    /// fields here — under the singleflight machinery
    /// `SessionTable::warm_cookies` uses, a concurrent caller that lands
    /// as a waiter receives the leader's `fresh_cookies` payload but
    /// reports `KePhaseTimings::default()` (all zeros) because it did no
    /// KE work itself. The four live probes in this section run in
    /// parallel by default, so any of them landing as a waiter would
    /// trip a `phase_timings > 0` assertion.
    #[test]
    fn nts_warm_cookies_live_cloudflare() {
        let spec = test_spec("time.cloudflare.com", DEFAULT_KE_PORT);
        let outcome = retry_on_transient("nts_warm_cookies cloudflare", || {
            nts_warm_cookies(spec.clone(), 10_000, 0, None)
        });
        assert!(
            outcome.fresh_cookies > 0,
            "warm_cookies must harvest at least one cookie; got {}",
            outcome.fresh_cookies,
        );
        assert!(
            outcome.tls_key_exchange_group.is_some(),
            "live Cloudflare warm_cookies must report a negotiated TLS key-exchange group",
        );
        assert!(
            outcome.tls_cipher_suite.is_some(),
            "live Cloudflare warm_cookies must report a negotiated TLS cipher suite",
        );
    }

    /// Live probe of `NtsClient::warm_cookies` (per-client method) against
    /// `time.cloudflare.com`. Same KE-only handshake path as the free-
    /// function probe above, driven through the method delegation surface
    /// on a fresh `NtsClient` whose session table is independent of the
    /// default singleton's. See `nts_warm_cookies_live_cloudflare` for
    /// why phase-timing assertions are deliberately omitted.
    #[test]
    fn nts_warm_cookies_live_cloudflare_via_client() {
        let spec = test_spec("time.cloudflare.com", DEFAULT_KE_PORT);
        let client = NtsClient::new();
        let outcome = retry_on_transient("NtsClient::warm_cookies cloudflare", || {
            client.warm_cookies(spec.clone(), 10_000, 0, None)
        });
        assert!(
            outcome.fresh_cookies > 0,
            "warm_cookies must harvest at least one cookie; got {}",
            outcome.fresh_cookies,
        );
        assert!(
            outcome.tls_key_exchange_group.is_some(),
            "live Cloudflare client.warm_cookies must report a negotiated TLS key-exchange group",
        );
        assert!(
            outcome.tls_cipher_suite.is_some(),
            "live Cloudflare client.warm_cookies must report a negotiated TLS cipher suite",
        );
    }

    /// IPv6-capable live probe — exercises the dual-stack code path
    /// against PTB's public NTS endpoint. PTB publishes AAAA records,
    /// so on a host that prefers IPv6 (RFC 6724 default) this drives
    /// the `[::]:0` bind branch. Kept behind `#[ignore]` even after
    /// `nts-dbg` un-gated the Cloudflare probes above: GitHub Actions
    /// Linux runners have inconsistent IPv6 connectivity by Azure
    /// region, and this test's existing semantics are "skip gracefully
    /// on network failure" rather than "retry then fail". Mixing those
    /// two modes under the same retry wrapper would either spam stderr
    /// with retry notices on the common no-IPv6 path or turn a real
    /// PTB outage into a silent skip. Run manually with:
    ///   cargo test -p nts_rust nts_query_live_ipv6 -- --ignored --nocapture
    #[test]
    #[ignore = "requires outbound TCP/4460 + UDP/123 IPv6 to ptbtime1.ptb.de"]
    fn nts_query_live_ipv6_ptb() {
        let spec = test_spec("ptbtime1.ptb.de", DEFAULT_KE_PORT);
        match nts_query(spec, 10_000, 0, None) {
            Ok(sample) => {
                assert!(sample.server_stratum > 0 && sample.server_stratum < 16);
                assert!(sample.round_trip_micros > 0);
            }
            Err(NtsError::Network { message: msg, .. }) => {
                eprintln!("skipping: no IPv6 path to ptbtime1.ptb.de ({msg})");
            }
            Err(other) => panic!("unexpected non-network failure: {other:?}"),
        }
    }
}

// ------------------------------------------------------------------
// Singleflight: concurrent cold queries against the same host
// collapse onto one handshake; concurrent queries against different
// hosts run their handshakes in parallel; per-call deadlines are
// honoured by waiters; leader failures propagate to every waiter as
// a cloned `NtsError`. See `nts-o8u` for the full design.
// ------------------------------------------------------------------

use crate::nts::boottime::boottime_micros;
use std::sync::atomic::AtomicUsize;
use std::thread;

/// Build a `Session` with `cookie_count` cookies in the jar so the
/// post-handshake cookie-take phase succeeds without standing up a
/// real KE responder. Cookies are 8-byte sentinels; the singleflight
/// tests never seal or open them.
fn make_test_session_with_cookies(
    host: &str,
    ntpv4_port: u16,
    generation: u64,
    cookie_count: usize,
) -> Session {
    let mut s = make_test_session(host, ntpv4_port, generation);
    let cookies: Vec<Vec<u8>> = (0..cookie_count)
        .map(|i| (i as u64).to_le_bytes().to_vec())
        .collect();
    s.jar.put_many(cookies);
    s
}

/// Spin until `predicate` returns true, polling the singleflight
/// state at 1ms intervals up to `timeout`. Replaces the
/// `thread::sleep(50ms)` heuristics the singleflight tests
/// originally used to wait for "leader has registered" or "all
/// waiters have grabbed a slot reference" — those are deterministic
/// signals the test can read off `table.inflight` directly, so
/// there's no need for a fixed-duration sleep that flakes on slow
/// or contended CI runners. Panics with a descriptive message if
/// the predicate never becomes true; that is a real test failure
/// (a regression that prevents the singleflight from registering
/// or that loses waiter references) rather than a hang.
fn default_sf_key(host_port: &str) -> SessionKey {
    SessionKey {
        host_port: host_port.to_owned(),
        verification_time: None,
    }
}

fn await_singleflight_state_for_policy<F>(
    table: &SessionTable,
    key: &SessionKey,
    timeout: Duration,
    predicate: F,
) where
    F: Fn(Option<&Arc<HandshakeSlot>>) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        {
            let g = table
                .inflight
                .lock()
                .expect("inflight singleflight map poisoned in test");
            if predicate(g.get(key)) {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "singleflight state did not converge for key {key:?} within {timeout:?}; \
             this almost certainly means the leader never registered an inflight \
             slot or the waiters never grabbed their slot references",
        );
        thread::sleep(Duration::from_millis(1));
    }
}

fn await_singleflight_state<F>(table: &SessionTable, key: &str, timeout: Duration, predicate: F)
where
    F: Fn(Option<&Arc<HandshakeSlot>>) -> bool,
{
    await_singleflight_state_for_policy(table, &default_sf_key(key), timeout, predicate);
}

/// Absolute strict deadline `budget` from now on `clock`, for the
/// table entry points that take one instead of a relative timeout.
fn deadline_after(clock: &SequentialReader, budget: Duration) -> BootInstant {
    clock
        .instant()
        .and_then(|now| now.checked_add(budget))
        .expect("strict reading for a test deadline")
}

/// One-shot release primitive used by the singleflight tests to
/// park a leader handshake closure until the assertion-side
/// preconditions are met. Replaces `Barrier::new(2)` for these
/// cases because `std::sync::Barrier::wait` has no built-in
/// timeout — if the test thread panics before reaching the
/// matching `wait` (for example because `await_singleflight_state`
/// times out on a regression), the leader thread parks forever
/// and `cargo test` would have to rely on Rust's process exit to
/// reclaim it.
///
/// Two layers of safety net:
///
/// 1. `ReleaseHandle::wait_release` is bounded by a per-call
///    `timeout` so even a leader running with a torn-down test
///    thread cannot park indefinitely; on timeout it returns
///    `Err(())` and the closure can surface a synthetic error.
/// 2. `BoundedRelease`'s `Drop` impl signals release as part of
///    stack unwind. When the test panics, the local
///    `BoundedRelease` is dropped, which fires `release()`,
///    which unparks the leader closure immediately rather than
///    making it ride out the full `wait_release` deadline. The
///    `Arc<(Mutex, Condvar)>` survives long enough for the
///    closure to wake (it is held independently by every
///    `ReleaseHandle`) so the wakeup path is sound even when
///    the original is mid-drop.
struct BoundedRelease {
    state: Arc<(Mutex<bool>, Condvar)>,
}

/// Cloneable handle to a `BoundedRelease`'s shared state. The
/// handle is what the leader handshake closure captures and
/// parks on; the test thread retains the `BoundedRelease`
/// itself so its `Drop` can wake every parked handle on panic.
#[derive(Clone)]
struct ReleaseHandle {
    state: Arc<(Mutex<bool>, Condvar)>,
}

impl BoundedRelease {
    fn new() -> Self {
        Self {
            state: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    fn handle(&self) -> ReleaseHandle {
        ReleaseHandle {
            state: self.state.clone(),
        }
    }

    /// Signal release. Idempotent — calling release twice (e.g.
    /// once explicitly from the test, once again from `Drop`)
    /// is a no-op the second time. Wakes every handle parked
    /// on `wait_release`.
    fn release(&self) {
        let (lock, cv) = &*self.state;
        *lock.lock().expect("BoundedRelease state poisoned") = true;
        cv.notify_all();
    }
}

impl Drop for BoundedRelease {
    fn drop(&mut self) {
        self.release();
    }
}

impl ReleaseHandle {
    /// Park until released or `timeout` elapses. Returns `Ok(())`
    /// when released, `Err(())` on timeout. The handshake closure
    /// translates `Err(())` into a synthetic `NtsError::Internal`
    /// so a stuck test (released-via-Drop or genuinely timed out)
    /// surfaces as a test failure rather than as a leader thread
    /// that completes successfully.
    fn wait_release(&self, timeout: Duration) -> Result<(), ()> {
        let (lock, cv) = &*self.state;
        let mut released = lock.lock().expect("BoundedRelease state poisoned");
        let deadline = Instant::now() + timeout;
        while !*released {
            let now = Instant::now();
            if now >= deadline {
                return Err(());
            }
            let (next, _) = cv
                .wait_timeout(released, deadline - now)
                .expect("BoundedRelease state poisoned");
            released = next;
        }
        Ok(())
    }
}

mod singleflight {
    use super::*;

    fn run_basic_sf_op(
        table: &SessionTable,
        clock: &SequentialReader,
        spec: &NtsServerSpec,
        deadline: BootInstant,
        is_warm: bool,
        do_handshake: &HandshakeFn<'_>,
    ) -> Result<(usize, KePhaseTimings), NtsError> {
        if is_warm {
            table
                .warm_cookies_with(clock, spec, deadline, 4, do_handshake)
                .map(|w| (w.fresh_cookies as usize, w.ke_timings))
        } else {
            table
                .checkout_with(clock, spec, deadline, 4, do_handshake)
                .map(|(ctx, timings)| (ctx.cookie.len(), timings))
        }
    }

    /// Acceptance criterion 1: N concurrent cold checkouts or forced
    /// refreshes against the same host collapse onto exactly one
    /// `establish_session` call. Exactly one caller (the leader) surfaces
    /// the non-default `leader_timings`, and the remaining N-1 callers
    /// (waiters) surface `KePhaseTimings::default()`.
    #[test]
    fn singleflight_collapses_concurrent_calls_onto_one_handshake() {
        const N: usize = 6;
        let leader_timings = KePhaseTimings {
            dns_micros: 11,
            connect_micros: 22,
            tls_handshake_micros: 33,
            ke_record_io_micros: 44,
        };
        for is_warm in [false, true] {
            let host = if is_warm {
                "warm-singleflight-collapse.test"
            } else {
                "singleflight-collapse.test"
            };
            let table = Arc::new(SessionTable::new());
            let spec = spec_4460(host);
            let handshake_count = Arc::new(AtomicUsize::new(0));
            // Park the leader's handshake until every follower has reached
            // phase B and elected role, then release. `BoundedRelease` is
            // bounded by a timeout and releases on `Drop` so a panic cannot
            // strand the leader thread.
            let release = BoundedRelease::new();
            let release_handle = release.handle();
            let do_handshake = {
                let handshake_count = handshake_count.clone();
                move |spec: &NtsServerSpec,
                      _deadline: BootInstant,
                      _c: usize,
                      _r: Option<&PhaseReporter>| {
                    handshake_count.fetch_add(1, Ordering::SeqCst);
                    release_handle
                        .wait_release(Duration::from_secs(10))
                        .map_err(|()| NtsError::Internal("BoundedRelease timed out".into()))?;
                    Ok((
                        make_test_session_with_cookies(
                            &spec.host,
                            123,
                            next_session_generation(),
                            N + 2,
                        ),
                        leader_timings,
                    ))
                }
            };

            let handles: Vec<_> = (0..N)
                .map(|_| {
                    let table = table.clone();
                    let spec = spec.clone();
                    let do_handshake = do_handshake.clone();
                    thread::spawn(move || {
                        let clock = SequentialReader::bind();
                        run_basic_sf_op(
                            &table,
                            &clock,
                            &spec,
                            deadline_after(&clock, Duration::from_secs(10)),
                            is_warm,
                            &do_handshake,
                        )
                    })
                })
                .collect();

            // Strong count reaches 1 (inflight map) + 1 (LeaderGuard) +
            // (N-1) (waiters) = N + 1 when every caller has chosen its role.
            let key = session_key(&spec);
            await_singleflight_state(&table, &key, Duration::from_secs(2), |slot| {
                slot.is_some_and(|s| Arc::strong_count(s) == N + 1)
            });
            release.release();

            let mut leader_count = 0;
            let mut waiter_count = 0;
            for h in handles {
                let (metric, timings) = h
                    .join()
                    .expect("singleflight thread panicked")
                    .unwrap_or_else(|e| panic!("singleflight failed (is_warm={is_warm}): {e:?}"));
                assert!(
                    metric > 0,
                    "every concurrent call returned a non-empty cookie/count (is_warm={is_warm})",
                );
                if timings == KePhaseTimings::default() {
                    waiter_count += 1;
                } else {
                    assert_eq!(
                        timings, leader_timings,
                        "leader surfaced unexpected KePhaseTimings (is_warm={is_warm})",
                    );
                    leader_count += 1;
                }
            }
            assert_eq!(
                leader_count, 1,
                "exactly one caller observed leader timings (is_warm={is_warm})",
            );
            assert_eq!(
                waiter_count,
                N - 1,
                "remaining N-1 callers observed waiter timings (is_warm={is_warm})",
            );
            assert_eq!(
                handshake_count.load(Ordering::SeqCst),
                1,
                "exactly one handshake ran across {N} concurrent calls (is_warm={is_warm})",
            );
        }
    }

    /// Acceptance criterion 2: concurrent singleflight calls against
    /// *different* hosts continue to run their handshakes in parallel.
    /// Singleflight is keyed by `session_key(spec)` (`host:port`), so each
    /// host elects its own leader and enters a bounded rendezvous.
    #[test]
    fn singleflight_does_not_serialize_across_distinct_hosts() {
        for is_warm in [false, true] {
            let (host_a, host_b) = if is_warm {
                ("warm-host-a.test", "warm-host-b.test")
            } else {
                ("singleflight-host-a.test", "singleflight-host-b.test")
            };
            let table = Arc::new(SessionTable::new());
            let spec_a = spec_4460(host_a);
            let spec_b = spec_4460(host_b);
            let arrived_count = Arc::new(AtomicUsize::new(0));
            let do_handshake = {
                let arrived_count = arrived_count.clone();
                move |spec: &NtsServerSpec,
                      _deadline: BootInstant,
                      _c: usize,
                      _r: Option<&PhaseReporter>| {
                    arrived_count.fetch_add(1, Ordering::SeqCst);
                    let deadline = Instant::now() + Duration::from_secs(10);
                    while arrived_count.load(Ordering::SeqCst) < 2 {
                        if Instant::now() >= deadline {
                            return Err(NtsError::Internal(
                                "parallel-hosts rendezvous never reached 2 leaders".into(),
                            ));
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                    Ok((
                        make_test_session_with_cookies(
                            &spec.host,
                            123,
                            next_session_generation(),
                            4,
                        ),
                        KePhaseTimings::default(),
                    ))
                }
            };

            let spawn_host = |spec: NtsServerSpec| {
                let table = table.clone();
                let do_handshake = do_handshake.clone();
                thread::spawn(move || {
                    let clock = SequentialReader::bind();
                    run_basic_sf_op(
                        &table,
                        &clock,
                        &spec,
                        deadline_after(&clock, Duration::from_secs(10)),
                        is_warm,
                        &do_handshake,
                    )
                })
            };
            let h_a = spawn_host(spec_a);
            let h_b = spawn_host(spec_b);

            if let Err(e) = h_a.join().expect("host-a thread panicked") {
                panic!("host-a call failed (is_warm={is_warm}): {e:?}");
            }
            if let Err(e) = h_b.join().expect("host-b thread panicked") {
                panic!("host-b call failed (is_warm={is_warm}): {e:?}");
            }
        }
    }

    /// Acceptance criterion 3: a waiter whose per-call deadline expires
    /// before the leader finishes returns `NtsError::Timeout` attributed to
    /// the phase the leader was actually in (`TimeoutPhase::Tls` here).
    #[test]
    fn singleflight_waiter_returns_timeout_when_leader_outlasts_deadline() {
        for is_warm in [false, true] {
            let host = if is_warm {
                "warm-singleflight-waiter-timeout.test"
            } else {
                "singleflight-waiter-timeout.test"
            };
            let table = Arc::new(SessionTable::new());
            let spec = spec_4460(host);
            let leader_release = BoundedRelease::new();
            let leader_release_handle = leader_release.handle();
            let do_handshake =
                move |spec: &NtsServerSpec,
                      _deadline: BootInstant,
                      _c: usize,
                      reporter: Option<&PhaseReporter>| {
                    // Delay publication past the waiter's budget to exercise
                    // reading the phase from the slot's `PhaseReporter`.
                    thread::sleep(Duration::from_millis(150));
                    if let Some(r) = reporter {
                        r.enter(KeTimeoutPhase::Tls);
                    }
                    leader_release_handle
                        .wait_release(Duration::from_secs(10))
                        .map_err(|()| NtsError::Internal("BoundedRelease timed out".into()))?;
                    Ok((
                        make_test_session_with_cookies(
                            &spec.host,
                            123,
                            next_session_generation(),
                            4,
                        ),
                        KePhaseTimings::default(),
                    ))
                };

            let leader = {
                let table = table.clone();
                let spec = spec.clone();
                let do_handshake = do_handshake.clone();
                thread::spawn(move || {
                    let clock = SequentialReader::bind();
                    run_basic_sf_op(
                        &table,
                        &clock,
                        &spec,
                        deadline_after(&clock, Duration::from_secs(10)),
                        is_warm,
                        &do_handshake,
                    )
                })
            };

            let key = session_key(&spec);
            await_singleflight_state(&table, &key, Duration::from_secs(2), |slot| {
                slot.is_some_and(|s| matches!(s.waiter_timeout_phase(), TimeoutPhase::Tls))
            });

            let clock = SequentialReader::bind();
            let waiter_started = Instant::now();
            let waiter_outcome = run_basic_sf_op(
                &table,
                &clock,
                &spec,
                deadline_after(&clock, Duration::from_millis(100)),
                is_warm,
                &|_: &NtsServerSpec,
                  _deadline: BootInstant,
                  _c: usize,
                  _r: Option<&PhaseReporter>| {
                    panic!("waiter should never run a handshake; it must park on the leader's slot")
                },
            );
            let waiter_elapsed = waiter_started.elapsed();

            match waiter_outcome {
                Err(NtsError::Timeout {
                    phase: TimeoutPhase::Tls,
                    trust_backend: None,
                }) => {}
                Err(other) => panic!("expected Timeout(Tls) (is_warm={is_warm}); got {other:?}"),
                Ok(_) => panic!("waiter returned Ok despite a parked leader (is_warm={is_warm})"),
            }
            assert!(
            waiter_elapsed >= Duration::from_millis(100),
            "waiter returned before its 100ms budget elapsed (is_warm={is_warm}): {waiter_elapsed:?}",
        );
            assert!(
                waiter_elapsed < Duration::from_millis(2_000),
                "waiter overshot its budget by >2s (is_warm={is_warm}): {waiter_elapsed:?}",
            );

            leader_release.release();
            if let Err(e) = leader.join().expect("leader thread panicked") {
                panic!("leader call failed (is_warm={is_warm}): {e:?}");
            }
        }
    }

    /// Acceptance criterion 4: when the leader's handshake fails, every
    /// waiter receives a cloned `NtsError` with the same variant/payload
    /// as the leader without retrying.
    #[test]
    fn singleflight_propagates_leader_failure_to_every_waiter() {
        const N: usize = 4;
        for is_warm in [false, true] {
            let host = if is_warm {
                "warm-singleflight-leader-fail.test"
            } else {
                "singleflight-leader-fail.test"
            };
            let table = Arc::new(SessionTable::new());
            let spec = spec_4460(host);
            let handshake_count = Arc::new(AtomicUsize::new(0));
            let release = BoundedRelease::new();
            let release_handle = release.handle();
            let do_handshake = {
                let handshake_count = handshake_count.clone();
                move |_: &NtsServerSpec,
                      _deadline: BootInstant,
                      _c: usize,
                      _r: Option<&PhaseReporter>| {
                    handshake_count.fetch_add(1, Ordering::SeqCst);
                    release_handle
                        .wait_release(Duration::from_secs(10))
                        .map_err(|()| NtsError::Internal("BoundedRelease timed out".into()))?;
                    Err(NtsError::KeProtocol {
                        message: "synthetic leader-failure for singleflight test".into(),
                        trust_backend: None,
                        cert_reason: None,
                    })
                }
            };

            let handles: Vec<_> = (0..N)
                .map(|_| {
                    let table = table.clone();
                    let spec = spec.clone();
                    let do_handshake = do_handshake.clone();
                    thread::spawn(move || {
                        let clock = SequentialReader::bind();
                        run_basic_sf_op(
                            &table,
                            &clock,
                            &spec,
                            deadline_after(&clock, Duration::from_secs(10)),
                            is_warm,
                            &do_handshake,
                        )
                    })
                })
                .collect();

            let key = session_key(&spec);
            await_singleflight_state(&table, &key, Duration::from_secs(2), |slot| {
                slot.is_some_and(|s| Arc::strong_count(s) == N + 1)
            });
            release.release();

            for h in handles {
                match h.join().expect("thread panicked") {
                    Err(NtsError::KeProtocol { message: msg, .. }) => {
                        assert_eq!(msg, "synthetic leader-failure for singleflight test");
                    }
                    Err(other) => {
                        panic!(
                            "expected the leader's KeProtocol (is_warm={is_warm}); got {other:?}"
                        )
                    }
                    Ok(_) => {
                        panic!(
                            "singleflight returned Ok despite leader failure (is_warm={is_warm})"
                        )
                    }
                }
            }
            assert_eq!(
                handshake_count.load(Ordering::SeqCst),
                1,
                "exactly one handshake ran; waiters did not silently retry (is_warm={is_warm})",
            );
        }
    }

    /// Acceptance criterion 5 (and a regression guard): the existing
    /// session-generation invariant — every install mints a *distinct*
    /// generation, even when multiple leaders run back-to-back through
    /// the singleflight loop — survives the refactor. Without this,
    /// `deposit_cookies` could silently accept stale cookies from a
    /// superseded session, which is exactly the race the generation
    /// counter exists to prevent. A failing assertion here would mean
    /// the singleflight is sharing generation values across handshakes,
    /// not that the singleflight is broken per se.
    #[test]
    fn checkout_consecutive_handshakes_get_distinct_generations() {
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460("singleflight-generations.test");
        // Each handshake delivers exactly 1 cookie, so the next caller
        // re-enters phase B and triggers another handshake.
        let do_handshake = move |spec: &NtsServerSpec,
                                 _deadline: BootInstant,
                                 _c: usize,
                                 _r: Option<&PhaseReporter>| {
            Ok((
                make_test_session_with_cookies(&spec.host, 123, next_session_generation(), 1),
                KePhaseTimings::default(),
            ))
        };

        let clock = SequentialReader::bind();
        let mut generations = Vec::with_capacity(3);
        for _ in 0..3 {
            let (ctx, _) = table
                .checkout_with(
                    &clock,
                    &spec,
                    deadline_after(&clock, Duration::from_secs(5)),
                    4,
                    &do_handshake,
                )
                .unwrap_or_else(|e| panic!("checkout failed: {e:?}"));
            generations.push(ctx.session_generation);
        }
        // All three must be distinct: each handshake mints its own
        // generation via `next_session_generation()`, and each
        // checkout drains the just-installed jar of its single cookie,
        // forcing the next call to re-handshake.
        assert_eq!(generations.len(), 3);
        assert_ne!(generations[0], generations[1]);
        assert_ne!(generations[1], generations[2]);
        assert_ne!(generations[0], generations[2]);
    }

    /// KE warning codes recorded on a session must be reported by *every*
    /// sample drawn from it, not only the query that ran the handshake
    /// (nts-r11f.6, 8.1).
    ///
    /// This is the cached-path guarantee documented on
    /// `NtsTimeSample::ke_warnings`: a warning describes the handshake, so
    /// it follows the session like `trust_backend` rather than resetting
    /// to empty like `phase_timings`. Without it, a caller polling in
    /// steady state would only ever see codes if it happened to issue the
    /// one query that established the session.
    #[test]
    fn ke_warnings_propagate_to_cached_session_queries() {
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460("ke-warnings-cached.test");
        // Two cookies, so the second checkout is served from the cache
        // without re-running the handshake. The counter is what proves the
        // second sample came from the cache rather than a second KE.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_inner = Arc::clone(&calls);
        let do_handshake = move |spec: &NtsServerSpec,
                                 _deadline: BootInstant,
                                 _c: usize,
                                 _r: Option<&PhaseReporter>| {
            calls_inner.fetch_add(1, Ordering::SeqCst);
            let mut s =
                make_test_session_with_cookies(&spec.host, 123, next_session_generation(), 2);
            s.meta.ke_warnings = vec![0x1234, 0x5678];
            Ok((s, KePhaseTimings::default()))
        };

        let clock = SequentialReader::bind();
        let (first, _) = table
            .checkout_with(
                &clock,
                &spec,
                deadline_after(&clock, Duration::from_secs(5)),
                4,
                &do_handshake,
            )
            .unwrap_or_else(|e| panic!("first checkout failed: {e:?}"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(first.meta.ke_warnings, vec![0x1234, 0x5678]);

        let (second, _) = table
            .checkout_with(
                &clock,
                &spec,
                deadline_after(&clock, Duration::from_secs(5)),
                4,
                &do_handshake,
            )
            .unwrap_or_else(|e| panic!("second checkout failed: {e:?}"));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "second checkout should be served from the cached session"
        );
        assert_eq!(
            second.meta.ke_warnings,
            vec![0x1234, 0x5678],
            "cached-session query must report the original handshake's warnings"
        );
        assert_eq!(
            second.session_generation, first.session_generation,
            "both samples must come from the same session"
        );
    }

    #[test]
    fn ke_warning_log_attributes_ke_host_and_optional_redirect_ntp_host() {
        let ((), equal_logs) = crate::nts::test_helpers::capture_thread_logs(|| {
            log_ke_warnings("ke.example.test", "ke.example.test", &[0x1234]);
        });
        assert_eq!(equal_logs.len(), 1);
        let (level, target, message) = &equal_logs[0];
        assert_eq!(*level, log::Level::Warn);
        assert_eq!(target, "nts::ke");
        assert!(
            message.contains("host=ke.example.test"),
            "expected KE host attribution, got {message:?}"
        );
        assert!(
            !message.contains("ntp_host="),
            "equal hosts must omit ntp_host=, got {message:?}"
        );
        assert!(
            message.contains("[4660]"),
            "expected warning code list, got {message:?}"
        );

        let ((), redirect_logs) = crate::nts::test_helpers::capture_thread_logs(|| {
            log_ke_warnings("ke.example.test", "ntp.alt.example.test", &[0x1234, 0x5678]);
        });
        assert_eq!(redirect_logs.len(), 1);
        let (level, target, message) = &redirect_logs[0];
        assert_eq!(*level, log::Level::Warn);
        assert_eq!(target, "nts::ke");
        assert!(
            message.contains("host=ke.example.test ntp_host=ntp.alt.example.test"),
            "expected KE host and redirect ntp_host attribution, got {message:?}"
        );
        assert!(
            message.contains("[4660, 22136]"),
            "expected warning code list, got {message:?}"
        );
    }

    #[test]
    fn tls_telemetry_propagates_to_cached_session_queries() {
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460("tls-telemetry-cached.test");
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_inner = Arc::clone(&calls);
        let do_handshake = move |spec: &NtsServerSpec,
                                 _deadline: BootInstant,
                                 _c: usize,
                                 _r: Option<&PhaseReporter>| {
            calls_inner.fetch_add(1, Ordering::SeqCst);
            let mut s =
                make_test_session_with_cookies(&spec.host, 123, next_session_generation(), 2);
            s.meta.tls_key_exchange_group = Some(0x11ec);
            s.meta.tls_cipher_suite = Some(0x1302);
            Ok((s, KePhaseTimings::default()))
        };

        let clock = SequentialReader::bind();
        let (first, _) = table
            .checkout_with(
                &clock,
                &spec,
                deadline_after(&clock, Duration::from_secs(5)),
                4,
                &do_handshake,
            )
            .unwrap_or_else(|e| panic!("first checkout failed: {e:?}"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(first.meta.tls_key_exchange_group, Some(0x11ec));
        assert_eq!(first.meta.tls_cipher_suite, Some(0x1302));

        let (second, _) = table
            .checkout_with(
                &clock,
                &spec,
                deadline_after(&clock, Duration::from_secs(5)),
                4,
                &do_handshake,
            )
            .unwrap_or_else(|e| panic!("second checkout failed: {e:?}"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            second.meta.tls_key_exchange_group,
            Some(0x11ec),
            "cached-session query must preserve the original handshake's TLS key-exchange group",
        );
        assert_eq!(
            second.meta.tls_cipher_suite,
            Some(0x1302),
            "cached-session query must preserve the original handshake's TLS cipher suite",
        );
    }

    #[test]
    fn tls_telemetry_propagates_to_warm_cookies_singleflight_waiter() {
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460("tls-telemetry-warm-waiter.test");
        let release = BoundedRelease::new();
        let release_handle = release.handle();
        let do_handshake = move |spec: &NtsServerSpec,
                                 _deadline: BootInstant,
                                 _c: usize,
                                 _r: Option<&PhaseReporter>| {
            release_handle
                .wait_release(Duration::from_secs(5))
                .map_err(|()| NtsError::Internal("BoundedRelease timed out".into()))?;
            let mut s =
                make_test_session_with_cookies(&spec.host, 123, next_session_generation(), 4);
            s.meta.tls_key_exchange_group = Some(0x11ec);
            s.meta.tls_cipher_suite = Some(0x1302);
            Ok((s, KePhaseTimings::default()))
        };

        let leader = {
            let table = table.clone();
            let spec = spec.clone();
            let do_handshake = do_handshake.clone();
            thread::spawn(move || {
                let clock = SequentialReader::bind();
                table.warm_cookies_with(
                    &clock,
                    &spec,
                    deadline_after(&clock, Duration::from_secs(5)),
                    4,
                    &do_handshake,
                )
            })
        };
        let key = session_key(&spec);
        await_singleflight_state(&table, &key, Duration::from_secs(2), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) == 2)
        });

        let waiter = {
            let table = table.clone();
            let spec = spec.clone();
            thread::spawn(move || {
                let clock = SequentialReader::bind();
                table.warm_cookies_with(
                    &clock,
                    &spec,
                    deadline_after(&clock, Duration::from_secs(5)),
                    4,
                    &|_: &NtsServerSpec, _d: BootInstant, _c: usize, _r: Option<&PhaseReporter>| {
                        panic!("waiter must collapse onto leader slot")
                    },
                )
            })
        };
        await_singleflight_state(&table, &key, Duration::from_secs(2), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) == 3)
        });
        release.release();

        let leader_res = leader.join().expect("leader").expect("leader ok");
        let waiter_res = waiter.join().expect("waiter").expect("waiter ok");
        assert_eq!(leader_res.meta.tls_key_exchange_group, Some(0x11ec));
        assert_eq!(leader_res.meta.tls_cipher_suite, Some(0x1302));
        assert_eq!(
            waiter_res.meta.tls_key_exchange_group,
            Some(0x11ec),
            "singleflight warm-cookies waiter must inherit leader's TLS key-exchange group",
        );
        assert_eq!(
            waiter_res.meta.tls_cipher_suite,
            Some(0x1302),
            "singleflight warm-cookies waiter must inherit leader's TLS cipher suite",
        );
    }

    /// The overwhelmingly common case: no warning records, empty list.
    #[test]
    fn ke_warnings_empty_when_server_sends_none() {
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460("ke-warnings-absent.test");
        let do_handshake = move |spec: &NtsServerSpec,
                                 _deadline: BootInstant,
                                 _c: usize,
                                 _r: Option<&PhaseReporter>| {
            Ok((
                make_test_session_with_cookies(&spec.host, 123, next_session_generation(), 2),
                KePhaseTimings::default(),
            ))
        };
        let clock = SequentialReader::bind();
        let (ctx, _) = table
            .checkout_with(
                &clock,
                &spec,
                deadline_after(&clock, Duration::from_secs(5)),
                4,
                &do_handshake,
            )
            .unwrap_or_else(|e| panic!("checkout failed: {e:?}"));
        assert!(ctx.meta.ke_warnings.is_empty());
    }

    /// Cached-session checkouts must surface the original handshake's
    /// `trust_backend` via `QueryContext`, mirroring how
    /// `phase_timings` is zeroed-but-present on the cache-hit path.
    /// Without this the per-query `NtsTimeSample::trust_backend`
    /// attribution would degrade on every cached query and callers
    /// would not be able to round-trip provenance through their
    /// observability layer.
    #[test]
    fn checkout_cache_hit_preserves_session_trust_backend() {
        // Stamped state (`Session::atime`) is kept across calls: hold the
        // test-sync share so no concurrent test advances the generation
        // underneath it and retires the cached session as foreign.
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = SessionTable::new();
        let spec = spec_4460("trust-backend-cache-hit.test");
        // Pre-install a session whose trust_backend is
        // `PlatformWithHybridFallback` (a non-default value, so a
        // regression that hard-codes Platform on the cache-hit path
        // surfaces as a value mismatch).
        let mut session = make_test_session_with_cookies(
            "trust-backend-cache-hit.test",
            4460,
            next_session_generation(),
            4,
        );
        session.meta.trust_backend = TrustBackend::PlatformWithHybridFallback;
        table.install(&spec, session);
        let clock = SequentialReader::bind();
        let (ctx, _) = table
            .checkout(
                &clock,
                &spec,
                deadline_after(&clock, Duration::from_secs(5)),
                4,
                HandshakePolicy::standard(crate::nts::ke::KeTrustMode::PlatformWithFallback),
                None,
            )
            .expect("cache hit");
        assert_eq!(
            ctx.meta.trust_backend,
            TrustBackend::PlatformWithHybridFallback
        );
    }

    /// Cross-API singleflight collapse: a concurrent `checkout_with`
    /// (NTP-query path) and `warm_cookies_with` (forced-refresh path)
    /// against the same `host:port` collapse onto exactly ONE KE
    /// handshake. Both APIs share the same `inflight` registry keyed
    /// off `session_key(spec)`, so whichever caller arrives first
    /// becomes the leader and the other parks on the same slot.
    /// This is the property that lets a UI binding both a
    /// "refresh time" button (warm) and an underlying poll (query)
    /// keep its KE-wire footprint bounded under rapid taps.
    #[test]
    fn warm_cookies_collapses_with_concurrent_query_against_same_host() {
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460("warm-and-query-singleflight-collapse.test");
        let handshake_count = Arc::new(AtomicUsize::new(0));
        let release = BoundedRelease::new();
        let release_handle = release.handle();
        let do_handshake = {
            let handshake_count = handshake_count.clone();
            move |spec: &NtsServerSpec,
                  _deadline: BootInstant,
                  _c: usize,
                  _r: Option<&PhaseReporter>| {
                handshake_count.fetch_add(1, Ordering::SeqCst);
                release_handle
                    .wait_release(Duration::from_secs(10))
                    .map_err(|()| NtsError::Internal("BoundedRelease timed out".into()))?;
                Ok((
                    make_test_session_with_cookies(&spec.host, 123, next_session_generation(), 4),
                    KePhaseTimings::default(),
                ))
            }
        };

        let warm = {
            let table = table.clone();
            let spec = spec.clone();
            let do_handshake = do_handshake.clone();
            thread::spawn(move || {
                let clock = SequentialReader::bind();
                table.warm_cookies_with(
                    &clock,
                    &spec,
                    deadline_after(&clock, Duration::from_secs(10)),
                    4,
                    &do_handshake,
                )
            })
        };
        let query = {
            let table = table.clone();
            let spec = spec.clone();
            let do_handshake = do_handshake.clone();
            thread::spawn(move || {
                let clock = SequentialReader::bind();
                table
                    .checkout_with(
                        &clock,
                        &spec,
                        deadline_after(&clock, Duration::from_secs(10)),
                        4,
                        &do_handshake,
                    )
                    .map(|(ctx, _)| ctx)
            })
        };

        // Wait until both threads have registered against the same
        // inflight slot (one as leader, one as waiter); strong count
        // = 1 (inflight map) + 1 (LeaderGuard) + 1 (waiter Arc clone)
        // = 3, regardless of which API arrived first.
        let key = session_key(&spec);
        await_singleflight_state(&table, &key, Duration::from_secs(2), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) == 3)
        });
        release.release();

        let warm_outcome = warm
            .join()
            .expect("warm thread panicked")
            .expect("warm_cookies returned Err");
        let query_outcome = query
            .join()
            .expect("query thread panicked")
            .expect("checkout returned Err");
        assert!(
            warm_outcome.fresh_cookies > 0,
            "warm reported a non-zero cookie count"
        );
        assert!(
            !query_outcome.cookie.is_empty(),
            "query returned a non-empty cookie",
        );
        assert_eq!(
            handshake_count.load(Ordering::SeqCst),
            1,
            "concurrent warm + query collapsed onto one handshake",
        );
    }

    /// Contract test for `NtsWarmCookiesOutcome.fresh_cookies` /
    /// `NtsTimeSample.freshCookies` ("Number of fresh cookies the
    /// server delivered with the KE response"): a `warm_cookies_with`
    /// waiter must surface the leader's *harvested* cookie count even
    /// when a concurrent `checkout_with` leader has popped one
    /// cookie out of the freshly installed jar before the warm
    /// waiter wakes.
    ///
    /// Forces query-leader-first ordering by spawning the query
    /// thread, awaiting its `LeaderGuard` registration via the
    /// `Arc::strong_count == 2` rendezvous, then spawning the warm
    /// waiter. The leader's `checkout_with` install-then-pop happens
    /// under the `map` lock and *before* `HandshakeSlot::complete`
    /// publishes the slot result, so by the time the warm waiter
    /// wakes the cache holds `delivered - 1` cookies — observably
    /// fewer than the contract value. Pre-fix code (warm waiter
    /// snapshots `cookies_remaining()` from the cache) reports
    /// `delivered - 1`; post-fix code (warm waiter reads
    /// `HandshakeSlotOk.fresh_cookies` from the slot payload)
    /// reports `delivered`.
    #[test]
    fn warm_cookies_waiter_reports_delivered_count_when_query_leader_pops_first() {
        const DELIVERED: usize = 4;
        const EXPECTED_TLS: (Option<u16>, Option<u16>) = (Some(0x11ec), Some(0x1302));
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460("warm-waiter-vs-query-leader-pop.test");
        let handshake_count = Arc::new(AtomicUsize::new(0));
        let release = BoundedRelease::new();
        let release_handle = release.handle();
        let do_handshake = {
            let handshake_count = handshake_count.clone();
            move |spec: &NtsServerSpec,
                  _deadline: BootInstant,
                  _c: usize,
                  _r: Option<&PhaseReporter>| {
                handshake_count.fetch_add(1, Ordering::SeqCst);
                release_handle
                    .wait_release(Duration::from_secs(10))
                    .map_err(|()| NtsError::Internal("BoundedRelease timed out".into()))?;
                let mut s = make_test_session_with_cookies(
                    &spec.host,
                    123,
                    next_session_generation(),
                    DELIVERED,
                );
                (s.meta.tls_key_exchange_group, s.meta.tls_cipher_suite) = EXPECTED_TLS;
                Ok((s, KePhaseTimings::default()))
            }
        };

        // Phase 1: spawn query, wait for it to register as leader.
        // Strong count = 1 (inflight map) + 1 (LeaderGuard) = 2.
        let key = session_key(&spec);
        let query = {
            let (table, spec, do_handshake) = (table.clone(), spec.clone(), do_handshake.clone());
            thread::spawn(move || {
                let clock = SequentialReader::bind();
                let dl = deadline_after(&clock, Duration::from_secs(10));
                table
                    .checkout_with(&clock, &spec, dl, 4, &do_handshake)
                    .map(|(ctx, _)| ctx)
            })
        };
        await_singleflight_state(&table, &key, Duration::from_secs(2), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) == 2)
        });

        // Phase 2: spawn warm waiter. Strong count rises to 3.
        let warm = {
            let (table, spec, do_handshake) = (table.clone(), spec.clone(), do_handshake.clone());
            thread::spawn(move || {
                let clock = SequentialReader::bind();
                let dl = deadline_after(&clock, Duration::from_secs(10));
                table.warm_cookies_with(&clock, &spec, dl, 4, &do_handshake)
            })
        };
        await_singleflight_state(&table, &key, Duration::from_secs(2), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) == 3)
        });

        // Phase 3: release the leader. It installs the session,
        // pops one cookie under the `map` lock, then publishes the
        // slot result. The warm waiter wakes after the pop has
        // already landed in the cache.
        release.release();

        let warm_outcome = warm
            .join()
            .expect("warm thread panicked")
            .expect("warm_cookies returned Err");
        let query_outcome = query
            .join()
            .expect("query thread panicked")
            .expect("checkout returned Err");

        assert!(
            !query_outcome.cookie.is_empty(),
            "query leader returned a non-empty cookie",
        );
        assert_eq!(
            warm_outcome.fresh_cookies, DELIVERED as u32,
            "warm waiter reported the leader's harvested count, \
         not a post-pop snapshot of the cache",
        );
        assert_eq!(
            (
                query_outcome.meta.tls_key_exchange_group,
                query_outcome.meta.tls_cipher_suite
            ),
            EXPECTED_TLS,
        );
        assert_eq!(
            (
                warm_outcome.meta.tls_key_exchange_group,
                warm_outcome.meta.tls_cipher_suite
            ),
            EXPECTED_TLS,
            "warm waiter must inherit the query leader's TLS telemetry",
        );
        assert_eq!(
            handshake_count.load(Ordering::SeqCst),
            1,
            "query leader + warm waiter collapsed onto one handshake",
        );
    }

    /// Drive a warm-cookies waiter whose strict source is scripted: its
    /// entry read and the read that anchors its park succeed, and every
    /// read after that — the first being the wake read against the
    /// leader's published result — returns `wake`. Returns the waiter's
    /// and the leader's outcomes.
    ///
    /// The release is ordered after the waiter's second read, and the
    /// waiter holds the slot mutex from that read until it parks, so the
    /// leader cannot publish before the waiter is parked; the leader's
    /// own reads all precede the waiter's wake read, and the leader's
    /// thread has no override. Both outcomes are therefore deterministic.
    type WarmOutcome = Result<WarmCookiesResult, NtsError>;

    fn run_warm_waiter_with_scripted_wake_read(
        host: &str,
        wake: Result<crate::nts::boottime::RawSample, ClockFault>,
    ) -> (WarmOutcome, WarmOutcome) {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};

        let table = Arc::new(SessionTable::new());
        let spec = spec_4460(host);
        let release = BoundedRelease::new();
        let release_handle = release.handle();
        let do_handshake = move |spec: &NtsServerSpec,
                                 _deadline: BootInstant,
                                 _c: usize,
                                 reporter: Option<&PhaseReporter>| {
            if let Some(r) = reporter {
                r.enter(KeTimeoutPhase::Tls);
            }
            release_handle
                .wait_release(Duration::from_secs(10))
                .map_err(|()| NtsError::Internal("BoundedRelease timed out".into()))?;
            Ok((
                make_test_session_with_cookies(&spec.host, 123, next_session_generation(), 4),
                KePhaseTimings::default(),
            ))
        };

        let leader = {
            let table = table.clone();
            let spec = spec.clone();
            let do_handshake = do_handshake.clone();
            thread::spawn(move || {
                test_sync::adopt_exclusive();
                let clock = SequentialReader::bind();
                table.warm_cookies_with(
                    &clock,
                    &spec,
                    deadline_after(&clock, Duration::from_secs(10)),
                    4,
                    &do_handshake,
                )
            })
        };
        let key = session_key(&spec);
        await_singleflight_state(&table, &key, Duration::from_secs(2), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) == 2)
        });

        let reads = Arc::new(AtomicUsize::new(0));
        let waiter = {
            let table = table.clone();
            let spec = spec.clone();
            let reads = reads.clone();
            thread::spawn(move || {
                test_sync::adopt_exclusive();
                with_raw_override(
                    move || {
                        let n = reads.fetch_add(1, Ordering::SeqCst) + 1;
                        if n <= 2 {
                            Ok(RawSample::Linux {
                                sec: 1_000 + i64::try_from(n).unwrap(),
                                nsec: 0,
                            })
                        } else {
                            wake
                        }
                    },
                    || {
                        let clock = SequentialReader::bind();
                        // The deadline anchor is the scripted entry read;
                        // the park read is the second.
                        let deadline = deadline_after(&clock, Duration::from_secs(10));
                        table.warm_cookies_with(
                            &clock,
                            &spec,
                            deadline,
                            4,
                            &|_: &NtsServerSpec,
                              _deadline: BootInstant,
                              _c: usize,
                              _r: Option<&PhaseReporter>| {
                                panic!("waiter must park on the leader's slot, not handshake")
                            },
                        )
                    },
                )
            })
        };
        await_singleflight_state(&table, &key, Duration::from_secs(2), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) == 3)
        });
        let parked_by = Instant::now() + Duration::from_secs(2);
        while reads.load(Ordering::SeqCst) < 2 {
            assert!(
                Instant::now() < parked_by,
                "waiter never took the read that anchors its park",
            );
            thread::sleep(Duration::from_millis(1));
        }

        release.release();
        let waiter_outcome = waiter.join().expect("waiter thread panicked");
        let leader_outcome = leader.join().expect("leader thread panicked");
        (waiter_outcome, leader_outcome)
    }

    /// A warm-cookies waiter reads its strict clock before accepting a
    /// result the leader published while it was parked. The waiter hands
    /// the slot payload straight back without re-entering a clock-reading
    /// path, so this wake read is the only place a source fault during
    /// the park can fail the call; without it the waiter returns the
    /// leader's success on a clock it can no longer vouch for.
    #[test]
    fn warm_cookies_waiter_reads_its_clock_before_accepting_a_published_result() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        let (waiter, leader) = run_warm_waiter_with_scripted_wake_read(
            "warm-waiter-wake-read-faults.test",
            Err(ClockFault::SyscallFailed { errno: 5 }),
        );
        match waiter {
            Err(NtsError::ClockFault {
                stage: ClockFaultStage::Session,
                fault: NtsClockFault::SyscallFailed { errno: 5 },
                ..
            }) => {}
            other => panic!("expected ClockFault(Session, SyscallFailed 5); got {other:?}"),
        }
        match leader {
            Ok(WarmCookiesResult {
                fresh_cookies: 4, ..
            }) => {}
            other => {
                panic!("leader's own outcome must be unaffected by a waiter's fault: {other:?}")
            }
        }
    }

    /// The same wake read expires a waiter whose own deadline passed
    /// before the leader published: the budget is the caller's, and a
    /// result that arrives after it is a `Timeout` in the leader's phase,
    /// not a late success.
    #[test]
    fn warm_cookies_waiter_expires_on_a_result_published_after_its_deadline() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        let (waiter, leader) = run_warm_waiter_with_scripted_wake_read(
            "warm-waiter-wake-read-expired.test",
            // Well past the 10 s budget anchored at ~1 001 s.
            Ok(crate::nts::boottime::RawSample::Linux {
                sec: 2_000,
                nsec: 0,
            }),
        );
        match waiter {
            Err(NtsError::Timeout {
                phase: TimeoutPhase::Tls,
                trust_backend: None,
            }) => {}
            other => panic!("expected Timeout(Tls); got {other:?}"),
        }
        match leader {
            Ok(WarmCookiesResult {
                fresh_cookies: 4, ..
            }) => {}
            other => panic!("leader's own outcome must be unaffected: {other:?}"),
        }
    }

    /// Warm-up's entry read in `nts_warm_cookies_inner` *is* the call-wide
    /// budget anchor, taken before the table is consulted, so a source
    /// fault there is `Admission` with no backend, not `Session`. Nothing
    /// is handshaken.
    #[test]
    fn warm_cookies_entry_read_fault_is_admission_before_any_handshake() {
        use crate::nts::boottime::with_raw_override;
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        let table = SessionTable::new();
        let spec = spec_4460("warm-entry-read-fault.test");
        let outcome = with_raw_override(
            || Err(ClockFault::SyscallFailed { errno: 5 }),
            || {
                nts_warm_cookies_inner(
                    &table,
                    spec.clone(),
                    10_000,
                    4,
                    HandshakePolicy::standard(crate::nts::ke::KeTrustMode::PlatformWithFallback),
                    false,
                    None,
                )
            },
        );
        match outcome {
            Err(NtsError::ClockFault {
                stage: ClockFaultStage::Admission,
                fault: NtsClockFault::SyscallFailed { errno: 5 },
                trust_backend: None,
                ..
            }) => {}
            other => panic!("expected ClockFault(Admission, SyscallFailed 5, None); got {other:?}"),
        }
        assert!(
            !lock_recover(&table.inflight).contains_key(&default_sf_key(&session_key(&spec))),
            "an entry-read fault must not leave an inflight slot behind",
        );
    }

    /// Run a single-threaded leader whose strict source succeeds until
    /// `do_handshake` has returned and faults on every read after it —
    /// the first being the install stamp taken under the `map` lock.
    /// The handshaken session carries `backend`, so the returned error
    /// shows whether the install path preserved it.
    fn run_leader_with_faulting_install_read(
        host: &str,
        backend: TrustBackend,
        call: impl FnOnce(
            &SessionTable,
            &SequentialReader,
            &NtsServerSpec,
            &HandshakeFn<'_>,
        ) -> NtsError,
    ) -> NtsError {
        use crate::nts::boottime::{with_raw_override, RawSample};
        use std::sync::atomic::AtomicBool;

        let table = SessionTable::new();
        let spec = spec_4460(host);
        let handshaken = Arc::new(AtomicBool::new(false));
        let do_handshake = {
            let handshaken = handshaken.clone();
            move |spec: &NtsServerSpec,
                  _deadline: BootInstant,
                  _c: usize,
                  _r: Option<&PhaseReporter>| {
                let mut session =
                    make_test_session_with_cookies(&spec.host, 123, next_session_generation(), 4);
                session.meta.trust_backend = backend;
                handshaken.store(true, Ordering::SeqCst);
                Ok((session, KePhaseTimings::default()))
            }
        };
        let reads = Arc::new(AtomicUsize::new(0));
        let err = {
            let handshaken = handshaken.clone();
            let reads = reads.clone();
            with_raw_override(
                move || {
                    let n = reads.fetch_add(1, Ordering::SeqCst) + 1;
                    if handshaken.load(Ordering::SeqCst) {
                        Err(ClockFault::SyscallFailed { errno: 5 })
                    } else {
                        Ok(RawSample::Linux {
                            sec: 1_000 + i64::try_from(n).unwrap(),
                            nsec: 0,
                        })
                    }
                },
                || {
                    let clock = SequentialReader::bind();
                    call(&table, &clock, &spec, &do_handshake)
                },
            )
        };
        assert!(
            handshaken.load(Ordering::SeqCst),
            "the fault must land after the handshake, not before it",
        );
        let key = session_key(&spec);
        assert!(
            !lock_recover(&table.map).contains_key(&SessionKey::unpinned(&key)),
            "a faulted install must not leave the session in the table",
        );
        assert!(
            !lock_recover(&table.inflight).contains_key(&default_sf_key(&key)),
            "a faulted install must not leave an inflight slot behind",
        );
        err
    }

    /// A clock fault while installing a handshaken session is post-handshake:
    /// the error carries the backend the handshake resolved, as the
    /// `NoCookies` exits on the same branch do, rather than `None`.
    #[test]
    fn singleflight_install_clock_fault_carries_the_handshake_backend() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        for is_warm in [false, true] {
            let host = if is_warm {
                "warm-install-fault-backend.test"
            } else {
                "checkout-install-fault-backend.test"
            };
            let err = run_leader_with_faulting_install_read(
                host,
                TrustBackend::Custom,
                |table, clock, spec, do_handshake| match run_basic_sf_op(
                    table,
                    clock,
                    spec,
                    deadline_after(clock, Duration::from_secs(10)),
                    is_warm,
                    do_handshake,
                ) {
                    Err(err) => err,
                    Ok(_) => panic!("a faulted install must fail the call (is_warm={is_warm})"),
                },
            );
            match err {
                NtsError::ClockFault {
                    stage: ClockFaultStage::Session,
                    fault: NtsClockFault::SyscallFailed { errno: 5 },
                    trust_backend: Some(TrustBackend::Custom),
                    ..
                } => {}
                other => {
                    panic!(
                        "expected ClockFault(Session, SyscallFailed 5, Some(Custom)) \
                     (is_warm={is_warm}); got {other:?}"
                    )
                }
            }
        }
    }

    /// Pre-handshake budget exhaustion on a (re-)elected leader: entering
    /// with a zero remaining budget must surface `Timeout(DnsTimeout)`
    /// before invoking `do_handshake` and clean up the inflight slot.
    #[test]
    fn singleflight_leader_budget_exhausted_before_handshake_returns_dns_timeout() {
        for is_warm in [false, true] {
            let host = if is_warm {
                "warm-singleflight-budget-exhausted.test"
            } else {
                "checkout-singleflight-budget-exhausted.test"
            };
            let table = SessionTable::new();
            let spec = spec_4460(host);
            let clock = SequentialReader::bind();
            let outcome = run_basic_sf_op(
                &table,
                &clock,
                &spec,
                deadline_after(&clock, Duration::ZERO),
                is_warm,
                &|_: &NtsServerSpec,
                  _deadline: BootInstant,
                  _c: usize,
                  _r: Option<&PhaseReporter>| {
                    panic!("do_handshake must not be invoked when the per-call budget is exhausted")
                },
            );
            match outcome {
                Err(NtsError::Timeout {
                    phase: TimeoutPhase::DnsTimeout,
                    trust_backend: None,
                }) => {}
                Err(other) => {
                    panic!("expected Timeout(DnsTimeout) (is_warm={is_warm}); got {other:?}")
                }
                Ok(_) => panic!("returned Ok despite an exhausted budget (is_warm={is_warm})"),
            }
            let key = session_key(&spec);
            let g = table
                .inflight
                .lock()
                .expect("inflight singleflight map poisoned");
            assert!(
                !g.contains_key(&default_sf_key(&key)),
                "inflight slot leaked after budget-exhaustion path (is_warm={is_warm})",
            );
        }
    }

    /// Defensive shape: a handshake that returns a `Session` with
    /// zero cookies must surface `NtsError::NoCookies` from the
    /// leader path — same shape `checkout_with` uses for the same
    /// case. A regression that installed the empty session would
    /// cause every concurrent waiter to fall through to a misleading
    /// "warm succeeded with 0 cookies" outcome (`fresh_cookies: 0`),
    /// which the pre-handshake guard exists to prevent.
    #[test]
    fn warm_cookies_leader_refuses_zero_cookie_session() {
        let table = SessionTable::new();
        let spec = spec_4460("warm-singleflight-zero-cookie.test");
        let do_handshake = |spec: &NtsServerSpec,
                            _deadline: BootInstant,
                            _c: usize,
                            _r: Option<&PhaseReporter>| {
            // `make_test_session` returns a session whose `jar` has
            // no cookies in it (cookie_count == 0); install would
            // otherwise have written a useless session into the map.
            let session = make_test_session(&spec.host, 123, next_session_generation());
            Ok((session, KePhaseTimings::default()))
        };
        let clock = SequentialReader::bind();
        match table.warm_cookies_with(
            &clock,
            &spec,
            deadline_after(&clock, Duration::from_secs(5)),
            4,
            &do_handshake,
        ) {
            Err(NtsError::NoCookies {
                trust_backend: Some(_),
            }) => {}
            Err(other) => panic!("expected NoCookies(Some(_)); got {other:?}"),
            Ok(WarmCookiesResult {
                fresh_cookies: count,
                ..
            }) => {
                panic!("warm_cookies returned Ok with count={count} despite a 0-cookie handshake",)
            }
        }
        // The leader must NOT have installed the empty session, so
        // a subsequent call sees an empty cache and re-elects.
        let key = session_key(&spec);
        let g = table.map.lock().expect("session table poisoned");
        assert!(
            !g.contains_key(&SessionKey::unpinned(&key)),
            "leader installed a 0-cookie session despite the defensive refusal",
        );
    }
}

/// The first cookie comes from KE. Each authenticated response supplies
/// exactly the cookie the next request must present.
fn serve_loopback_ntp(
    udp: &UdpSocket,
    ke: &crate::nts::ke::tests::loopback_preferred_aeads::ServerHandshakeResult,
    cookies: &[[u8; 64]],
) {
    use crate::nts::ntp::{
        ext_type, parse_authenticator_body, parse_extensions, NtpHeader, EXT_HEADER_LEN, HEADER_LEN,
    };
    use crate::nts::records::aead::AES_SIV_CMAC_512;
    use crate::nts::test_helpers::craft_response_with;

    let server_c2s =
        AeadKey::from_keying_material(AES_SIV_CMAC_512, &ke.c2s).expect("server C2S key");
    let server_s2c =
        AeadKey::from_keying_material(AES_SIV_CMAC_512, &ke.s2c).expect("server S2C key");
    let mut buf = [0u8; 2048];
    for (index, pair) in cookies.windows(2).enumerate() {
        let (n, src) = udp.recv_from(&mut buf).expect("UDP server recv");
        let req = &buf[..n];
        let hdr: [u8; HEADER_LEN] = req[..HEADER_LEN].try_into().expect("NTP header");
        let client_tx = NtpHeader::from_bytes(&hdr).transmit_timestamp;
        let exts = parse_extensions(&req[HEADER_LEN..]).expect("NTP extensions");
        let uid = &exts
            .iter()
            .find(|e| e.field_type == ext_type::UNIQUE_IDENTIFIER)
            .expect("UID extension")
            .body;
        let mut sent = exts.iter().filter(|e| e.field_type == ext_type::NTS_COOKIE);
        let cookie = sent.next().expect("cookie extension");
        assert!(sent.next().is_none(), "more than one cookie in request");
        assert!(cookie.body == pair[0], "unexpected cookie at query {index}");
        let auth_ext = exts.last().expect("authenticator extension");
        assert_eq!(auth_ext.field_type, ext_type::NTS_AUTHENTICATOR);
        let auth_offset = req.len() - (EXT_HEADER_LEN + auth_ext.body.len());
        let parsed_auth = parse_authenticator_body(&auth_ext.body).expect("parse auth");
        let opened = server_c2s
            .open_packet(
                &req[..auth_offset],
                parsed_auth.nonce,
                parsed_auth.ciphertext,
            )
            .expect("server verifies client NTP request under exported C2S key");
        assert!(opened.is_empty());

        let reply = craft_response_with(uid, &[&pair[1]], &server_s2c, &[], |h| {
            h.origin_timestamp = client_tx;
        });
        udp.send_to(&reply, src).expect("UDP server send");
    }
}

mod trust_and_strict_pq {
    use super::*;

    // ------------------------------------------------------------------
    // Trust-anchor diagnostics + strict-mode tests (nts-21j, 3.0.0).
    //
    // Pin the public conversions between `TrustMode`/`TrustBackend` and
    // their protocol-layer mirrors, the `NtsError` mapping for the new
    // `TrustBackendUnavailable` variant, and the `NtsClient` round-trip
    // of `trust_mode()` so a future refactor of either layer surfaces
    // here rather than in a downstream consumer's exhaustive `switch`.
    // ------------------------------------------------------------------

    /// Pin the `KeError::TrustBackendUnavailable -> NtsError::TrustBackendUnavailable`
    /// mapping. The failure shape is the load-bearing observable for
    /// strict-mode callers — collapsing it onto `KeProtocol` would
    /// re-introduce the silent-downgrade hazard the strict mode is
    /// meant to surface as a typed error.
    #[test]
    fn ke_error_trust_backend_unavailable_maps_to_typed_nts_error() {
        let ke_err = KeError::TrustBackendUnavailable("synthetic test failure".into());
        let nts_err: NtsError = ke_err.into();
        match nts_err {
            NtsError::TrustBackendUnavailable(msg) => {
                assert!(
                    msg.contains("synthetic test failure"),
                    "diagnostic should be preserved verbatim, got {msg:?}",
                );
            }
            other => panic!("expected TrustBackendUnavailable, got {other:?}"),
        }
    }

    /// `nts_trust_status()` must be safe to call with no prior
    /// handshake (process just started, or all queries went through
    /// caller-minted clients). Snapshot fields land at their
    /// documented "no signal yet" values rather than panicking on a
    /// missing observation.
    #[test]
    fn nts_trust_status_snapshot_is_safe_with_no_handshake() {
        let status = nts_trust_status();
        // android_platform_init_succeeded is always false off-Android;
        // on Android the test harness does not invoke the JNI bootstrap
        // either, so the same assertion holds.
        assert!(!status.android_platform_init_succeeded);
        // The cumulative counters are `Relaxed` and global; we cannot
        // assert == 0 because earlier tests in this process may have
        // exercised the Android-only code path or the singleton-handshake
        // recording path. Assert weak monotonicity: calling snapshot
        // twice shows each per-counter second value is >= the first.
        let second = nts_trust_status();
        assert!(second.android_hybrid_fallback_count >= status.android_hybrid_fallback_count);
        assert!(second.default_backend_platform_count >= status.default_backend_platform_count);
        assert!(second.default_backend_hybrid_count >= status.default_backend_hybrid_count);
        assert!(second.default_backend_webpki_count >= status.default_backend_webpki_count);
        assert!(second.default_backend_custom_count >= status.default_backend_custom_count);
    }

    /// Round-trip every `TrustBackend` variant through the `From`
    /// conversion to `KeTrustBackend` (used by handshake attribution and the
    /// trust-state recording path) and back, pinning the bidirectional mapping. A
    /// future Rust-side variant addition surfaces as a non-compiling
    /// match arm in *both* `From` impls; this test additionally pins
    /// the invariant that the round-trip preserves identity for every
    /// listed variant rather than collapsing two onto a single internal
    /// counterpart.
    #[test]
    fn trust_backend_round_trips_through_internal() {
        for variant in [
            TrustBackend::Platform,
            TrustBackend::PlatformWithHybridFallback,
            TrustBackend::WebpkiRoots,
            TrustBackend::Custom,
        ] {
            let internal: crate::nts::trust_state::KeTrustBackend = variant.into();
            let back: TrustBackend = internal.into();
            assert_eq!(back, variant, "variant {variant:?} did not round-trip");
        }
    }

    /// `KeTrustBackend` (the KE-layer-internal taxonomy) maps onto
    /// `TrustBackend` (the public-API enum that crosses the FRB
    /// boundary). Pin every variant so a Rust-side rename in `nts::ke`
    /// surfaces as a non-compiling arm here rather than as a silent
    /// re-attribution at the consumer.
    #[test]
    fn ke_trust_backend_maps_to_public_trust_backend() {
        use crate::nts::ke::KeTrustBackend;
        for (ke_variant, public_variant) in [
            (KeTrustBackend::Platform, TrustBackend::Platform),
            (
                KeTrustBackend::PlatformWithHybridFallback,
                TrustBackend::PlatformWithHybridFallback,
            ),
            (KeTrustBackend::WebpkiRoots, TrustBackend::WebpkiRoots),
            (KeTrustBackend::Custom, TrustBackend::Custom),
        ] {
            let mapped: TrustBackend = ke_variant.into();
            assert_eq!(mapped, public_variant, "{ke_variant:?} did not map");
        }
    }

    /// `TrustMode` (the public-API enum) maps onto `KeTrustMode` (the
    /// KE-layer-internal taxonomy). Same exhaustiveness guard as the
    /// `KeTrustBackend` test above, on the inbound side of the
    /// boundary.
    #[test]
    fn trust_mode_maps_to_ke_trust_mode() {
        use crate::nts::ke::KeTrustMode;
        for (public_variant, ke_variant) in [
            (
                TrustMode::PlatformWithFallback,
                KeTrustMode::PlatformWithFallback,
            ),
            (TrustMode::PlatformOnly, KeTrustMode::PlatformOnly),
            (TrustMode::BundledOnly, KeTrustMode::BundledOnly),
            (
                TrustMode::Custom(b"foo".to_vec()),
                KeTrustMode::Custom(crate::nts::ke::CustomRootsBytes::new(b"foo".to_vec())),
            ),
        ] {
            let mapped: KeTrustMode = public_variant.clone().into();
            assert_eq!(mapped, ke_variant, "{public_variant:?} did not map");
        }
    }

    /// `nts_trust_status()` reads the process-global `TRUST_STATE`
    /// snapshot and converts the internal types onto the public DTO.
    /// Tests cannot mutate the singleton without interfering with
    /// every other test in the suite, so this test asserts only the
    /// shape contract — that the call returns a well-formed
    /// `NtsTrustStatus` whose fields agree with the singleton snapshot
    /// taken at the same moment. The variant-by-variant conversion is
    /// covered separately by `trust_backend_round_trips_through_internal`
    /// against fresh `ProcessTrustState` instances.
    #[test]
    fn nts_trust_status_reads_singleton_and_converts_shape() {
        let status = nts_trust_status();
        let snap = crate::nts::trust_state::TRUST_STATE.snapshot();
        // `default_client_backend` may be `None` if no singleton
        // handshake has run in this process yet; the contract is
        // that *if* the snapshot says `Some`, the public DTO carries
        // the matching `TrustBackend` variant.
        match (snap.default_backend, status.default_client_backend) {
            (None, None) => {}
            (Some(internal), Some(public)) => {
                let mapped: TrustBackend = internal.into();
                assert_eq!(public, mapped);
            }
            other => panic!(
                "default_backend Option-shape mismatch between snapshot \
             and DTO: {other:?}"
            ),
        }
        // The DTO republishes each `u64` counter as `i64` so FRB binds it
        // as a plain Dart `int`; compare through the same projection.
        assert_eq!(
            status.default_backend_platform_count,
            counter_to_i64(snap.default_backend_platform_count),
        );
        assert_eq!(
            status.default_backend_hybrid_count,
            counter_to_i64(snap.default_backend_hybrid_count),
        );
        assert_eq!(
            status.default_backend_webpki_count,
            counter_to_i64(snap.default_backend_webpki_count),
        );
        assert_eq!(
            status.default_backend_custom_count,
            counter_to_i64(snap.default_backend_custom_count),
        );
        assert_eq!(
            status.android_platform_init_succeeded,
            snap.android_platform_init_succeeded,
        );
        assert_eq!(
            status.android_hybrid_fallback_count,
            counter_to_i64(snap.android_hybrid_fallback_count),
        );
    }

    /// `counter_to_i64` projects the `AtomicU64`-backed cumulative counters
    /// onto the `i64` the bridge-facing structs publish. The projection is
    /// range-narrowing, so the contract is that it saturates at `i64::MAX`
    /// rather than wrapping to a negative value — a wrap would break the
    /// per-counter monotonicity the snapshots promise, which is the one
    /// property dashboards consume.
    #[test]
    fn counter_to_i64_saturates_instead_of_wrapping() {
        assert_eq!(counter_to_i64(0), 0);
        assert_eq!(counter_to_i64(42), 42);
        // Largest value representable without clamping.
        assert_eq!(counter_to_i64(i64::MAX as u64), i64::MAX);
        // One past it, and the extreme: both clamp rather than going
        // negative, which is what a plain `as` cast would have produced.
        assert_eq!(counter_to_i64(i64::MAX as u64 + 1), i64::MAX);
        assert_eq!(counter_to_i64(u64::MAX), i64::MAX);
    }

    /// `nts_query_inner` (the backend for `nts_query` / `NtsClient::query`)
    /// increments `default_backend_custom_count` when the resolved trust
    /// backend is `Custom` and `is_default_client` is true.
    ///
    /// Exercises the integration between the cache-layer result and the
    /// process-global telemetry counters. Pre-installs a session with
    /// `TrustBackend::Custom` so the `checkout` phase returns a cache hit,
    /// bypassing the network-leg `establish_session` while still
    /// triggering the counter bump.
    ///
    /// Pins acceptance criterion for issue nts-7kv.
    #[test]
    fn nts_query_inner_increments_custom_counter_for_default_client() {
        // Stamped state (`Session::atime`) is kept across calls: hold the
        // test-sync share so no concurrent test advances the generation
        // underneath it and retires the cached session as foreign.
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = SessionTable::new();
        let host = "custom-counter-bump.invalid";
        let spec = spec_4460(host.to_owned());

        // Pre-install a session with one cookie so the checkout phase
        // returns a cache hit and bypasses establish_session (no network).
        let mut session = make_test_session_with_cookies(host, 4460, next_session_generation(), 1);
        session.meta.trust_backend = TrustBackend::Custom;
        table.install(&spec, session);

        let initial = nts_trust_status();

        // Call nts_query_inner as if it were the default client.
        // `trust_mode` (BundledOnly) is ignored because it's a cache hit.
        // `is_default_client = true` triggers the `record_default_backend` call.
        //
        // The call will fail on the NTP UDP leg (ntp_query) since the host
        // is non-resolvable, but the counter bump happens immediately after
        // `checkout` returns `Ok(ctx)`, before the NTP attempt. A 1 ms
        // timeout keeps the test fast without affecting correctness.
        let _ = super::nts_query_inner(
            &table,
            spec,
            1,
            1,
            HandshakePolicy::standard(KeTrustMode::BundledOnly),
            true,
            None,
        );

        let final_status = nts_trust_status();
        assert!(
            final_status.default_backend_custom_count > initial.default_backend_custom_count,
            "default_backend_custom_count must increment; initial {}, final {}",
            initial.default_backend_custom_count,
            final_status.default_backend_custom_count
        );
        // We intentionally do not assert on `default_client_backend` here
        // because that pointer is shared global state and may have been
        // overwritten by a concurrent test (e.g. a live cloudflare probe
        // resolving to `Platform`) between the `record_default_backend`
        // call and this snapshot. The cumulative partitioned counters
        // are the stable signal.

        // Verify that is_default_client = false DOES NOT increment.
        let host2 = "custom-counter-no-bump.invalid";
        let spec2 = spec_4460(host2.to_owned());
        let mut session2 =
            make_test_session_with_cookies(host2, 4460, next_session_generation(), 1);
        session2.meta.trust_backend = TrustBackend::Custom;
        table.install(&spec2, session2);

        let before_custom_client = nts_trust_status();
        let _ = super::nts_query_inner(
            &table,
            spec2,
            1,
            1,
            HandshakePolicy::standard(KeTrustMode::BundledOnly),
            false,
            None,
        );
        let after_custom_client = nts_trust_status();
        assert_eq!(
            after_custom_client.default_backend_custom_count,
            before_custom_client.default_backend_custom_count,
            "custom-client handshake must not touch the default counter"
        );
    }

    /// `NtsClient::with_trust_mode` plumbs the requested mode onto the
    /// constructed handle and the `trust_mode()` accessor reads it
    /// back. `NtsClient::new` is the documented equivalent of
    /// `with_trust_mode(PlatformWithFallback)`. Both invariants are
    /// what the Dart-side wrapper relies on to round-trip the
    /// caller's policy through the FRB boundary.
    #[test]
    fn nts_client_trust_mode_round_trips_construction_choice() {
        for (client, expected) in [
            (NtsClient::new(), TrustMode::PlatformWithFallback),
            (
                NtsClient::with_trust_mode(TrustMode::PlatformWithFallback),
                TrustMode::PlatformWithFallback,
            ),
            (
                NtsClient::with_trust_mode(TrustMode::PlatformOnly),
                TrustMode::PlatformOnly,
            ),
            (
                NtsClient::with_trust_mode(TrustMode::BundledOnly),
                TrustMode::BundledOnly,
            ),
        ] {
            assert_eq!(client.trust_mode(), expected);
            assert!(!client.is_default);
        }
    }

    #[test]
    fn nts_client_crypto_policy_round_trips_construction_choice() {
        assert_eq!(NtsClient::new().crypto_policy(), CryptoPolicy::Standard);
        assert_eq!(
            NtsClient::with_trust_mode(TrustMode::BundledOnly).crypto_policy(),
            CryptoPolicy::Standard,
        );

        let strict =
            NtsClient::with_policy(TrustMode::PlatformOnly, CryptoPolicy::StrictPostQuantum);
        assert_eq!(strict.trust_mode(), TrustMode::PlatformOnly);
        assert_eq!(strict.crypto_policy(), CryptoPolicy::StrictPostQuantum);

        let custom_bytes =
            b"-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n".to_vec();
        let custom_strict = NtsClient::with_policy(
            TrustMode::Custom(custom_bytes.clone()),
            CryptoPolicy::StrictPostQuantum,
        );
        assert_eq!(custom_strict.trust_mode(), TrustMode::Custom(custom_bytes));
        assert_eq!(
            custom_strict.crypto_policy(),
            CryptoPolicy::StrictPostQuantum
        );
    }

    #[test]
    fn nts_client_strict_pq_warm_cookies_succeeds_with_pq_256bit_peer() {
        use crate::nts::aead::KEY_LEN_SIV_512;
        use crate::nts::ke::tests::loopback_preferred_aeads::{
            spawn_ke_server_with_config, test_ca_der, test_leaf_der, test_leaf_key_der,
            TestKeServerConfig, TEST_VERIFY_TIME_MS,
        };
        use crate::nts::ke::{KeCryptoPolicy, STRICT_256BIT_AEAD_IDS};
        use crate::nts::records::aead::AES_SIV_CMAC_512;

        // Public `NtsClient::with_policy` → `warm_cookies` succeeds when the peer
        // negotiates ML-KEM + 256-bit TLS 1.3 + 256-bit NTS AEAD and verifies the
        // wire KE request offered only `STRICT_256BIT_AEAD_IDS`.
        let (warm_port, warm_server) = spawn_ke_server_with_config(TestKeServerConfig {
            provider: KeCryptoPolicy::Standard.crypto_provider(),
            leaf_der_bytes: test_leaf_der(),
            leaf_key_bytes: test_leaf_key_der(),
            expected_offered_aeads: STRICT_256BIT_AEAD_IDS,
            selected_aead_id: AES_SIV_CMAC_512,
            expected_key_len: KEY_LEN_SIV_512,
            server_cookie: vec![0xD1u8; 64],
            ntp_port: None,
        });
        let warm_client = NtsClient::with_policy(
            TrustMode::Custom(test_ca_der()),
            CryptoPolicy::StrictPostQuantum,
        );
        let outcome = warm_client
            .warm_cookies(
                test_spec("127.0.0.1", warm_port),
                5_000,
                64,
                Some(VerificationTime::Exact(TEST_VERIFY_TIME_MS)),
            )
            .expect(
                "StrictPostQuantum NtsClient::warm_cookies must succeed with PQ + 256-bit peer",
            );
        let warm_server_res = warm_server.join().expect("warm KE server thread");
        assert_eq!(outcome.fresh_cookies, 1);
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
            warm_server_res.tls_key_exchange_group,
        );
    }

    #[test]
    fn nts_client_strict_pq_empty_cache_query_succeeds_with_pq_256bit_peer() {
        use crate::nts::aead::KEY_LEN_SIV_512;
        use crate::nts::ke::tests::loopback_preferred_aeads::{
            spawn_ke_server_with_config, test_ca_der, test_leaf_der, test_leaf_key_der,
            TestKeServerConfig, TEST_VERIFY_TIME_MS,
        };
        use crate::nts::ke::{KeCryptoPolicy, STRICT_256BIT_AEAD_IDS};
        use crate::nts::records::aead::AES_SIV_CMAC_512;

        // Public `NtsClient::with_policy` → empty-cache `query` runs a fresh
        // strict KE handshake and completes the authenticated AEAD-NTPv4 exchange.
        let udp = UdpSocket::bind("127.0.0.1:0").expect("bind loopback UDP");
        udp.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set UDP read timeout");
        let udp_port = udp.local_addr().expect("UDP local addr").port();
        let cookies = [[0xD2; 64], [0xD3; 64]];
        let (query_port, ke_server) = spawn_ke_server_with_config(TestKeServerConfig {
            provider: KeCryptoPolicy::Standard.crypto_provider(),
            leaf_der_bytes: test_leaf_der(),
            leaf_key_bytes: test_leaf_key_der(),
            expected_offered_aeads: STRICT_256BIT_AEAD_IDS,
            selected_aead_id: AES_SIV_CMAC_512,
            expected_key_len: KEY_LEN_SIV_512,
            server_cookie: cookies[0].to_vec(),
            ntp_port: Some(udp_port),
        });

        let ntp_server = std::thread::spawn(move || {
            let ke = ke_server.join().expect("query KE server thread");
            serve_loopback_ntp(&udp, &ke, &cookies);
            ke
        });

        let query_client = NtsClient::with_policy(
            TrustMode::Custom(test_ca_der()),
            CryptoPolicy::StrictPostQuantum,
        );
        let sample = query_client
            .query(
                test_spec("127.0.0.1", query_port),
                5_000,
                64,
                Some(VerificationTime::Exact(TEST_VERIFY_TIME_MS)),
            )
            .expect("StrictPostQuantum NtsClient::query must succeed with PQ + 256-bit peer");
        let query_server_res = ntp_server.join().expect("NTP server thread");

        assert_eq!(sample.aead_id, AES_SIV_CMAC_512);
        assert_eq!(sample.fresh_cookies, 1);
        assert_eq!(
            sample.tls_key_exchange_group,
            Some(u16::from(rustls::NamedGroup::X25519MLKEM768)),
        );
        assert_eq!(
            sample.tls_cipher_suite,
            Some(u16::from(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)),
        );
        assert_eq!(
            sample.tls_key_exchange_group,
            query_server_res.tls_key_exchange_group,
        );
    }

    fn assert_strict_pq_tls_rejection(err: &NtsError) {
        assert!(
            matches!(
                err,
                NtsError::KeProtocol {
                    message,
                    trust_backend: Some(TrustBackend::Custom),
                    cert_reason: None,
                } if message.contains("support the strict post-quantum policy")
            ),
            "expected NtsError::KeProtocol on strict PQ TLS rejection, got {err:?}",
        );
    }

    fn assert_strict_pq_rejects_warm_and_query<T>(
        label: &str,
        mut spawn_server: impl FnMut() -> (u16, std::thread::JoinHandle<T>),
        expect_server_ok: bool,
        assert_err: impl Fn(&NtsError),
    ) {
        use crate::nts::ke::tests::loopback_preferred_aeads::{test_ca_der, TEST_VERIFY_TIME_MS};
        for is_warm in [true, false] {
            let (port, server) = spawn_server();
            let client = NtsClient::with_policy(
                TrustMode::Custom(test_ca_der()),
                CryptoPolicy::StrictPostQuantum,
            );
            let spec = test_spec("127.0.0.1", port);
            let vt = Some(VerificationTime::Exact(TEST_VERIFY_TIME_MS));
            let err = if is_warm {
                client
                    .warm_cookies(spec, 5_000, 64, vt)
                    .err()
                    .unwrap_or_else(|| panic!("StrictPostQuantum warm_cookies must reject {label}"))
            } else {
                client
                    .query(spec, 5_000, 64, vt)
                    .err()
                    .unwrap_or_else(|| panic!("StrictPostQuantum query must reject {label}"))
            };
            assert_err(&err);
            let joined = server.join();
            if expect_server_ok {
                joined.unwrap_or_else(|_| panic!("{label} server panicked (is_warm={is_warm})"));
            }
        }
    }

    #[test]
    fn nts_client_strict_pq_warm_cookies_and_query_reject_classical_only_peer() {
        use crate::nts::aead::KEY_LEN_SIV_512;
        use crate::nts::ke::tests::loopback_preferred_aeads::{
            spawn_ke_server_with_config, spawn_rejecting_tls_server, test_ca_der, test_leaf_der,
            test_leaf_key_der, TestKeServerConfig, TEST_VERIFY_TIME_MS,
        };
        use crate::nts::ke::OFFERED_AEAD_IDS;
        use crate::nts::records::aead::AES_SIV_CMAC_512;

        let classical_provider = || {
            let mut p = rustls::crypto::aws_lc_rs::default_provider();
            p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
            Arc::new(p)
        };

        assert_strict_pq_rejects_warm_and_query(
            "classical-only server",
            || spawn_rejecting_tls_server(classical_provider()),
            true,
            assert_strict_pq_tls_rejection,
        );

        // Control: `CryptoPolicy::Standard` accepts the same classical-only server.
        let (std_port, std_server) = spawn_ke_server_with_config(TestKeServerConfig {
            provider: classical_provider(),
            leaf_der_bytes: test_leaf_der(),
            leaf_key_bytes: test_leaf_key_der(),
            expected_offered_aeads: OFFERED_AEAD_IDS,
            selected_aead_id: AES_SIV_CMAC_512,
            expected_key_len: KEY_LEN_SIV_512,
            server_cookie: vec![0xD4u8; 64],
            ntp_port: None,
        });
        let standard_client =
            NtsClient::with_policy(TrustMode::Custom(test_ca_der()), CryptoPolicy::Standard);
        let outcome = standard_client
            .warm_cookies(
                test_spec("127.0.0.1", std_port),
                5_000,
                64,
                Some(VerificationTime::Exact(TEST_VERIFY_TIME_MS)),
            )
            .expect("Standard policy must accept classical-only X25519 server");
        std_server.join().expect("standard control server");
        assert_eq!(
            outcome.tls_key_exchange_group,
            Some(u16::from(rustls::NamedGroup::X25519)),
        );
    }

    #[test]
    fn nts_client_strict_pq_warm_cookies_and_query_reject_aes128_only_tls_peer() {
        use crate::nts::ke::tests::loopback_preferred_aeads::spawn_rejecting_tls_server;

        let aes128_provider = || {
            let mut p = rustls::crypto::aws_lc_rs::default_provider();
            p.cipher_suites =
                vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
            Arc::new(p)
        };

        assert_strict_pq_rejects_warm_and_query(
            "AES-128-only TLS server",
            || spawn_rejecting_tls_server(aes128_provider()),
            true,
            assert_strict_pq_tls_rejection,
        );
    }

    #[test]
    fn nts_client_strict_pq_warm_cookies_and_query_reject_128bit_aead_only_peer() {
        use crate::nts::ke::tests::loopback_preferred_aeads::{
            spawn_ke_server_with_config, test_leaf_der, test_leaf_key_der, TestKeServerConfig,
        };
        use crate::nts::ke::{KeCryptoPolicy, STRICT_256BIT_AEAD_IDS};
        use crate::nts::records::aead::AES_SIV_CMAC_256;

        let spawn_128bit_aead_server = || {
            spawn_ke_server_with_config(TestKeServerConfig {
                provider: KeCryptoPolicy::Standard.crypto_provider(),
                leaf_der_bytes: test_leaf_der(),
                leaf_key_bytes: test_leaf_key_der(),
                expected_offered_aeads: STRICT_256BIT_AEAD_IDS,
                selected_aead_id: AES_SIV_CMAC_256,
                expected_key_len: 32,
                server_cookie: vec![0xD5u8; 64],
                ntp_port: None,
            })
        };

        assert_strict_pq_rejects_warm_and_query(
            "128-bit AEAD selection",
            spawn_128bit_aead_server,
            false,
            |err| {
                assert!(
                    matches!(err, NtsError::KeProtocol { .. }),
                    "expected NtsError::KeProtocol on 128-bit AEAD rejection, got {err:?}",
                );
            },
        );
    }

    /// `TrustMode::Custom(bytes)` round-trips byte-for-byte through
    /// `NtsClient`. The companion test above covers the three
    /// payload-less variants; this one closes the residual gap on
    /// the `Custom` arm, where the construction path materialises
    /// `Vec<u8>` → `Box<[u8]>` → `Arc<[u8]>` (in
    /// `From<TrustMode> for KeTrustMode`) and the `trust_mode()`
    /// getter materialises it back via `Arc<[u8]>` → `Vec<u8>` (in
    /// `From<KeTrustMode> for TrustMode`). A truncation, length
    /// confusion, or byte-swap on either leg would silently corrupt
    /// the caller's PEM/DER bundle and surface only as a downstream
    /// TLS-verification failure with no attribution back to the
    /// FRB boundary.
    ///
    /// Covers three payload shapes:
    ///
    /// 1. **Distinctive small pattern** — every byte is distinct so a
    ///    pairwise swap or off-by-one slice would fail the equality
    ///    rather than masquerading as a length match.
    /// 2. **Empty payload** — exercises the `Vec::into_boxed_slice`
    ///    on a zero-capacity vector and the `Arc::from(Box<[u8]>)`
    ///    on a zero-length slice; both are corner cases that an
    ///    `unwrap_or_default` slip on the conversion arm would
    ///    happily turn into a non-empty bundle.
    /// 3. **Realistic-sized payload** — 4 KiB filled with a
    ///    structured pseudo-random pattern, comparable in size to a
    ///    real PEM bundle containing a handful of root certificates.
    ///    Catches any length-prefix truncation or buffer-reuse bug
    ///    that would only manifest above small-allocation thresholds.
    ///
    /// Round-trip closes the gap identified during the review of
    /// PR #115 (issue nts-iao).
    #[test]
    fn nts_client_trust_mode_round_trips_custom_payload_byte_for_byte() {
        let distinctive: Vec<u8> = (0u8..=255u8).collect();
        let empty: Vec<u8> = Vec::new();
        let realistic: Vec<u8> = (0..4096).map(|i| ((i * 31) ^ 0x5A) as u8).collect();

        for original in [distinctive, empty, realistic] {
            let client = NtsClient::with_trust_mode(TrustMode::Custom(original.clone()));
            match client.trust_mode() {
                TrustMode::Custom(recovered) => {
                    assert_eq!(
                        recovered.len(),
                        original.len(),
                        "Custom payload length changed across round-trip: \
                     original {} bytes, recovered {} bytes",
                        original.len(),
                        recovered.len(),
                    );
                    assert_eq!(
                        recovered,
                        original,
                        "Custom payload bytes diverged across round-trip; \
                     first difference at byte {:?}",
                        recovered
                            .iter()
                            .zip(original.iter())
                            .position(|(a, b)| a != b),
                    );
                }
                other => panic!("expected TrustMode::Custom across round-trip, got {other:?}"),
            }
        }
    }

    #[test]
    fn ke_error_tls_cert_rejection_maps_every_reason_and_non_cert_is_none() {
        use rustls::pki_types::{ServerName, UnixTime};
        use rustls::{AlertDescription, CertificateError, Error as TlsError};

        let cases = [
            (
                "expired",
                TlsError::InvalidCertificate(CertificateError::Expired),
                Some(CertificateRejectionReason::Expired),
            ),
            (
                "expired_context",
                TlsError::InvalidCertificate(CertificateError::ExpiredContext {
                    time: UnixTime::since_unix_epoch(Duration::from_secs(20)),
                    not_after: UnixTime::since_unix_epoch(Duration::from_secs(10)),
                }),
                Some(CertificateRejectionReason::Expired),
            ),
            (
                "not_yet_valid",
                TlsError::InvalidCertificate(CertificateError::NotValidYet),
                Some(CertificateRejectionReason::NotYetValid),
            ),
            (
                "not_yet_valid_context",
                TlsError::InvalidCertificate(CertificateError::NotValidYetContext {
                    time: UnixTime::since_unix_epoch(Duration::from_secs(5)),
                    not_before: UnixTime::since_unix_epoch(Duration::from_secs(10)),
                }),
                Some(CertificateRejectionReason::NotYetValid),
            ),
            (
                "unknown_issuer",
                TlsError::InvalidCertificate(CertificateError::UnknownIssuer),
                Some(CertificateRejectionReason::UnknownIssuer),
            ),
            (
                "not_valid_for_name",
                TlsError::InvalidCertificate(CertificateError::NotValidForName),
                Some(CertificateRejectionReason::NameMismatch),
            ),
            (
                "not_valid_for_name_context",
                TlsError::InvalidCertificate(CertificateError::NotValidForNameContext {
                    expected: ServerName::try_from("example.com").expect("valid server name"),
                    presented: vec!["other.example".into()],
                }),
                Some(CertificateRejectionReason::NameMismatch),
            ),
            (
                "revoked",
                TlsError::InvalidCertificate(CertificateError::Revoked),
                Some(CertificateRejectionReason::Revoked),
            ),
            (
                "bad_encoding",
                TlsError::InvalidCertificate(CertificateError::BadEncoding),
                Some(CertificateRejectionReason::Other),
            ),
            (
                "handshake_failure",
                TlsError::AlertReceived(AlertDescription::HandshakeFailure),
                None,
            ),
            (
                "failed_to_get_current_time",
                TlsError::FailedToGetCurrentTime,
                None,
            ),
        ];

        for (label, tls_err, expected) in cases {
            match NtsError::from(KeError::Tls(tls_err)) {
                NtsError::KeProtocol { cert_reason, .. } => {
                    assert_eq!(cert_reason, expected, "{label}");
                }
                _ => panic!("{label}: expected KeProtocol"),
            }
        }

        for (label, err) in [
            (
                "unsupported_aead",
                NtsError::from(KeError::UnsupportedAead(99)),
            ),
            ("missing_aead", NtsError::from(KeError::MissingAead)),
            (
                "unsupported_aead_ntp",
                NtsError::from(NtpError::Aead(AeadError::UnsupportedAlgorithm(99))),
            ),
        ] {
            match err {
                NtsError::KeProtocol { cert_reason, .. } => {
                    assert_eq!(cert_reason, None, "{label}");
                }
                _ => panic!("{label}: expected KeProtocol"),
            }
        }
    }

    #[test]
    fn nts_client_loopback_cert_rejections_surface_typed_cert_reason() {
        use crate::nts::ke::tests::loopback_preferred_aeads::{
            spawn_reject_ke_server, test_ca_der, test_mldsa44_ca_der, TEST_VERIFY_TIME_MS,
        };

        let cases = [
            (
                "expired",
                "127.0.0.1",
                test_ca_der(),
                2_000_000_000_000,
                CertificateRejectionReason::Expired,
            ),
            (
                "not_yet_valid",
                "127.0.0.1",
                test_ca_der(),
                1_009_843_200_000,
                CertificateRejectionReason::NotYetValid,
            ),
            (
                "unknown_issuer",
                "127.0.0.1",
                test_mldsa44_ca_der(),
                TEST_VERIFY_TIME_MS,
                CertificateRejectionReason::UnknownIssuer,
            ),
            (
                "name_mismatch",
                "localhost",
                test_ca_der(),
                TEST_VERIFY_TIME_MS,
                CertificateRejectionReason::NameMismatch,
            ),
        ];

        for (label, host, ca_der, verify_ms, expected) in cases {
            let (port, server) = spawn_reject_ke_server();
            let client = NtsClient::with_trust_mode(TrustMode::Custom(ca_der));
            let err = client
                .warm_cookies(
                    test_spec(host, port),
                    5_000,
                    64,
                    Some(VerificationTime::Exact(verify_ms)),
                )
                .err()
                .unwrap_or_else(|| panic!("{label}: expected certificate rejection"));
            match err {
                NtsError::KeProtocol {
                    trust_backend,
                    cert_reason,
                    ..
                } => {
                    assert_eq!(trust_backend, Some(TrustBackend::Custom), "{label}");
                    assert_eq!(cert_reason, Some(expected), "{label}");
                }
                other => panic!("{label}: expected KeProtocol, got {other:?}"),
            }
            server
                .join()
                .unwrap_or_else(|_| panic!("{label}: loopback server panicked"));
        }
    }
}

mod request_entropy_and_zeroize {
    use super::*;

    /// Pins the RFC 8915 §5.3 / §5.7 unpredictability property at the
    /// *production* UID-generation site by driving the same module-
    /// scope helper [`super::fresh_request_uid_and_nonce`] that
    /// `nts_query_inner` uses to mint per-request UIDs and nonces.
    ///
    /// Anchoring the assertion to the helper (rather than calling
    /// `getrandom::fill` directly here in the test) means a
    /// regression where `nts_query_inner` stops calling the helper —
    /// or where the helper itself is rewritten to reuse a cached
    /// UID, swap in constant bytes during a debugging session, or
    /// pull from a broken RNG — would actually be caught by this
    /// test. A test that reimplemented the `getrandom`-then-pack-
    /// into-`ClientRequest` flow inline would *not* catch any of
    /// those shapes, because the production code path would have
    /// drifted out from under the test.
    ///
    /// To keep the production code path honest end-to-end the test
    /// also serialises each UID into a `ClientRequest` and runs it
    /// through `build_client_request`, then parses the resulting
    /// wire bytes back to recover the on-wire UID extension and
    /// asserts uniqueness on those bodies. Catches a hypothetical
    /// regression where the helper returns distinct UIDs but
    /// `build_client_request` pins them to a constant on the wire
    /// (today the production wire encoding is a verbatim copy of
    /// `req.unique_id`, but the test holds independently of that).
    ///
    /// Why this lives in `api::nts::tests` rather than
    /// `nts::ntp::tests`: `nts::ntp` is intentionally
    /// `getrandom`/`rand`-free (the module-level rustdoc says "all
    /// randomness is supplied by the caller"); the production UID-
    /// generation call site is in `nts_query_inner` here in
    /// `api::nts`, and so is the helper that funnels its randomness.
    ///
    /// 100 iterations catches the gross-brokenness shape; the
    /// birthday bound at 256 bits of UID entropy makes a real-RNG
    /// collision astronomically unlikely, so this test does not
    /// flake on healthy `getrandom`.
    #[test]
    fn consecutive_request_uids_from_helper_are_distinct() {
        use crate::nts::ntp::{
            build_client_request, ext_type, parse_extensions, ClientRequest, HEADER_LEN,
        };
        use std::collections::HashSet;

        let c2s_key = AeadKey::from_keying_material(aead_ids::AES_SIV_CMAC_256, &[0x11u8; 32])
            .expect("c2s key constructs from canonical SIV-CMAC-256 material");
        let nonce_len = c2s_key.nonce_len();
        let cookie = vec![0x55u8; 64];

        let mut seen = HashSet::with_capacity(100);
        for iteration in 0..100 {
            // Production helper: same call site as `nts_query_inner`.
            let (uid, nonce) = super::fresh_request_uid_and_nonce(nonce_len)
                .unwrap_or_else(|e| panic!("iteration {iteration}: helper failed: {e:?}"));

            let req = ClientRequest {
                unique_id: uid.to_vec(),
                cookie: zeroize::Zeroizing::new(cookie.clone()),
                placeholder_count: 0,
                nonce,
                transmit_timestamp: 0,
            };
            let packet = build_client_request(&req, &c2s_key)
                .unwrap_or_else(|e| panic!("iteration {iteration}: build_client_request: {e:?}"));
            let extensions = parse_extensions(&packet[HEADER_LEN..])
                .unwrap_or_else(|e| panic!("iteration {iteration}: parse_extensions: {e:?}"));
            let on_wire_uid = extensions
                .iter()
                .find(|ext| ext.field_type == ext_type::UNIQUE_IDENTIFIER)
                .unwrap_or_else(|| panic!("iteration {iteration}: UID extension missing on wire"))
                .body
                .clone();
            assert_eq!(
                on_wire_uid.len(),
                UID_LEN,
                "iteration {iteration}: on-wire UID length is not {UID_LEN}",
            );
            assert!(
            seen.insert(on_wire_uid.clone()),
            "iteration {iteration}: UID collision against earlier iteration ({on_wire_uid:02x?})",
        );
        }
        assert_eq!(
            seen.len(),
            100,
            "expected 100 distinct UIDs, got {}",
            seen.len()
        );
    }

    /// Companion to [`consecutive_request_uids_from_helper_are_distinct`]
    /// for the Authenticator nonce. RFC 8915 §5.6 builds its replay and
    /// forgery protection on the AEAD seal, which in turn requires every
    /// nonce to be unique per request under a given C2S key — a reused
    /// nonce voids the SIV authentication guarantee. The codec layer
    /// ([`build_client_request`]) only rejects the empty nonce; the
    /// per-request-uniqueness obligation lives with the caller, so this
    /// test pins it at the production funnel.
    ///
    /// Like its UID sibling it drives the same module-scope helper
    /// [`super::fresh_request_uid_and_nonce`] that `nts_query_inner` uses,
    /// then serialises each nonce into a `ClientRequest`, runs it through
    /// `build_client_request`, and recovers the *on-wire* nonce from the
    /// Authenticator extension body — so a regression that returned
    /// distinct helper nonces but pinned the wire nonce to a constant would
    /// still be caught.
    ///
    /// 100 iterations catches the gross-brokenness shape; at
    /// `RECOMMENDED_NONCE_LEN` (128 bits of nonce entropy) the birthday
    /// bound makes a real-RNG collision astronomically unlikely, so this
    /// test does not flake on healthy `getrandom`.
    #[test]
    fn consecutive_request_nonces_from_helper_are_distinct() {
        use crate::nts::ntp::{
            build_client_request, ext_type, parse_authenticator_body, parse_extensions,
            ClientRequest, HEADER_LEN,
        };
        use std::collections::HashSet;

        let c2s_key = AeadKey::from_keying_material(aead_ids::AES_SIV_CMAC_256, &[0x11u8; 32])
            .expect("c2s key constructs from canonical SIV-CMAC-256 material");
        let nonce_len = c2s_key.nonce_len();
        let cookie = vec![0x55u8; 64];

        let mut seen = HashSet::with_capacity(100);
        for iteration in 0..100 {
            // Production helper: same call site as `nts_query_inner`.
            let (uid, nonce) = super::fresh_request_uid_and_nonce(nonce_len)
                .unwrap_or_else(|e| panic!("iteration {iteration}: helper failed: {e:?}"));

            let req = ClientRequest {
                unique_id: uid.to_vec(),
                cookie: zeroize::Zeroizing::new(cookie.clone()),
                placeholder_count: 0,
                nonce,
                transmit_timestamp: 0,
            };
            let packet = build_client_request(&req, &c2s_key)
                .unwrap_or_else(|e| panic!("iteration {iteration}: build_client_request: {e:?}"));
            let extensions = parse_extensions(&packet[HEADER_LEN..])
                .unwrap_or_else(|e| panic!("iteration {iteration}: parse_extensions: {e:?}"));
            let auth_body = extensions
                .iter()
                .find(|ext| ext.field_type == ext_type::NTS_AUTHENTICATOR)
                .unwrap_or_else(|| {
                    panic!("iteration {iteration}: Authenticator extension missing on wire")
                })
                .body
                .clone();
            let on_wire_nonce = parse_authenticator_body(&auth_body)
                .unwrap_or_else(|e| {
                    panic!("iteration {iteration}: parse_authenticator_body: {e:?}")
                })
                .nonce
                .to_vec();
            assert_eq!(
                on_wire_nonce.len(),
                nonce_len,
                "iteration {iteration}: on-wire nonce length is not {nonce_len}",
            );
            assert!(
            seen.insert(on_wire_nonce.clone()),
            "iteration {iteration}: nonce collision against earlier iteration ({on_wire_nonce:02x?})",
        );
        }
        assert_eq!(
            seen.len(),
            100,
            "expected 100 distinct nonces, got {}",
            seen.len()
        );
    }

    /// Compile-time pin that the cookie field on [`super::QueryContext`]
    /// is wrapped in [`zeroize::Zeroizing`]. The wrapper's `Drop` impl
    /// wipes the underlying `Vec<u8>` allocation when the context is
    /// dropped, so a spent cookie does not linger in freed heap pages
    /// between the `CookieJar` boundary and the moment
    /// [`crate::nts::ntp::build_client_request`] consumes it. Mirrors
    /// the analogous pin on [`crate::nts::ke::KeOutcome::c2s_key`] in
    /// `ke/tests.rs`. The function-signature trick
    /// (`assert_zeroizing_vec` accepts only `&Zeroizing<Vec<u8>>`)
    /// makes the test fail at compile time if the field is reverted to
    /// a bare `Vec<u8>`.
    #[test]
    fn query_context_cookie_is_zeroizing_wrapped() {
        use crate::nts::aead::AeadKey;
        use crate::nts::records::aead::AES_SIV_CMAC_256;
        use zeroize::Zeroizing;

        let ctx = super::QueryContext {
            session_generation: 0,
            cookie: Zeroizing::new(vec![0u8; 1]),
            c2s_key: AeadKey::from_keying_material(AES_SIV_CMAC_256, &[0u8; 32]).unwrap(),
            s2c_key: AeadKey::from_keying_material(AES_SIV_CMAC_256, &[0u8; 32]).unwrap(),
            ntpv4_host: String::new(),
            ntpv4_port: 0,
            ntp_address: super::NtpAddress::Lookup {
                ke_peer: None,
                from_server_record: false,
            },
            aead_id: AES_SIV_CMAC_256,
            meta: HandshakeMeta {
                trust_backend: super::TrustBackend::Platform,
                ke_warnings: Vec::new(),
                tls_key_exchange_group: None,
                tls_cipher_suite: None,
            },
        };
        crate::nts::test_helpers::assert_zeroizing_vec(&ctx.cookie);
    }
}

/// Regression tests for the [`super::lock_recover`] poisoning-
/// recovery helper. Every `.lock().expect(…)` site in the
/// `api::nts` module has been swept to `lock_recover(&...)` so a
/// panic on any thread holding any of the module's mutexes does
/// not turn into a permanent crash-on-use mode for the client
/// across the FRB boundary. See the helper's rustdoc for the
/// safety argument.
mod lock_recover {
    use super::super::lock_recover;
    use std::panic;
    use std::sync::{Arc, Mutex};
    use std::thread;

    /// Poisons a `Mutex` by panicking from a thread that holds the
    /// lock, then asserts the recovery helper succeeds where a
    /// plain `Mutex::lock` would propagate the `PoisonError`. The
    /// `catch_unwind`-style join is the canonical idiom for
    /// observing a poisoned mutex from a test harness without
    /// taking the harness down.
    #[test]
    fn lock_recover_returns_inner_guard_after_poisoning() {
        let m = Arc::new(Mutex::new(42u32));
        let m2 = Arc::clone(&m);

        // A no-op hook avoids stderr noise when the worker thread
        // panics during this test; restored on drop so neighbouring
        // tests are unaffected.
        let prev_hook = panic::take_hook();
        panic::set_hook(Box::new(|_| {}));
        let join_result = thread::spawn(move || {
            let _g = m2.lock().expect("first lock must succeed");
            panic!("deliberate panic to poison the mutex");
        })
        .join();
        panic::set_hook(prev_hook);

        // The worker thread panicked: the join returns `Err` and
        // the mutex is now poisoned.
        assert!(join_result.is_err(), "worker thread should have panicked");
        assert!(
            m.lock().is_err(),
            "Mutex must be poisoned after the worker thread panicked under the lock",
        );

        // `lock_recover` extracts the inner guard regardless of
        // the poison flag and returns the value the worker thread
        // had written before it panicked (`42`, the initial
        // value, since the worker did not mutate it).
        assert_eq!(
            *lock_recover(&m),
            42,
            "lock_recover must return the inner guard even though the mutex is poisoned",
        );
    }

    /// Mutations through `lock_recover` are visible to subsequent
    /// `lock_recover` calls, demonstrating the guard returned by
    /// the recovery path is the genuine `MutexGuard` (not a
    /// throwaway). A subsequent plain `lock()` would still report
    /// the poison flag — recovery clears the inability-to-lock
    /// failure mode, not the poison bit itself; the `is_err`
    /// assertion below pins that semantic.
    #[test]
    fn lock_recover_guard_is_writable_after_poisoning() {
        let m = Arc::new(Mutex::new(0u32));
        let m2 = Arc::clone(&m);

        let prev_hook = panic::take_hook();
        panic::set_hook(Box::new(|_| {}));
        let _ = thread::spawn(move || {
            let _g = m2.lock().expect("first lock must succeed");
            panic!("poison");
        })
        .join();
        panic::set_hook(prev_hook);

        *lock_recover(&m) = 7;
        assert_eq!(
            *lock_recover(&m),
            7,
            "lock_recover writes must be visible to subsequent lock_recover reads",
        );
        // Plain `lock()` still sees the poison flag — recovery is
        // opt-in per call site, not a global unpoison.
        assert!(
            m.lock().is_err(),
            "lock_recover does not clear the poison flag; plain lock() still reports it",
        );
    }
}

mod replay_and_lru_pruning {
    use super::*;

    // ---------------------------------------------------------------------------
    // NTS-40 / Finding #2: short-lived UID replay-guard cache (`SeenUidCache`)
    // ---------------------------------------------------------------------------

    /// Distinct Unique Identifiers noted at the same instant are all
    /// newly-seen — the happy path, where every request mints a fresh
    /// CSPRNG UID, must never trip the replay guard.
    #[test]
    fn seen_uid_cache_accepts_distinct_uids() {
        let base = SequentialReader::bind().instant().expect("test clock");
        let mut cache = SeenUidCache::new();
        assert_eq!(cache.note(&[0x01u8; UID_LEN], base), Ok(true));
        assert_eq!(cache.note(&[0x02u8; UID_LEN], base), Ok(true));
        assert_eq!(cache.note(&[0x03u8; UID_LEN], base), Ok(true));
        assert_eq!(cache.order.len(), 3);
        assert_eq!(cache.seen.len(), 3);
    }

    /// Re-noting the same UID inside the TTL window is flagged as a replay
    /// (returns `Ok(false)`). This is the core defense-in-depth assertion:
    /// a response whose UID was already accepted must be rejected before
    /// its stale cookies are deposited.
    #[test]
    fn seen_uid_cache_rejects_duplicate_within_ttl() {
        let base = SequentialReader::bind().instant().expect("test clock");
        let mut cache = SeenUidCache::new();
        let uid = [0xABu8; UID_LEN];
        assert_eq!(
            cache.note(&uid, base),
            Ok(true),
            "first sighting must be accepted"
        );
        assert_eq!(
            cache.note(&uid, base.checked_add(Duration::from_millis(1)).unwrap()),
            Ok(false),
            "duplicate UID within TTL must be rejected as a replay",
        );
        // A near-but-still-inside-window repeat is also a replay. Use a
        // checked subtraction for the offset so neither the `Duration` nor
        // the `BootInstant` arithmetic trips
        // clippy::unchecked_time_subtraction.
        let just_inside = base
            .checked_add(
                SEEN_UID_TTL
                    .checked_sub(Duration::from_millis(1))
                    .expect("TTL exceeds 1ms"),
            )
            .unwrap();
        assert_eq!(
            cache.note(&uid, just_inside),
            Ok(false),
            "duplicate UID just inside the TTL window must still be rejected",
        );
    }

    /// Once an entry ages past [`SEEN_UID_TTL`] it is pruned, so the same
    /// UID is accepted again — the cache is deliberately "short-lived" and
    /// does not retain UIDs forever.
    #[test]
    fn seen_uid_cache_reaccepts_after_ttl_expiry() {
        let base = SequentialReader::bind().instant().expect("test clock");
        let mut cache = SeenUidCache::new();
        let uid = [0xCDu8; UID_LEN];
        assert_eq!(cache.note(&uid, base), Ok(true));
        assert_eq!(
            cache.note(&uid, base.checked_add(SEEN_UID_TTL).unwrap()),
            Ok(true),
            "a UID whose prior sighting has aged past the TTL must be accepted again",
        );
        // The expired entry was pruned, not accumulated alongside the new one.
        assert_eq!(cache.order.len(), 1);
        assert_eq!(cache.seen.len(), 1);
    }

    /// NTS-122: entries age across device suspend. The cache stamps
    /// [`BootInstant`] readings, which keep advancing while the device is
    /// asleep, so a UID inserted before a long suspend is TTL-eligible on
    /// wake. Under the previous `std::time::Instant` stamping the clock
    /// froze for the duration of the sleep and the entry survived it,
    /// holding memory for suspend-time plus the TTL.
    #[test]
    fn seen_uid_cache_ages_across_a_suspend_gap() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let base = BootInstant::from_micros(1_000_000);
        let mut cache = SeenUidCache::new();
        let uid = [0x7Fu8; UID_LEN];
        assert_eq!(cache.note(&uid, base), Ok(true));
        // Four hours of suspend: `Instant` would have advanced by ~0 here,
        // keeping the entry live; the boot clock advances in full.
        let after_sleep = base.checked_add(Duration::from_secs(4 * 3600)).unwrap();
        assert_eq!(
            cache.note(&uid, after_sleep),
            Ok(true),
            "an entry older than the TTL across suspend must be pruned",
        );
        assert_eq!(cache.order.len(), 1);
        assert_eq!(cache.seen.len(), 1);
    }

    /// A `now` earlier than an entry already in the cache is a clock
    /// regression, and strict stamping reports it instead of tolerating
    /// it. The production path samples `now` under the same lock that
    /// guards insertion, so the two readings are in program order and a
    /// reversed pair can only mean the source went backwards. `note` must
    /// return the fault and leave the cache untouched — nothing inserted,
    /// nothing pruned — so the caller rejects the response rather than
    /// recording a sighting it could not order. A reported regression
    /// advances the live generation, hence the exclusive hold.
    #[test]
    fn seen_uid_cache_reports_regressed_now_and_inserts_nothing() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        let base = BootInstant::from_micros(10_000_000);
        let mut cache = SeenUidCache::new();
        let uid = [0xEFu8; UID_LEN];
        assert_eq!(
            cache.note(&uid, base.checked_add(SEEN_UID_TTL).unwrap()),
            Ok(true)
        );
        let earlier = [0x01u8; UID_LEN];
        assert!(
            matches!(
                cache.note(&earlier, base),
                Err(ClockFault::Regression { .. })
            ),
            "a `now` behind the newest entry must be reported as a regression",
        );
        assert!(
            matches!(cache.note(&uid, base), Err(ClockFault::Regression { .. })),
            "the fault is reported before the duplicate check",
        );
        assert_eq!(cache.order.len(), 1, "nothing was inserted");
        assert_eq!(cache.seen.len(), 1);
        assert!(cache.seen.contains(uid.as_slice()), "nothing was pruned");
    }

    /// Entries stamped under a retired generation are *foreign*: their age
    /// cannot be established against a reading from the live generation,
    /// so `prune` retires them like expired entries instead of faulting.
    /// A UID seen only under the old generation is therefore accepted
    /// again — the replay window does not survive a generation change,
    /// which is the same fail-closed shape the session table uses.
    #[test]
    fn seen_uid_cache_retires_foreign_generation_entries() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        let mut cache = SeenUidCache::new();
        let uid = [0x5Au8; UID_LEN];
        let old = BootInstant::from_micros(10_000_000);
        assert_eq!(cache.note(&uid, old), Ok(true));
        crate::nts::boottime::invalidate_generation();
        // Numerically *earlier* than the old stamp: only the generation
        // decides, never the number's plausibility.
        let fresh = BootInstant::from_micros(5_000_000);
        assert_eq!(
            cache.note(&uid, fresh),
            Ok(true),
            "a sighting recorded under a retired generation must not count as a replay",
        );
        assert_eq!(cache.order.len(), 1);
        assert_eq!(cache.seen.len(), 1);
        assert_eq!(cache.order.front().map(|(_, at)| *at), Some(fresh));
    }

    /// The cache is bounded: filling it past [`SEEN_UID_CAP`] evicts the
    /// oldest entries FIFO rather than growing without bound, and the most
    /// recent `SEEN_UID_CAP` UIDs are retained.
    #[test]
    fn seen_uid_cache_enforces_capacity_bound() {
        let base = SequentialReader::bind().instant().expect("test clock");
        let mut cache = SeenUidCache::new();
        let total = SEEN_UID_CAP + 5;
        let uids: Vec<[u8; UID_LEN]> = (0..total)
            .map(|i| {
                let mut u = [0u8; UID_LEN];
                u[..8].copy_from_slice(&(i as u64).to_be_bytes());
                u
            })
            .collect();
        // All inserted at `base`, so only the capacity bound (not the TTL)
        // drives eviction here.
        for u in &uids {
            assert_eq!(cache.note(u, base), Ok(true));
        }
        assert_eq!(cache.order.len(), SEEN_UID_CAP);
        assert_eq!(cache.seen.len(), SEEN_UID_CAP);
        // The earliest `total - SEEN_UID_CAP` UIDs were evicted FIFO.
        for u in &uids[..(total - SEEN_UID_CAP)] {
            assert!(
                !cache.seen.contains(u.as_slice()),
                "oldest UID should have been evicted under the capacity bound",
            );
        }
        // The most recent `SEEN_UID_CAP` UIDs remain.
        for u in &uids[(total - SEEN_UID_CAP)..] {
            assert!(
                cache.seen.contains(u.as_slice()),
                "most recent UID should still be retained",
            );
        }
    }

    /// A rejected replay must not perturb the cache. When the cache is full
    /// (exactly [`SEEN_UID_CAP`] entries) and a duplicate `note()` arrives,
    /// the duplicate is rejected *without* evicting the oldest unrelated
    /// UID — otherwise a replay attempt would silently shrink the
    /// replay-detection window. Regression guard for the bug where capacity
    /// was enforced in `prune()` (run before the duplicate check) rather
    /// than on the insertion path.
    #[test]
    fn seen_uid_cache_replay_at_capacity_does_not_evict() {
        let base = SequentialReader::bind().instant().expect("test clock");
        let mut cache = SeenUidCache::new();
        let uids: Vec<[u8; UID_LEN]> = (0..SEEN_UID_CAP)
            .map(|i| {
                let mut u = [0u8; UID_LEN];
                u[..8].copy_from_slice(&(i as u64).to_be_bytes());
                u
            })
            .collect();
        // Fill to exactly capacity, all stamped at `base` so nothing is
        // TTL-eligible for the duration of the test.
        for u in &uids {
            assert_eq!(cache.note(u, base), Ok(true));
        }
        assert_eq!(cache.order.len(), SEEN_UID_CAP);

        // Re-note the most-recent UID (a replay) while at capacity.
        assert_eq!(
            cache.note(&uids[SEEN_UID_CAP - 1], base),
            Ok(false),
            "a duplicate UID must be rejected as a replay",
        );

        // The rejected replay left the window intact: still exactly
        // capacity entries, and the oldest unrelated UID was not evicted.
        assert_eq!(
            cache.order.len(),
            SEEN_UID_CAP,
            "a rejected replay must not change the entry count",
        );
        assert_eq!(cache.seen.len(), SEEN_UID_CAP);
        assert!(
            cache.seen.contains(uids[0].as_slice()),
            "the oldest unrelated UID must survive a rejected replay",
        );
    }

    /// End-to-end through the `SessionTable` wrapper: the first sighting of
    /// a UID is accepted, an immediate repeat is rejected as a replay, and
    /// a distinct UID is independently accepted. Exercises the production
    /// `note_unique_id` path (which stamps a strict reading from the
    /// operation's reader internally; the intra-test elapsed time is far
    /// below `SEEN_UID_TTL`, so dedup holds).
    #[test]
    fn session_table_note_unique_id_dedups() {
        let table = SessionTable::new();
        let clock = SequentialReader::bind();
        let uid_a = [0x11u8; UID_LEN];
        let uid_b = [0x22u8; UID_LEN];
        assert_eq!(
            table.note_unique_id(&clock, &uid_a),
            Ok(true),
            "first sighting accepted"
        );
        assert_eq!(
            table.note_unique_id(&clock, &uid_a),
            Ok(false),
            "second sighting of the same UID must be rejected as a replay",
        );
        assert_eq!(
            table.note_unique_id(&clock, &uid_b),
            Ok(true),
            "a distinct UID must be accepted independently",
        );
    }

    /// A strict fault while stamping the sighting must surface as `Err`
    /// with nothing recorded, so the caller rejects the response instead
    /// of accepting a sample whose replay it could not later detect. The
    /// reader is bound, then the live generation is retired underneath
    /// it, so its next read is a `GenerationChanged` fault.
    #[test]
    fn session_table_note_unique_id_reports_clock_fault_and_records_nothing() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        let table = SessionTable::new();
        let clock = SequentialReader::bind();
        crate::nts::boottime::invalidate_generation();
        let uid = [0x33u8; UID_LEN];
        assert!(
            matches!(
                table.note_unique_id(&clock, &uid),
                Err(ClockFault::GenerationChanged { .. })
            ),
            "a faulted reader must not stamp a sighting",
        );
        assert!(
            lock_recover(&table.seen_uids).order.is_empty(),
            "nothing may be recorded on a fault",
        );
    }

    /// Build a `Session` whose LRU stamp is `atime` rather than "now", so
    /// the bounded-table tests can position an entry anywhere in the
    /// eviction order (or past the idle TTL) without sleeping.
    fn make_test_session_at(host: &str, generation: u64, atime: BootInstant) -> Session {
        let mut s = make_test_session(host, 123, generation);
        s.atime = atime;
        s
    }

    /// `prune_sessions` drops entries idle for at least
    /// `SESSION_TABLE_IDLE_TTL` and keeps everything younger, independent
    /// of the capacity bound. Dropping the `Session` is what releases its
    /// AEAD keys and cookie jar, so this is the secret-retention bound for
    /// a table that went quiet rather than one under churn.
    #[test]
    fn prune_sessions_drops_entries_past_the_idle_ttl() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let ttl_micros =
            i64::try_from(SESSION_TABLE_IDLE_TTL.as_micros()).expect("TTL fits in i64");
        let now = BootInstant::from_micros(10 * ttl_micros);
        let mut map = HashMap::new();
        map.insert(
            SessionKey::unpinned("expired.invalid:4460"),
            make_test_session_at(
                "expired.invalid",
                1,
                BootInstant::from_micros(9 * ttl_micros),
            ),
        );
        map.insert(
            SessionKey::unpinned("fresh.invalid:4460"),
            make_test_session_at(
                "fresh.invalid",
                2,
                BootInstant::from_micros(9 * ttl_micros + 1_000_000),
            ),
        );

        prune_sessions(&mut map, now, 0).expect("in-order stamps under one generation");

        assert!(
            !map.contains_key(&SessionKey::unpinned("expired.invalid:4460")),
            "an entry idle for the full TTL must be evicted",
        );
        assert!(
            map.contains_key(&SessionKey::unpinned("fresh.invalid:4460")),
            "an entry one second short of the TTL must survive",
        );
    }

    /// With `cap_headroom = 1` (the install-path call shape),
    /// `prune_sessions` leaves room for exactly one insert: a full table
    /// is trimmed to `SESSION_TABLE_CAP - 1`, and the entry with the
    /// oldest `atime` is the one that goes.
    #[test]
    fn prune_sessions_evicts_least_recently_used_to_make_install_room() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let ttl_micros =
            i64::try_from(SESSION_TABLE_IDLE_TTL.as_micros()).expect("TTL fits in i64");
        let now = BootInstant::from_micros(10 * ttl_micros);
        let mut map = HashMap::new();
        // Fill to the cap. Entry `i` was last used `i` seconds ago, so
        // the highest index is the least-recently-used.
        for i in 0..SESSION_TABLE_CAP {
            let host = format!("lru-{i}.invalid");
            let age = i64::try_from(i).expect("index fits in i64") * 1_000_000;
            map.insert(
                SessionKey::unpinned(&format!("{host}:4460")),
                make_test_session_at(
                    &host,
                    i as u64 + 1,
                    BootInstant::from_micros(10 * ttl_micros - age),
                ),
            );
        }

        prune_sessions(&mut map, now, 1).expect("in-order stamps under one generation");

        assert_eq!(
            map.len(),
            SESSION_TABLE_CAP - 1,
            "a full table must be trimmed to leave one install slot free",
        );
        let oldest = format!("lru-{}.invalid:4460", SESSION_TABLE_CAP - 1);
        assert!(
            !map.contains_key(&SessionKey::unpinned(&oldest)),
            "the least-recently-used entry must be the eviction victim",
        );
        assert!(
            map.contains_key(&SessionKey::unpinned("lru-0.invalid:4460")),
            "the most-recently-used entry must survive",
        );
    }

    /// An entry whose `atime` was stamped under a generation that has since
    /// been retired is foreign: its age cannot be established against a
    /// live reading, so `prune_sessions` drops it like an expired one and
    /// reports no fault. Only the generation decides — the foreign stamp
    /// here is numerically *fresher* than `now`, which under a plausibility
    /// check would have kept it.
    #[test]
    fn prune_sessions_retires_entries_from_a_foreign_generation() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        let ttl_micros =
            i64::try_from(SESSION_TABLE_IDLE_TTL.as_micros()).expect("TTL fits in i64");
        let mut map = HashMap::new();
        map.insert(
            SessionKey::unpinned("foreign.invalid:4460"),
            make_test_session_at(
                "foreign.invalid",
                1,
                BootInstant::from_micros(10 * ttl_micros + 5_000_000),
            ),
        );
        crate::nts::boottime::invalidate_generation();
        let now = BootInstant::from_micros(10 * ttl_micros);
        map.insert(
            SessionKey::unpinned("live.invalid:4460"),
            make_test_session_at(
                "live.invalid",
                2,
                BootInstant::from_micros(10 * ttl_micros - 1_000_000),
            ),
        );

        prune_sessions(&mut map, now, 0).expect("a foreign entry is retired, not a fault");

        assert!(
            !map.contains_key(&SessionKey::unpinned("foreign.invalid:4460")),
            "an entry stamped under a retired generation must be dropped",
        );
        assert!(
            map.contains_key(&SessionKey::unpinned("live.invalid:4460")),
            "an entry stamped under the live generation must survive",
        );
    }

    /// An `atime` later than `now` under the same generation is a clock
    /// regression: every `atime` is written under the `map` lock that
    /// `now` is sampled under, so the pair is in program order. The entry
    /// is dropped and the fault is returned, so the caller aborts its
    /// install rather than stamping a new entry on a clock that just
    /// failed. A reported regression advances the live generation, hence
    /// the exclusive hold.
    #[test]
    fn prune_sessions_reports_a_regressed_now() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        let ttl_micros =
            i64::try_from(SESSION_TABLE_IDLE_TTL.as_micros()).expect("TTL fits in i64");
        let now = BootInstant::from_micros(10 * ttl_micros);
        let mut map = HashMap::new();
        map.insert(
            SessionKey::unpinned("ahead.invalid:4460"),
            make_test_session_at(
                "ahead.invalid",
                1,
                BootInstant::from_micros(10 * ttl_micros + 1),
            ),
        );
        map.insert(
            SessionKey::unpinned("fresh.invalid:4460"),
            make_test_session_at(
                "fresh.invalid",
                2,
                BootInstant::from_micros(10 * ttl_micros - 1_000_000),
            ),
        );

        let fault = prune_sessions(&mut map, now, 0).expect_err("a reversed pair is a regression");
        assert!(
            matches!(fault, ClockFault::Regression { .. }),
            "got {fault:?}"
        );
        assert!(
            !map.contains_key(&SessionKey::unpinned("ahead.invalid:4460")),
            "the regressed entry must be dropped",
        );
        assert!(
            map.contains_key(&SessionKey::unpinned("fresh.invalid:4460")),
            "an in-order entry must survive the failed sweep",
        );
    }

    /// Installing past the cap through the real table surface keeps the
    /// entry count bounded, so a caller that rotates through many servers
    /// cannot grow the process-wide table without limit.
    #[test]
    fn session_table_install_stays_within_the_capacity_bound() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = SessionTable::new();
        for i in 0..(SESSION_TABLE_CAP + 16) {
            let spec = spec_4460(format!("cap-{i}.invalid"));
            table.install(&spec, make_test_session(&spec.host, 123, i as u64 + 1));
        }

        let g = table.map.lock().expect("test session table poisoned");
        assert!(
            g.len() <= SESSION_TABLE_CAP,
            "table must stay within the cap; got {} entries",
            g.len(),
        );
    }

    /// Re-installing an already-cached key replaces in place, so it must
    /// not evict anything. Reserving a slot unconditionally would trim a
    /// full table to `SESSION_TABLE_CAP - 1` on every re-handshake — the
    /// common path once a session's cookies are exhausted — shrinking the
    /// effective cache for no gain, and could evict the very key being
    /// reinstalled when that key is itself the LRU.
    #[test]
    fn reinstalling_a_cached_key_evicts_nothing() {
        // Stamped state (`Session::atime`) is kept across installs: hold the
        // test-sync share so no concurrent test advances the generation
        // mid-fill and causes `prune_sessions` to drop earlier entries.
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = SessionTable::new();
        let specs: Vec<NtsServerSpec> = (0..SESSION_TABLE_CAP)
            .map(|i| spec_4460(format!("overwrite-{i}.invalid")))
            .collect();
        for (i, spec) in specs.iter().enumerate() {
            table.install(spec, make_test_session(&spec.host, 123, i as u64 + 1));
        }
        assert_eq!(
            table.map.lock().expect("test session table poisoned").len(),
            SESSION_TABLE_CAP,
            "the table must fill to the cap before the overwrite",
        );

        let target = &specs[SESSION_TABLE_CAP - 1];
        table.install(target, make_test_session(&target.host, 123, 9_999));

        let g = table.map.lock().expect("test session table poisoned");
        assert_eq!(
            g.len(),
            SESSION_TABLE_CAP,
            "an overwrite must not shrink the table below the cap",
        );
        for spec in &specs {
            assert!(
                g.contains_key(&SessionKey::unpinned(&session_key(spec))),
                "an overwrite must not evict {}",
                spec.host,
            );
        }
    }

    /// A cache hit refreshes the entry's LRU stamp, so an actively-drawn
    /// session is never the eviction victim and never ages out under the
    /// idle TTL while still in use.
    #[test]
    fn checkout_cache_hit_refreshes_the_lru_stamp() {
        // Stamped state (`Session::atime`) is kept across calls: hold the
        // test-sync share so no concurrent test advances the generation
        // underneath it and retires the cached session as foreign.
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = SessionTable::new();
        let spec = spec_4460("atime-refresh.invalid");
        let key = session_key(&spec);
        let mut session = make_test_session_with_cookies("atime-refresh.invalid", 123, 1, 2);
        // Old enough to be the LRU victim, but inside the idle TTL: the
        // cache-hit path evicts anything past the TTL rather than serving
        // it, so a stamp older than that would test the wrong branch.
        let stale = BootInstant::from_micros(boottime_micros().saturating_sub(60_000_000));
        session.atime = stale;
        table.install(&spec, session);

        let clock = SequentialReader::bind();
        table
            .checkout_with(
                &clock,
                &spec,
                deadline_after(&clock, Duration::from_secs(1)),
                DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS,
                &|_, _, _, _| panic!("cache hit must not run a handshake"),
            )
            .expect("cached session with cookies must serve the checkout");

        let g = table.map.lock().expect("test session table poisoned");
        let s = g
            .get(&SessionKey::unpinned(&key))
            .expect("session must still be cached");
        assert!(
            s.atime > stale,
            "a successful cookie draw must refresh the LRU stamp",
        );
    }

    /// A session idle past `SESSION_TABLE_IDLE_TTL` is dropped on the
    /// cache-hit path rather than served. `prune_sessions` runs only on
    /// installs, so without this the query-after-long-idle shape would
    /// draw from the stale session and refresh its `atime`, and the entry
    /// would never age out — the TTL's secret-retention bound would not
    /// hold for exactly the case it exists to cover.
    #[test]
    fn checkout_drops_a_session_idle_past_the_ttl_instead_of_serving_it() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = SessionTable::new();
        let spec = spec_4460("ttl-expired.invalid");
        let key = session_key(&spec);
        let mut session = make_test_session_with_cookies("ttl-expired.invalid", 123, 1, 2);
        let ttl_micros =
            i64::try_from(SESSION_TABLE_IDLE_TTL.as_micros()).expect("TTL fits in i64");
        session.atime = BootInstant::from_micros(boottime_micros().saturating_sub(ttl_micros));
        table.install(&spec, session);

        let handshake_ran = Arc::new(AtomicUsize::new(0));
        let do_handshake = {
            let handshake_ran = handshake_ran.clone();
            move |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                handshake_ran.fetch_add(1, Ordering::SeqCst);
                Err(NtsError::Internal("stub".into()))
            }
        };
        let clock = SequentialReader::bind();
        let _ = table.checkout_with(
            &clock,
            &spec,
            deadline_after(&clock, Duration::from_secs(5)),
            DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS,
            &do_handshake,
        );

        assert_eq!(
            handshake_ran.load(Ordering::SeqCst),
            1,
            "an expired session must fall through to a fresh handshake",
        );
        let g = table.map.lock().expect("test session table poisoned");
        assert!(
            !g.contains_key(&SessionKey::unpinned(&key)),
            "the expired entry must be dropped, releasing its keys and jar",
        );
    }
}

mod strict_clock_bridge {
    use super::*;

    // ---- strict clock bridge surface --------------------------------------

    /// The descriptor is a compile-time fact and must name the backend the
    /// strict read actually dispatches to on this host, or both must agree
    /// the target is unsupported.
    #[test]
    fn strict_clock_descriptor_matches_strict_read_backend() {
        // A concurrent injection test advancing the generation mid-read
        // would turn this valid host read into `GenerationChanged`.
        let _shared = crate::nts::boottime::test_sync::shared();
        match (nts_clock_descriptor(), nts_strict_clock_read(None)) {
            (Ok(d), Ok(r)) => {
                assert_eq!(d.backend, r.backend);
                assert_eq!(d.semantics_version, 1);
                assert_eq!(d.conversion_version, 1);
                assert!(r.micros >= 0);
                assert!(r.generation >= 1);
            }
            (Err(NtsClockFault::Unsupported), Err(NtsClockFault::Unsupported)) => {}
            (d, r) => panic!("descriptor {d:?} and read {r:?} disagree"),
        }
    }

    /// `nts_clock_invalidate` is the bridge-lifecycle hook: it must move
    /// the live generation so a reading taken before it can be told apart
    /// from one taken after.
    #[test]
    fn strict_clock_invalidate_advances_generation_seen_by_reads() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        let Ok(before) = nts_strict_clock_read(None) else {
            return; // unsupported target: nothing to compare
        };
        let bumped = nts_clock_invalidate();
        assert!(bumped > before.generation);
        let after = nts_strict_clock_read(None).expect("read after invalidate");
        assert!(after.generation >= bumped);
        assert_ne!(after.generation, before.generation);
        // A call still bound to the retired generation is refused with the
        // mismatch, and refused again on retry: the refusal is terminal and
        // does not itself move the generation.
        let stale = || nts_strict_clock_read(Some(before.generation));
        assert!(matches!(
            stale(),
            Err(NtsClockFault::GenerationChanged { expected, observed })
                if expected == before.generation && observed == after.generation
        ));
        assert_eq!(stale(), stale());
        assert_eq!(
            nts_strict_clock_read(Some(after.generation)).map(|r| r.generation),
            Ok(after.generation)
        );
    }

    /// A bound read on a retired generation is refused before the source
    /// is touched: with the source faulting, the retired caller still gets
    /// `GenerationChanged`, not the fault, and the generation does not
    /// move under the callers still bound to it.
    #[test]
    fn strict_clock_read_bound_to_a_retired_generation_never_reads() {
        use crate::nts::boottime::{
            generation, invalidate_generation, with_raw_override, ClockFault,
        };
        use std::cell::Cell;
        use std::rc::Rc;
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        let probes = Rc::new(Cell::new(0u32));
        let seen = Rc::clone(&probes);
        with_raw_override(
            move || {
                seen.set(seen.get() + 1);
                Err(ClockFault::SyscallFailed { errno: 22 })
            },
            || {
                let retired = generation();
                let live = invalidate_generation();
                assert_eq!(
                    nts_strict_clock_read(Some(retired)),
                    Err(NtsClockFault::GenerationChanged {
                        expected: retired,
                        observed: live,
                    })
                );
                assert_eq!(probes.get(), 0);
                assert_eq!(generation(), live);
                assert_eq!(
                    nts_strict_clock_read(Some(live)),
                    Err(NtsClockFault::SyscallFailed { errno: 22 })
                );
                assert_eq!(probes.get(), 1);
            },
        );
    }

    /// A faulting native read surfaces as the mapped `NtsClockFault` on
    /// that call — no integer, no fallback — while the legacy export on
    /// the same seam still returns a value. This is the bridge-level
    /// statement of the two contracts.
    #[test]
    fn strict_clock_read_reports_fault_where_legacy_export_degrades() {
        use crate::nts::boottime::{with_raw_override, ClockFault};
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        with_raw_override(
            || Err(ClockFault::SyscallFailed { errno: 22 }),
            || {
                assert_eq!(
                    nts_strict_clock_read(None),
                    Err(NtsClockFault::SyscallFailed { errno: 22 })
                );
                assert!(nts_boottime_micros() >= 0);
            },
        );
    }

    /// Every internal fault variant has a distinct bridge mirror; a new
    /// internal variant without a mapping fails to compile in `From`, and
    /// this pins the payloads across the boundary.
    ///
    /// The `cases` table is guarded on both sides, as the Dart
    /// variant-mapping test is: `Tag::of` is an exhaustive match over
    /// `ClockFault`, so a new variant does not compile until it has an
    /// arm and a tag, and the tags observed from `cases` must equal
    /// `Tag::ALL`, so a tag without a sample fails the set comparison.
    #[test]
    fn strict_clock_fault_mirror_is_lossless() {
        use crate::nts::boottime::ClockFault as F;
        use std::collections::BTreeSet;

        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        enum Tag {
            Unsupported,
            SyscallFailed,
            TimebaseUnavailable,
            InvalidRaw,
            ConversionOverflow,
            Regression,
            GenerationChanged,
        }

        impl Tag {
            const ALL: [Tag; 7] = [
                Tag::Unsupported,
                Tag::SyscallFailed,
                Tag::TimebaseUnavailable,
                Tag::InvalidRaw,
                Tag::ConversionOverflow,
                Tag::Regression,
                Tag::GenerationChanged,
            ];

            fn of(fault: &F) -> Tag {
                match fault {
                    F::Unsupported => Tag::Unsupported,
                    F::SyscallFailed { .. } => Tag::SyscallFailed,
                    F::TimebaseUnavailable { .. } => Tag::TimebaseUnavailable,
                    F::InvalidRaw => Tag::InvalidRaw,
                    F::ConversionOverflow => Tag::ConversionOverflow,
                    F::Regression { .. } => Tag::Regression,
                    F::GenerationChanged { .. } => Tag::GenerationChanged,
                }
            }
        }

        let cases = [
            (F::Unsupported, NtsClockFault::Unsupported),
            (
                F::SyscallFailed { errno: 22 },
                NtsClockFault::SyscallFailed { errno: 22 },
            ),
            (
                F::TimebaseUnavailable {
                    kern_return: 4,
                    numer: 0,
                    denom: 3,
                },
                NtsClockFault::TimebaseUnavailable {
                    kern_return: 4,
                    numer: 0,
                    denom: 3,
                },
            ),
            (F::InvalidRaw, NtsClockFault::InvalidRaw),
            (F::ConversionOverflow, NtsClockFault::ConversionOverflow),
            (
                F::Regression {
                    previous: 5,
                    observed: 4,
                },
                NtsClockFault::Regression {
                    previous: 5,
                    observed: 4,
                },
            ),
            (
                F::GenerationChanged {
                    expected: 1,
                    observed: 2,
                },
                NtsClockFault::GenerationChanged {
                    expected: 1,
                    observed: 2,
                },
            ),
        ];
        let mut seen = BTreeSet::new();
        for (internal, mirrored) in cases {
            seen.insert(Tag::of(&internal));
            assert_eq!(NtsClockFault::from(internal), mirrored);
        }
        // Every variant the exhaustive match knows has a sample above.
        assert_eq!(seen, Tag::ALL.into_iter().collect::<BTreeSet<_>>());
    }

    /// A source that cannot be read is refused on every strict call, bound
    /// or unbound, and never as an integer. The descriptor is a
    /// compile-time fact and must not move with it: a consumer that saw
    /// the backend or either version change would read a coordinate change
    /// where only a read failed.
    #[test]
    fn a_faulting_source_refuses_every_strict_read_and_leaves_the_descriptor_alone() {
        use crate::nts::boottime::{generation, with_raw_override, ClockFault};
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        let baseline = nts_clock_descriptor();
        with_raw_override(
            || Err(ClockFault::Unsupported),
            || {
                assert_eq!(nts_strict_clock_read(None), Err(NtsClockFault::Unsupported));
                assert_eq!(
                    nts_strict_clock_read(Some(generation())),
                    Err(NtsClockFault::Unsupported)
                );
                assert_eq!(nts_clock_descriptor(), baseline);
                // The legacy export on the same seam still hands back an
                // integer the caller cannot tell from a native reading.
                // That is the contract the strict surface exists to
                // replace, not a second strict result.
                assert!(nts_boottime_micros() >= 0);
            },
        );
    }
}

fn test_deadline_5s(clock: &SequentialReader) -> BootInstant {
    clock
        .instant()
        .expect("read clock")
        .checked_add(Duration::from_secs(5))
        .expect("deadline")
}

fn pre_init_webpki_session(host: &str, gen: u64, cookies: usize) -> Session {
    let mut s = make_test_session_with_cookies(host, 4460, gen, cookies);
    s.meta.trust_backend = TrustBackend::WebpkiRoots;
    s.retire_on_android_platform_init = true;
    s
}

fn platform_session(host: &str, gen: u64, cookies: usize) -> Session {
    let mut s = make_test_session_with_cookies(host, 4460, gen, cookies);
    s.meta.trust_backend = TrustBackend::Platform;
    s
}

fn platform_retry_error() -> HandshakeSlotErr {
    HandshakeSlotErr::non_retriable(NtsError::KeProtocol {
        message: "retry failed on platform store".into(),
        trust_backend: Some(TrustBackend::Platform),
        cert_reason: None,
    })
}

fn with_scripted_sec_clock<R>(
    now_sec: &Arc<std::sync::atomic::AtomicI64>,
    body: impl FnOnce(&SequentialReader) -> R,
) -> R {
    use crate::nts::boottime::{with_raw_override, RawSample};
    let reader = Arc::clone(now_sec);
    with_raw_override(
        move || {
            Ok(RawSample::Linux {
                sec: reader.load(Ordering::SeqCst),
                nsec: 0,
            })
        },
        || body(&SequentialReader::bind()),
    )
}

mod android_init_singleflight {
    use super::*;

    #[test]
    fn checkout_retires_pre_android_init_session_once_jni_bootstrap_succeeds() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = SessionTable::new();
        let spec = spec_4460("pre-jni-bootstrap.test");
        let pre_gen = next_session_generation();
        let mut pre_session =
            make_test_session_with_cookies("pre-jni-bootstrap.test", 4460, pre_gen, 4);
        pre_session.meta.trust_backend = TrustBackend::WebpkiRoots;
        pre_session.retire_on_android_platform_init = true;
        table.install(&spec, pre_session);

        let clock = SequentialReader::bind();
        let deadline = clock
            .instant()
            .expect("read clock")
            .checked_add(Duration::from_secs(5))
            .expect("deadline");

        let handshake_calls = std::sync::atomic::AtomicUsize::new(0);
        let post_gen = next_session_generation();
        let fake_handshake = |_s: &NtsServerSpec,
                              _d: BootInstant,
                              _cap: usize,
                              _r: Option<&PhaseReporter>|
         -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
            handshake_calls.fetch_add(1, Ordering::Relaxed);
            let mut upgraded =
                make_test_session_with_cookies("pre-jni-bootstrap.test", 4460, post_gen, 4);
            upgraded.meta.trust_backend = TrustBackend::Platform;
            upgraded.retire_on_android_platform_init = false;
            Ok((upgraded, KePhaseTimings::default()))
        };

        // Before Android JNI bootstrap completes, the cached pre-init session is served.
        let (ctx_before, _) = table
            .checkout_with_android_init(&clock, &spec, deadline, 4, &fake_handshake, &|| false)
            .expect("cache hit before JNI init");
        assert_eq!(ctx_before.session_generation, pre_gen);
        assert_eq!(ctx_before.meta.trust_backend, TrustBackend::WebpkiRoots);
        assert_eq!(handshake_calls.load(Ordering::Relaxed), 0);

        // Once Android JNI bootstrap succeeds, the pre-init session is retired and
        // upgraded via a fresh handshake.
        let (ctx_after, _) = table
            .checkout_with_android_init(&clock, &spec, deadline, 4, &fake_handshake, &|| true)
            .expect("re-handshake after JNI init");
        assert_eq!(ctx_after.session_generation, post_gen);
        assert_eq!(ctx_after.meta.trust_backend, TrustBackend::Platform);
        assert_eq!(handshake_calls.load(Ordering::Relaxed), 1);

        // Subsequent checkouts reuse the upgraded session without re-handshaking.
        let (ctx_cached, _) = table
            .checkout_with_android_init(&clock, &spec, deadline, 4, &fake_handshake, &|| true)
            .expect("cache hit after upgrade");
        assert_eq!(ctx_cached.session_generation, post_gen);
        assert_eq!(handshake_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn checkout_keeps_post_init_webpki_session_when_android_init_is_ready() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = SessionTable::new();
        let spec = spec_4460("post-jni-webpki.test");
        let gen = next_session_generation();
        let mut session = make_test_session_with_cookies("post-jni-webpki.test", 4460, gen, 4);
        session.meta.trust_backend = TrustBackend::WebpkiRoots;
        session.retire_on_android_platform_init = false;
        table.install(&spec, session);

        let clock = SequentialReader::bind();
        let deadline = clock
            .instant()
            .expect("read clock")
            .checked_add(Duration::from_secs(5))
            .expect("deadline");
        let unexpected_handshake = |_s: &NtsServerSpec,
                                    _d: BootInstant,
                                    _cap: usize,
                                    _r: Option<&PhaseReporter>|
         -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
            panic!("post-init webpki fallback session must not thrash handshakes");
        };

        let (ctx, _) = table
            .checkout_with_android_init(&clock, &spec, deadline, 4, &unexpected_handshake, &|| true)
            .expect("cache hit must not retire post-init webpki session");
        assert_eq!(ctx.session_generation, gen);
        assert_eq!(ctx.meta.trust_backend, TrustBackend::WebpkiRoots);
    }

    fn unknown_issuer_ke_failure(
        backend: crate::nts::ke::KeTrustBackend,
        due_to_uninit_android_jni: bool,
    ) -> KeFailure {
        KeFailure::with_backend_and_uninit_jni(
            KeError::Tls(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            )),
            Some(backend),
            due_to_uninit_android_jni,
        )
    }

    #[test]
    fn should_retry_ke_failure_on_android_init_gates_on_policy_pre_init_and_cert_error() {
        use crate::nts::ke::KeTrustBackend;
        let custom = KeTrustMode::Custom(crate::nts::ke::CustomRootsBytes::new(vec![1, 2, 3]));
        let unavail_uninit = KeFailure::with_backend_and_uninit_jni(
            KeError::TrustBackendUnavailable("uninit".into()),
            None,
            true,
        );
        let unavail_post = KeFailure::with_backend_and_uninit_jni(
            KeError::TrustBackendUnavailable("native error".into()),
            None,
            false,
        );
        let io_cert_post = unknown_issuer_ke_failure(KeTrustBackend::WebpkiRoots, false);
        let tls_cert_uninit = unknown_issuer_ke_failure(KeTrustBackend::WebpkiRoots, true);
        let expired = KeFailure::with_backend_and_uninit_jni(
            KeError::Tls(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            )),
            Some(KeTrustBackend::WebpkiRoots),
            true,
        );
        let bad_name = KeFailure::with_backend_and_uninit_jni(
            KeError::Tls(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            )),
            Some(KeTrustBackend::WebpkiRoots),
            true,
        );
        let io_cert_platform = unknown_issuer_ke_failure(KeTrustBackend::Platform, true);
        let proto_err = KeFailure::with_backend_and_uninit_jni(
            KeError::UnsupportedAead(99),
            Some(KeTrustBackend::WebpkiRoots),
            true,
        );
        let tcp_reset = KeFailure::with_backend_and_uninit_jni(
            KeError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "reset",
            )),
            Some(KeTrustBackend::WebpkiRoots),
            true,
        );

        let retry = |m: &KeTrustMode, f: &KeFailure| should_retry_ke_failure_on_android_init(m, f);
        assert!(retry(&KeTrustMode::PlatformOnly, &unavail_uninit));
        assert!(!retry(&KeTrustMode::PlatformOnly, &unavail_post));
        assert!(!retry(&KeTrustMode::PlatformOnly, &tls_cert_uninit));
        assert!(retry(&KeTrustMode::PlatformWithFallback, &tls_cert_uninit));
        assert!(!retry(&KeTrustMode::PlatformWithFallback, &io_cert_post));
        assert!(!retry(&KeTrustMode::PlatformWithFallback, &expired));
        assert!(!retry(&KeTrustMode::PlatformWithFallback, &bad_name));
        assert!(!retry(
            &KeTrustMode::PlatformWithFallback,
            &io_cert_platform
        ));
        assert!(!retry(&KeTrustMode::PlatformWithFallback, &proto_err));
        assert!(!retry(&KeTrustMode::PlatformWithFallback, &tcp_reset));
        assert!(!retry(&KeTrustMode::BundledOnly, &tls_cert_uninit));
        assert!(!retry(&custom, &tls_cert_uninit));
    }

    #[test]
    fn checkout_post_init_waiters_discard_pre_init_ok_session_and_collapse_onto_one_retry() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460("sf-pre-init-ok.test");
        let key = session_key(&spec);
        let pre_release = BoundedRelease::new();
        let pre_handle = pre_release.handle();
        let post_release = BoundedRelease::new();
        let post_handle = post_release.handle();
        let (pre_gen, post_gen) = (next_session_generation(), next_session_generation());
        let (pre_calls, post_calls) =
            (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));

        let (lt, ls, lcalls) = (Arc::clone(&table), spec.clone(), Arc::clone(&pre_calls));
        let leader = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let pre_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    lcalls.fetch_add(1, Ordering::SeqCst);
                    assert!(pre_handle.wait_release(Duration::from_secs(5)).is_ok());
                    Ok((
                        pre_init_webpki_session("sf-pre-init-ok.test", pre_gen, 4),
                        KePhaseTimings::default(),
                    ))
                };
            lt.checkout_with_android_init(
                &clock,
                &ls,
                test_deadline_5s(&clock),
                4,
                &pre_hs,
                &|| false,
            )
        });

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());
        let pre_slot_ptr = {
            let g = lock_recover(&table.inflight);
            Arc::as_ptr(
                g.get(&default_sf_key(&key))
                    .expect("pre-init slot registered"),
            ) as usize
        };

        let waiters: Vec<_> = (0..3)
            .map(|_| {
                let (t, sp, calls, h) = (
                    Arc::clone(&table),
                    spec.clone(),
                    Arc::clone(&post_calls),
                    post_handle.clone(),
                );
                std::thread::spawn(move || {
                    let clock = SequentialReader::bind();
                    let post_hs =
                        |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                            calls.fetch_add(1, Ordering::SeqCst);
                            assert!(h.wait_release(Duration::from_secs(5)).is_ok());
                            Ok((
                                platform_session("sf-pre-init-ok.test", post_gen, 8),
                                KePhaseTimings::default(),
                            ))
                        };
                    t.checkout_with_android_init(
                        &clock,
                        &sp,
                        test_deadline_5s(&clock),
                        4,
                        &post_hs,
                        &|| true,
                    )
                })
            })
            .collect();

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 5)
        });
        pre_release.release();
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| {
                (Arc::as_ptr(s) as usize) != pre_slot_ptr && Arc::strong_count(s) >= 5
            })
        });
        post_release.release();

        let (leader_ctx, _) = leader.join().expect("leader").expect("pre-init leader ok");
        assert_eq!(leader_ctx.session_generation, pre_gen);
        assert_eq!(leader_ctx.meta.trust_backend, TrustBackend::WebpkiRoots);
        for waiter in waiters {
            let (ctx, _) = waiter.join().expect("waiter").expect("post-init waiter ok");
            assert_eq!(ctx.session_generation, post_gen);
            assert_eq!(ctx.meta.trust_backend, TrustBackend::Platform);
        }
        assert_eq!(pre_calls.load(Ordering::SeqCst), 1);
        assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn checkout_post_init_waiter_retries_after_pre_init_leader_error() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460("sf-pre-init-err.test");
        let key = session_key(&spec);
        let pre_release = BoundedRelease::new();
        let pre_handle = pre_release.handle();
        let post_gen = next_session_generation();
        let post_calls = Arc::new(AtomicUsize::new(0));

        let (lt, ls) = (Arc::clone(&table), spec.clone());
        let leader = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let pre_hs = |_: &NtsServerSpec,
                          _: BootInstant,
                          _: usize,
                          _: Option<&PhaseReporter>| {
                assert!(pre_handle.wait_release(Duration::from_secs(5)).is_ok());
                // Exercise the real `KeError::Tls(InvalidCertificate(UnknownIssuer))` ->
                // `NtsError::KeProtocol` conversion path via `classify_ke_failure`.
                Err(classify_ke_failure(
                    &KeTrustMode::PlatformWithFallback,
                    unknown_issuer_ke_failure(crate::nts::ke::KeTrustBackend::WebpkiRoots, true),
                ))
            };
            lt.checkout_with_android_init(
                &clock,
                &ls,
                test_deadline_5s(&clock),
                4,
                &pre_hs,
                &|| false,
            )
        });

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());

        let (wt, ws, wcalls) = (Arc::clone(&table), spec.clone(), Arc::clone(&post_calls));
        let waiter = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let post_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    wcalls.fetch_add(1, Ordering::SeqCst);
                    Ok((
                        platform_session("sf-pre-init-err.test", post_gen, 4),
                        KePhaseTimings::default(),
                    ))
                };
            wt.checkout_with_android_init(
                &clock,
                &ws,
                test_deadline_5s(&clock),
                4,
                &post_hs,
                &|| true,
            )
        });

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 3)
        });
        pre_release.release();

        assert!(matches!(
            leader.join().expect("leader thread"),
            Err(NtsError::KeProtocol {
                trust_backend: Some(TrustBackend::WebpkiRoots),
                ..
            })
        ));
        let (waiter_ctx, _) = waiter
            .join()
            .expect("waiter thread")
            .expect("post-init waiter retries after UnknownIssuer and succeeds");
        assert_eq!(waiter_ctx.session_generation, post_gen);
        assert_eq!(waiter_ctx.meta.trust_backend, TrustBackend::Platform);
        assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn warm_cookies_post_init_waiter_retries_after_pre_init_webpki_or_error() {
        let _shared = crate::nts::boottime::test_sync::shared();
        for leader_fails in [false, true] {
            let table = Arc::new(SessionTable::new());
            let host = if leader_fails {
                "sf-warm-pre-err.test"
            } else {
                "sf-warm-pre-ok.test"
            };
            let spec = spec_4460(host);
            let key = session_key(&spec);
            let pre_release = BoundedRelease::new();
            let pre_handle = pre_release.handle();
            let post_calls = Arc::new(AtomicUsize::new(0));

            let (lt, ls) = (Arc::clone(&table), spec.clone());
            let leader = std::thread::spawn(move || {
                let clock = SequentialReader::bind();
                let pre_hs =
                    |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                        assert!(pre_handle.wait_release(Duration::from_secs(5)).is_ok());
                        if leader_fails {
                            return Err(classify_ke_failure(
                                &KeTrustMode::PlatformWithFallback,
                                unknown_issuer_ke_failure(
                                    crate::nts::ke::KeTrustBackend::WebpkiRoots,
                                    true,
                                ),
                            ));
                        }
                        Ok((
                            pre_init_webpki_session(&ls.host, next_session_generation(), 3),
                            KePhaseTimings::default(),
                        ))
                    };
                lt.warm_cookies_with_android_init(
                    &clock,
                    &ls,
                    test_deadline_5s(&clock),
                    4,
                    &pre_hs,
                    &|| false,
                )
            });

            await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());

            let (wt, ws, wcalls) = (Arc::clone(&table), spec.clone(), Arc::clone(&post_calls));
            let waiter = std::thread::spawn(move || {
                let clock = SequentialReader::bind();
                let post_hs =
                    |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                        wcalls.fetch_add(1, Ordering::SeqCst);
                        Ok((
                            platform_session(&ws.host, next_session_generation(), 8),
                            KePhaseTimings::default(),
                        ))
                    };
                wt.warm_cookies_with_android_init(
                    &clock,
                    &ws,
                    test_deadline_5s(&clock),
                    4,
                    &post_hs,
                    &|| true,
                )
            });

            await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
                slot.is_some_and(|s| Arc::strong_count(s) >= 3)
            });
            pre_release.release();

            let leader_res = leader.join().expect("leader");
            if leader_fails {
                assert!(matches!(
                    leader_res,
                    Err(NtsError::KeProtocol {
                        trust_backend: Some(TrustBackend::WebpkiRoots),
                        ..
                    })
                ));
            } else {
                let warm = leader_res.expect("pre-init warm ok");
                assert_eq!(warm.meta.trust_backend, TrustBackend::WebpkiRoots);
                assert_eq!(warm.fresh_cookies, 3);
            }
            let waiter_warm = waiter.join().expect("waiter").expect("post-init warm ok");
            assert_eq!(waiter_warm.meta.trust_backend, TrustBackend::Platform);
            assert_eq!(waiter_warm.fresh_cookies, 8);
            assert_eq!(post_calls.load(Ordering::SeqCst), 1);
        }
    }

    fn run_sf_op(
        table: &SessionTable,
        clock: &SequentialReader,
        spec: &NtsServerSpec,
        is_warm: bool,
        hs: &ClassifiedHandshakeFn<'_>,
        is_ready: &dyn Fn() -> bool,
    ) -> Result<TrustBackend, NtsError> {
        run_sf_op_with_dl(
            table,
            clock,
            spec,
            test_deadline_5s(clock),
            is_warm,
            hs,
            is_ready,
        )
    }

    fn assert_no_retry_case(
        host: &'static str,
        mode: &KeTrustMode,
        is_warm: bool,
        make_err: Option<fn() -> KeFailure>,
    ) {
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460(host);
        let key = session_key(&spec);
        let pre_release = BoundedRelease::new();
        let pre_handle = pre_release.handle();
        let waiter_calls = Arc::new(AtomicUsize::new(0));

        let (lt, ls, lm) = (Arc::clone(&table), spec.clone(), mode.clone());
        let leader = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let hs = |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                assert!(pre_handle.wait_release(Duration::from_secs(5)).is_ok());
                if let Some(err_fn) = make_err {
                    return Err(classify_ke_failure(&lm, err_fn()));
                }
                let mut s = make_test_session_with_cookies(host, 4460, 1, 5);
                s.meta.trust_backend = TrustBackend::WebpkiRoots;
                Ok((s, KePhaseTimings::default()))
            };
            run_sf_op(&lt, &clock, &ls, is_warm, &hs, &|| false)
        });

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());

        let (wt, ws, wc) = (Arc::clone(&table), spec.clone(), Arc::clone(&waiter_calls));
        let waiter = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let hs = |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                wc.fetch_add(1, Ordering::SeqCst);
                panic!("waiter must not retry non-retirable outcome for {host}");
            };
            run_sf_op(&wt, &clock, &ws, is_warm, &hs, &|| true)
        });

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 3)
        });
        pre_release.release();

        let expect_ok = make_err.is_none();
        assert_eq!(
            leader.join().expect("leader").is_ok(),
            expect_ok,
            "case {host}"
        );
        assert_eq!(
            waiter.join().expect("waiter").is_ok(),
            expect_ok,
            "case {host}"
        );
        assert_eq!(waiter_calls.load(Ordering::SeqCst), 0, "case {host}");
    }

    #[test]
    fn warm_and_checkout_do_not_retry_bundled_custom_or_trust_independent_outcomes() {
        use crate::nts::ke::KeTrustBackend;
        let _shared = crate::nts::boottime::test_sync::shared();
        let custom = KeTrustMode::Custom(crate::nts::ke::CustomRootsBytes::new(vec![1, 2, 3]));
        let webpki_cert = || unknown_issuer_ke_failure(KeTrustBackend::WebpkiRoots, true);
        let proto_err = || {
            KeFailure::with_backend_and_uninit_jni(
                KeError::UnsupportedAead(99),
                Some(KeTrustBackend::WebpkiRoots),
                true,
            )
        };
        let expired_cert = || {
            KeFailure::with_backend_and_uninit_jni(
                KeError::Io(std::io::Error::other(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Expired,
                ))),
                Some(KeTrustBackend::WebpkiRoots),
                true,
            )
        };
        let tcp_reset = || {
            KeFailure::with_backend_and_uninit_jni(
                KeError::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "tcp reset",
                )),
                Some(KeTrustBackend::WebpkiRoots),
                true,
            )
        };
        assert_no_retry_case("bundled-ok.test", &KeTrustMode::BundledOnly, true, None);
        assert_no_retry_case(
            "bundled-err.test",
            &KeTrustMode::BundledOnly,
            true,
            Some(webpki_cert),
        );
        assert_no_retry_case(
            "fallback-proto-warm.test",
            &KeTrustMode::PlatformWithFallback,
            true,
            Some(proto_err),
        );
        assert_no_retry_case(
            "fallback-expired-checkout.test",
            &KeTrustMode::PlatformWithFallback,
            false,
            Some(expired_cert),
        );
        assert_no_retry_case(
            "fallback-proto-checkout.test",
            &KeTrustMode::PlatformWithFallback,
            false,
            Some(proto_err),
        );
        assert_no_retry_case(
            "fallback-net-checkout.test",
            &KeTrustMode::PlatformWithFallback,
            false,
            Some(tcp_reset),
        );
        assert_no_retry_case(
            "custom-err-checkout.test",
            &custom,
            false,
            Some(webpki_cert),
        );
    }

    fn run_warm_delayed_post_init_case(retry_succeeds: bool) {
        let table = Arc::new(SessionTable::new());
        let host = if retry_succeeds {
            "sf-warm-delay-ok.test"
        } else {
            "sf-warm-delay-err.test"
        };
        let spec = spec_4460(host);
        let key = session_key(&spec);
        let (pre_rel, delay_rel) = (BoundedRelease::new(), BoundedRelease::new());
        let (pre_h, delay_h) = (pre_rel.handle(), delay_rel.handle());
        let post_calls = Arc::new(AtomicUsize::new(0));

        let (lt, ls) = (Arc::clone(&table), spec.clone());
        let leader = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let pre_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    assert!(pre_h.wait_release(Duration::from_secs(5)).is_ok());
                    Ok((
                        pre_init_webpki_session(host, 1, 3),
                        KePhaseTimings::default(),
                    ))
                };
            lt.warm_cookies_with_android_init(
                &clock,
                &ls,
                test_deadline_5s(&clock),
                4,
                &pre_hs,
                &|| false,
            )
        });
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());

        let (t1, s1, c1) = (Arc::clone(&table), spec.clone(), Arc::clone(&post_calls));
        let fast = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let retry_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    c1.fetch_add(1, Ordering::SeqCst);
                    if retry_succeeds {
                        Ok((platform_session(host, 2, 7), KePhaseTimings::default()))
                    } else {
                        Err(platform_retry_error())
                    }
                };
            t1.warm_cookies_with_android_init(
                &clock,
                &s1,
                test_deadline_5s(&clock),
                4,
                &retry_hs,
                &|| true,
            )
        });

        let (t2, s2, c2) = (Arc::clone(&table), spec.clone(), Arc::clone(&post_calls));
        let delayed = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let retry_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    c2.fetch_add(1, Ordering::SeqCst);
                    panic!("delayed warm waiter must reuse completed successor slot");
                };
            let gated = || {
                assert!(delay_h.wait_release(Duration::from_secs(5)).is_ok());
                true
            };
            t2.warm_cookies_with_android_init(
                &clock,
                &s2,
                test_deadline_5s(&clock),
                4,
                &retry_hs,
                &gated,
            )
        });

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 4)
        });
        pre_rel.release();
        assert!(leader.join().expect("leader").is_ok());
        let fast_res = fast.join().expect("fast waiter");
        assert!(lock_recover(&table.inflight)
            .get(&default_sf_key(&key))
            .is_none());
        delay_rel.release();
        let delayed_res = delayed.join().expect("delayed waiter");
        if retry_succeeds {
            assert_eq!(
                fast_res.expect("fast ok").meta.trust_backend,
                TrustBackend::Platform
            );
            let dw = delayed_res.expect("delayed ok");
            assert_eq!(
                (dw.meta.trust_backend, dw.fresh_cookies),
                (TrustBackend::Platform, 7)
            );
        } else {
            assert!(matches!(fast_res, Err(NtsError::KeProtocol { .. })));
            assert!(matches!(delayed_res, Err(NtsError::KeProtocol { .. })));
        }
        assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn warm_cookies_delayed_post_init_waiter_shares_completed_retry_outcome() {
        let _shared = crate::nts::boottime::test_sync::shared();
        run_warm_delayed_post_init_case(true);
        run_warm_delayed_post_init_case(false);
    }

    fn run_checkout_delayed_failed_retry_case(pre_leader_fails: bool) {
        let table = Arc::new(SessionTable::new());
        let host = if pre_leader_fails {
            "sf-co-delay-err.test"
        } else {
            "sf-co-delay-ok.test"
        };
        let spec = spec_4460(host);
        let key = session_key(&spec);
        let (pre_rel, delay_rel) = (BoundedRelease::new(), BoundedRelease::new());
        let (pre_h, delay_h) = (pre_rel.handle(), delay_rel.handle());
        let post_calls = Arc::new(AtomicUsize::new(0));

        let (lt, ls) = (Arc::clone(&table), spec.clone());
        let leader = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let pre_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    assert!(pre_h.wait_release(Duration::from_secs(5)).is_ok());
                    if pre_leader_fails {
                        Err(classify_ke_failure(
                            &KeTrustMode::PlatformWithFallback,
                            unknown_issuer_ke_failure(
                                crate::nts::ke::KeTrustBackend::WebpkiRoots,
                                true,
                            ),
                        ))
                    } else {
                        Ok((
                            pre_init_webpki_session(host, 1, 4),
                            KePhaseTimings::default(),
                        ))
                    }
                };
            run_sf_op(&lt, &clock, &ls, false, &pre_hs, &|| false)
        });
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());

        let (t1, s1, c1) = (Arc::clone(&table), spec.clone(), Arc::clone(&post_calls));
        let fast = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let retry_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    c1.fetch_add(1, Ordering::SeqCst);
                    Err(platform_retry_error())
                };
            run_sf_op(&t1, &clock, &s1, false, &retry_hs, &|| true)
        });

        let (t2, s2, c2) = (Arc::clone(&table), spec.clone(), Arc::clone(&post_calls));
        let delayed = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let ready_calls = AtomicUsize::new(0);
            let retry_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    c2.fetch_add(1, Ordering::SeqCst);
                    panic!("delayed checkout waiter must reuse failed successor slot");
                };
            let gated = || {
                if ready_calls.fetch_add(1, Ordering::SeqCst) == 1 {
                    assert!(delay_h.wait_release(Duration::from_secs(5)).is_ok());
                }
                true
            };
            run_sf_op(&t2, &clock, &s2, false, &retry_hs, &gated)
        });

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 4)
        });
        pre_rel.release();
        assert_eq!(leader.join().expect("leader").is_ok(), !pre_leader_fails);
        let fast_res = fast.join().expect("fast waiter");
        assert!(lock_recover(&table.inflight)
            .get(&default_sf_key(&key))
            .is_none());
        delay_rel.release();
        let delayed_res = delayed.join().expect("delayed waiter");
        for res in [fast_res, delayed_res] {
            assert!(matches!(
                res,
                Err(NtsError::KeProtocol {
                    trust_backend: Some(TrustBackend::Platform),
                    ..
                })
            ));
        }
        assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn checkout_delayed_post_init_waiter_shares_failed_retry_outcome() {
        let _shared = crate::nts::boottime::test_sync::shared();
        run_checkout_delayed_failed_retry_case(false);
        run_checkout_delayed_failed_retry_case(true);
    }

    fn run_sf_op_with_dl(
        table: &SessionTable,
        clock: &SequentialReader,
        spec: &NtsServerSpec,
        dl: BootInstant,
        is_warm: bool,
        hs: &ClassifiedHandshakeFn<'_>,
        is_ready: &dyn Fn() -> bool,
    ) -> Result<TrustBackend, NtsError> {
        if is_warm {
            table
                .warm_cookies_with_android_init(clock, spec, dl, 4, hs, is_ready)
                .map(|w| w.meta.trust_backend)
        } else {
            table
                .checkout_with_android_init(clock, spec, dl, 4, hs, is_ready)
                .map(|(q, _)| q.meta.trust_backend)
        }
    }

    #[test]
    fn handshake_completion_deadline_is_per_caller() {
        use crate::nts::boottime::test_sync;
        let _exclusive = test_sync::exclusive();
        for warm in [false, true] {
            for finish in [1_009, 1_010, 1_011] {
                let table = Arc::new(SessionTable::new());
                let spec = spec_4460("completion.test");
                let now = Arc::new(std::sync::atomic::AtomicI64::new(1_000));
                let release = BoundedRelease::new();
                let gate = release.handle();
                let leader = {
                    let (t, s, n) = (table.clone(), spec.clone(), now.clone());
                    thread::spawn(move || {
                        test_sync::adopt_exclusive();
                        with_scripted_sec_clock(&n, |clock| {
                            run_sf_op_with_dl(
                                &t,
                                clock,
                                &s,
                                deadline_after(clock, Duration::from_secs(10)),
                                warm,
                                &|_, _, _, reporter| {
                                    reporter.unwrap().enter(KeTimeoutPhase::KeRecordIo);
                                    gate.wait_release(Duration::from_secs(5)).unwrap();
                                    let session =
                                        make_test_session_with_cookies(&s.host, 123, 40, 2);
                                    n.store(finish, Ordering::SeqCst);
                                    Ok((session, KePhaseTimings::default()))
                                },
                                &|| true,
                            )
                        })
                    })
                };
                let key = session_key(&spec);
                await_singleflight_state(&table, &key, Duration::from_secs(2), |slot| {
                    slot.is_some()
                });
                let waiter = {
                    let (t, s, n) = (table.clone(), spec.clone(), now.clone());
                    thread::spawn(move || {
                        test_sync::adopt_exclusive();
                        with_scripted_sec_clock(&n, |clock| {
                            run_sf_op_with_dl(
                                &t,
                                clock,
                                &s,
                                deadline_after(clock, Duration::from_secs(20)),
                                warm,
                                &|_, _, _, _| panic!("must share the handshake"),
                                &|| true,
                            )
                        })
                    })
                };
                await_singleflight_state(&table, &key, Duration::from_secs(2), |slot| {
                    slot.is_some_and(|s| Arc::strong_count(s) == 3)
                });
                release.release();
                let result = leader.join().unwrap();
                assert!(matches!(waiter.join().unwrap(), Ok(TrustBackend::Platform)));
                // Warm-ups never draw a cookie. A checkout leader draws one only
                // if it finished in time, and the waiter then draws one of its
                // own, so a late leader must leave its cookie to the waiter.
                let expected_cookies = if warm {
                    2
                } else {
                    usize::from(finish >= 1_010)
                };
                assert_eq!(
                    lock_recover(&table.map)[&default_sf_key(&key)].cookies_remaining(),
                    expected_cookies,
                    "warm={warm} finish={finish}"
                );
                if finish < 1_010 {
                    assert!(matches!(result, Ok(TrustBackend::Platform)));
                } else {
                    assert!(
                        matches!(
                            result,
                            Err(NtsError::Timeout {
                                phase: TimeoutPhase::KeRecordIo,
                                trust_backend: Some(TrustBackend::Platform)
                            })
                        ),
                        "{result:?}"
                    );
                }
            }
        }
    }

    /// One cached-session UDP exchange against a loopback echo. The echoed request
    /// is a client-mode packet, so a receipt the guard accepts fails parsing, the
    /// query goes back to receiving, and once the socket times out it reports that
    /// `NtpProtocol`. The strict clock is a pure function of its read index: it
    /// stays at the anchor until the `expire_from`-th read, then reads
    /// `receipt_us` past it. The echo handler never touches the clock, so it
    /// cannot expire the budget before the socket re-arms. Returns the outcome and
    /// how many strict reads the call made.
    fn udp_receipt_probe(
        receipt_us: i64,
        expire_from: usize,
    ) -> (Result<NtsTimeSample, NtsError>, usize) {
        use crate::nts::boottime::{with_raw_override, RawSample};
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let addr = server.local_addr().unwrap();
        let spec = test_spec(addr.ip().to_string(), addr.port());
        let table = SessionTable::new();
        let mut session = make_test_session_with_cookies(&spec.host, spec.port, 42, 1);
        let handler = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            if let Ok((len, src)) = server.recv_from(&mut buf) {
                server.send_to(&buf[..len], src).unwrap();
            }
        });
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = reads.clone();
        let result = with_raw_override(
            move || {
                let us = if counted.fetch_add(1, Ordering::SeqCst) + 1 >= expire_from {
                    receipt_us
                } else {
                    0
                };
                Ok(RawSample::Linux {
                    sec: 1_000,
                    nsec: us * 1_000,
                })
            },
            || {
                session.atime = SequentialReader::bind().instant().unwrap();
                lock_recover(&table.map).insert(SessionKey::unpinned(&session_key(&spec)), session);
                nts_query_inner_using(
                    &table,
                    spec,
                    50,
                    64,
                    HandshakePolicy::standard(KeTrustMode::BundledOnly),
                    false,
                    None,
                    move |_, _| Ok(vec![addr]),
                )
            },
        );
        handler.join().unwrap();
        (result, reads.load(Ordering::SeqCst))
    }

    #[test]
    fn udp_completion_deadline_precedes_response_parsing() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        // Calibrate on a clock that never advances: the parser rejects the echo and
        // the query re-arms the socket for the next datagram, so the receipt stamp
        // is the read before the last one.
        let (calm, calm_reads) = udp_receipt_probe(0, usize::MAX);
        let receipt_read = calm_reads - 1;
        assert!(
            matches!(calm, Err(NtsError::NtpProtocol { .. })),
            "{calm:?}"
        );
        // The 50 ms budget is also the suspend-in-flight tolerance, so the last
        // on-time receipt (1 us short) is still accepted.
        for (receipt_us, late) in [(49_999, false), (50_000, true), (50_001, true)] {
            let (result, reads) = udp_receipt_probe(receipt_us, receipt_read);
            assert_eq!(
                reads,
                receipt_read + usize::from(!late),
                "{receipt_us} us: the receipt read must be the one that moved the clock, \
             and only an on-time receipt goes back to receiving"
            );
            if late {
                assert!(
                    matches!(
                        result,
                        Err(NtsError::Timeout {
                            phase: TimeoutPhase::Ntp,
                            trust_backend: Some(TrustBackend::Platform)
                        })
                    ),
                    "{receipt_us} us: {result:?}"
                );
            } else {
                assert!(
                    matches!(result, Err(NtsError::NtpProtocol { .. })),
                    "{receipt_us} us: {result:?}"
                );
            }
        }
    }

    fn spawn_expiring_retry_waiter(
        table: Arc<SessionTable>,
        spec: NtsServerSpec,
        now_sec: Arc<std::sync::atomic::AtomicI64>,
        is_warm: bool,
    ) -> std::thread::JoinHandle<Result<TrustBackend, NtsError>> {
        std::thread::spawn(move || {
            crate::nts::boottime::test_sync::adopt_exclusive();
            with_scripted_sec_clock(&now_sec, |clock| {
                let dl = clock
                    .instant()
                    .unwrap()
                    .checked_add(Duration::from_secs(2))
                    .unwrap();
                let (calls, trigger_idx) = (AtomicUsize::new(0), usize::from(!is_warm));
                let expire_on_wake = || {
                    if calls.fetch_add(1, Ordering::SeqCst) == trigger_idx {
                        now_sec.store(1_005, Ordering::SeqCst);
                    }
                    true
                };
                let panic_hs =
                    |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                        panic!("expired retry leader must not invoke handshake");
                    };
                run_sf_op_with_dl(
                    &table,
                    clock,
                    &spec,
                    dl,
                    is_warm,
                    &panic_hs,
                    &expire_on_wake,
                )
            })
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test thread spawner bundling table, spec, scripted clock, gate handle, and assertion counters"
    )]
    fn spawn_delayed_replacement_waiter(
        table: Arc<SessionTable>,
        spec: NtsServerSpec,
        host: &'static str,
        now_sec: Arc<std::sync::atomic::AtomicI64>,
        post_calls: Arc<AtomicUsize>,
        h: ReleaseHandle,
        is_warm: bool,
        can_run: bool,
    ) -> std::thread::JoinHandle<Result<TrustBackend, NtsError>> {
        std::thread::spawn(move || {
            crate::nts::boottime::test_sync::adopt_exclusive();
            with_scripted_sec_clock(&now_sec, |clock| {
                let dl = clock
                    .instant()
                    .unwrap()
                    .checked_add(Duration::from_secs(60))
                    .unwrap();
                let (calls, gate_idx) = (AtomicUsize::new(0), usize::from(!is_warm));
                let gated = || {
                    if calls.fetch_add(1, Ordering::SeqCst) == gate_idx {
                        assert!(h.wait_release(Duration::from_secs(5)).is_ok());
                    }
                    true
                };
                let hs =
                    |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                        post_calls.fetch_add(1, Ordering::SeqCst);
                        assert!(
                            can_run,
                            "second delayed waiter must share replacement outcome"
                        );
                        Ok((platform_session(host, 2, 6), KePhaseTimings::default()))
                    };
                run_sf_op_with_dl(&table, clock, &spec, dl, is_warm, &hs, &gated)
            })
        })
    }

    fn run_expired_successor_replacement_case(is_warm: bool) {
        let host = if is_warm {
            "sf-expired-succ-warm.test"
        } else {
            "sf-expired-succ-co.test"
        };
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460(host);
        let key = session_key(&spec);
        let now_sec = Arc::new(std::sync::atomic::AtomicI64::new(1_000));
        let (pre_rel, w2_rel, w3_rel) = (
            BoundedRelease::new(),
            BoundedRelease::new(),
            BoundedRelease::new(),
        );
        let (w2_h, w3_h) = (w2_rel.handle(), w3_rel.handle());
        let post_calls = Arc::new(AtomicUsize::new(0));

        let leader = spawn_scripted_pre_init_leader(
            Arc::clone(&table),
            spec.clone(),
            host,
            Arc::clone(&now_sec),
            pre_rel.handle(),
            is_warm,
        );
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());

        let expired_w1 = spawn_expiring_retry_waiter(
            Arc::clone(&table),
            spec.clone(),
            Arc::clone(&now_sec),
            is_warm,
        );
        let w2 = spawn_delayed_replacement_waiter(
            Arc::clone(&table),
            spec.clone(),
            host,
            Arc::clone(&now_sec),
            Arc::clone(&post_calls),
            w2_h,
            is_warm,
            true,
        );
        let w3 = spawn_delayed_replacement_waiter(
            Arc::clone(&table),
            spec.clone(),
            host,
            Arc::clone(&now_sec),
            Arc::clone(&post_calls),
            w3_h,
            is_warm,
            false,
        );

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 5)
        });
        pre_rel.release();
        assert!(leader.join().expect("leader").is_ok());
        assert!(matches!(
            expired_w1.join().expect("w1"),
            Err(NtsError::Timeout {
                phase: TimeoutPhase::DnsTimeout,
                trust_backend: None,
            })
        ));
        assert_eq!(post_calls.load(Ordering::SeqCst), 0);
        w2_rel.release();
        assert_eq!(
            w2.join().expect("w2").expect("w2 replaces expired"),
            TrustBackend::Platform
        );
        w3_rel.release();
        assert_eq!(
            w3.join().expect("w3").expect("w3 shares replacement"),
            TrustBackend::Platform
        );
        assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn expired_retry_leader_no_attempt_successor_is_replaced_by_eligible_waiter() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        run_expired_successor_replacement_case(false);
        run_expired_successor_replacement_case(true);
    }

    #[test]
    fn delayed_waiter_adopts_independent_active_leader_as_shared_successor() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = Arc::new(SessionTable::new());
        let host = "sf-adopt-active.test";
        let spec = spec_4460(host);
        let key = session_key(&spec);
        let (pre_rel, w1_rel) = (BoundedRelease::new(), BoundedRelease::new());
        let (active_rel, w2_rel) = (BoundedRelease::new(), BoundedRelease::new());
        let (pre_h, active_h) = (pre_rel.handle(), active_rel.handle());
        let post_calls = Arc::new(AtomicUsize::new(0));
        let spawn_leader = |gate: ReleaseHandle, pre: bool| {
            let (t, s, c) = (Arc::clone(&table), spec.clone(), Arc::clone(&post_calls));
            std::thread::spawn(move || {
                let clock = SequentialReader::bind();
                let hs =
                    |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                        if !pre {
                            c.fetch_add(1, Ordering::SeqCst);
                        }
                        assert!(gate.wait_release(Duration::from_secs(5)).is_ok());
                        let sess = if pre {
                            pre_init_webpki_session(host, 1, 3)
                        } else {
                            platform_session(host, 2, 6)
                        };
                        Ok((sess, KePhaseTimings::default()))
                    };
                let dl = test_deadline_5s(&clock);
                t.warm_cookies_with_android_init(&clock, &s, dl, 4, &hs, &|| !pre)
            })
        };
        let spawn_waiter = |gate: ReleaseHandle| {
            let (t, s, c) = (Arc::clone(&table), spec.clone(), Arc::clone(&post_calls));
            std::thread::spawn(move || {
                let clock = SequentialReader::bind();
                let hs =
                    |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                        c.fetch_add(1, Ordering::SeqCst);
                        panic!("waiter must adopt independent active leader");
                    };
                let gated = || {
                    assert!(gate.wait_release(Duration::from_secs(5)).is_ok());
                    true
                };
                let dl = test_deadline_5s(&clock);
                t.warm_cookies_with_android_init(&clock, &s, dl, 4, &hs, &gated)
            })
        };

        let leader = spawn_leader(pre_h, true);
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());
        let (w1, w2) = (spawn_waiter(w1_rel.handle()), spawn_waiter(w2_rel.handle()));
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 4)
        });
        pre_rel.release();
        assert!(leader.join().expect("pre leader").is_ok());
        assert!(lock_recover(&table.inflight)
            .get(&default_sf_key(&key))
            .is_none());

        // Start an independent post-bootstrap leader while both waiters are gated.
        let active_leader = spawn_leader(active_h, false);
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());
        // Release w1 so it adopts `active_leader`'s slot onto `prev.post_init_successor`.
        w1_rel.release();
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 4)
        });
        active_rel.release();
        assert_eq!(
            active_leader
                .join()
                .expect("active")
                .expect("ok")
                .fresh_cookies,
            6
        );
        assert_eq!(w1.join().expect("w1").expect("adopted ok").fresh_cookies, 6);
        assert!(lock_recover(&table.inflight)
            .get(&default_sf_key(&key))
            .is_none());
        // Release w2 after the adopted slot left `inflight`; it must still reuse it.
        w2_rel.release();
        let w2_res = w2.join().expect("w2").expect("delayed adopted ok");
        assert_eq!(
            (w2_res.meta.trust_backend, w2_res.fresh_cookies),
            (TrustBackend::Platform, 6)
        );
        assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn platform_only_pre_init_unavailable_retries_on_checkout_and_warm_cookies() {
        let _shared = crate::nts::boottime::test_sync::shared();
        for is_warm in [false, true] {
            let table = Arc::new(SessionTable::new());
            let host = if is_warm {
                "sf-po-unavail-warm.test"
            } else {
                "sf-po-unavail-co.test"
            };
            let spec = spec_4460(host);
            let key = session_key(&spec);
            let pre_rel = BoundedRelease::new();
            let pre_h = pre_rel.handle();
            let post_calls = Arc::new(AtomicUsize::new(0));

            let (lt, ls) = (Arc::clone(&table), spec.clone());
            let leader = std::thread::spawn(move || {
                let clock = SequentialReader::bind();
                let pre_hs = |_: &NtsServerSpec,
                              _: BootInstant,
                              _: usize,
                              _: Option<&PhaseReporter>| {
                    assert!(pre_h.wait_release(Duration::from_secs(5)).is_ok());
                    Err(classify_ke_failure(
                        &KeTrustMode::PlatformOnly,
                        KeFailure::with_backend_and_uninit_jni(
                            KeError::TrustBackendUnavailable("Android JNI not initialized".into()),
                            None,
                            true,
                        ),
                    ))
                };
                run_sf_op(&lt, &clock, &ls, is_warm, &pre_hs, &|| false)
            });
            await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());

            let (wt, ws, wc) = (Arc::clone(&table), spec.clone(), Arc::clone(&post_calls));
            let waiter = std::thread::spawn(move || {
                let clock = SequentialReader::bind();
                let post_hs =
                    |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                        wc.fetch_add(1, Ordering::SeqCst);
                        Ok((platform_session(host, 2, 5), KePhaseTimings::default()))
                    };
                run_sf_op(&wt, &clock, &ws, is_warm, &post_hs, &|| true)
            });
            await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
                slot.is_some_and(|s| Arc::strong_count(s) >= 3)
            });
            pre_rel.release();

            assert!(matches!(
                leader.join().expect("leader"),
                Err(NtsError::TrustBackendUnavailable(_))
            ));
            assert_eq!(
                waiter
                    .join()
                    .expect("waiter")
                    .expect("PlatformOnly waiter retries"),
                TrustBackend::Platform
            );
            assert_eq!(post_calls.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn checkout_false_to_true_readiness_transition_links_successor_for_delayed_sibling() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = Arc::new(SessionTable::new());
        let host = "sf-false-to-true.test";
        let spec = spec_4460(host);
        let key = session_key(&spec);
        let (pre_rel, delay_rel) = (BoundedRelease::new(), BoundedRelease::new());
        let (pre_h, delay_h) = (pre_rel.handle(), delay_rel.handle());
        let post_calls = Arc::new(AtomicUsize::new(0));

        let (lt, ls) = (Arc::clone(&table), spec.clone());
        let leader = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let pre_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    assert!(pre_h.wait_release(Duration::from_secs(5)).is_ok());
                    Ok((
                        pre_init_webpki_session(host, 1, 4),
                        KePhaseTimings::default(),
                    ))
                };
            lt.checkout_with_android_init(
                &clock,
                &ls,
                test_deadline_5s(&clock),
                4,
                &pre_hs,
                &|| false,
            )
        });
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());

        // Waiter 1 sees `false` in initial Phase A (call 0), then `true` in the
        // post-wake Phase A pass (call 1+), retiring the pre-init session and
        // running a failing retry that must still link onto `S0.post_init_successor`.
        let (t1, s1, c1) = (Arc::clone(&table), spec.clone(), Arc::clone(&post_calls));
        let transitioning_w1 = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let calls = AtomicUsize::new(0);
            let flip_before_cache_pass = || calls.fetch_add(1, Ordering::SeqCst) >= 1;
            let retry_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    c1.fetch_add(1, Ordering::SeqCst);
                    Err(platform_retry_error())
                };
            t1.checkout_with_android_init(
                &clock,
                &s1,
                test_deadline_5s(&clock),
                4,
                &retry_hs,
                &flip_before_cache_pass,
            )
        });

        // Delayed sibling W2 wakes after W1's failed retry has already left `inflight`.
        let (t2, s2, c2) = (Arc::clone(&table), spec.clone(), Arc::clone(&post_calls));
        let delayed_w2 = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let calls = AtomicUsize::new(0);
            let gated = || {
                if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                    assert!(delay_h.wait_release(Duration::from_secs(5)).is_ok());
                }
                true
            };
            let panic_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    c2.fetch_add(1, Ordering::SeqCst);
                    panic!("delayed sibling must share failed retry from false->true transition");
                };
            t2.checkout_with_android_init(
                &clock,
                &s2,
                test_deadline_5s(&clock),
                4,
                &panic_hs,
                &gated,
            )
        });

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 4)
        });
        pre_rel.release();
        assert!(leader.join().expect("leader").is_ok());
        let w1_res = transitioning_w1.join().expect("w1");
        assert!(lock_recover(&table.inflight)
            .get(&default_sf_key(&key))
            .is_none());
        delay_rel.release();
        let w2_res = delayed_w2.join().expect("w2");
        for res in [w1_res, w2_res] {
            assert!(matches!(
                res,
                Err(NtsError::KeProtocol {
                    trust_backend: Some(TrustBackend::Platform),
                    ..
                })
            ));
        }
        assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    }

    fn spawn_gated_expiring_leader(
        table: Arc<SessionTable>,
        spec: NtsServerSpec,
        now_sec: Arc<std::sync::atomic::AtomicI64>,
        expire_gate: ReleaseHandle,
        is_warm: bool,
    ) -> std::thread::JoinHandle<Result<TrustBackend, NtsError>> {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};
        std::thread::spawn(move || {
            test_sync::adopt_exclusive();
            let phase_b_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let clk_flag = Arc::clone(&phase_b_ready);
            let clk_sec = Arc::clone(&now_sec);
            let post_ready_reads = AtomicUsize::new(0);
            let gate_read_idx = usize::from(!is_warm);
            with_raw_override(
                move || {
                    if clk_flag.load(Ordering::SeqCst)
                        && post_ready_reads.fetch_add(1, Ordering::SeqCst) == gate_read_idx
                    {
                        assert!(expire_gate.wait_release(Duration::from_secs(5)).is_ok());
                        clk_sec.store(1_005, Ordering::SeqCst);
                    }
                    Ok(RawSample::Linux {
                        sec: clk_sec.load(Ordering::SeqCst),
                        nsec: 0,
                    })
                },
                move || {
                    let clock = SequentialReader::bind();
                    let dl = clock
                        .instant()
                        .unwrap()
                        .checked_add(Duration::from_secs(2))
                        .unwrap();
                    let (calls, trigger_idx) = (AtomicUsize::new(0), usize::from(!is_warm));
                    let ready = || {
                        if calls.fetch_add(1, Ordering::SeqCst) == trigger_idx {
                            phase_b_ready.store(true, Ordering::SeqCst);
                        }
                        true
                    };
                    let panic_hs =
                        |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                            panic!("expired retry leader must not invoke handshake");
                        };
                    run_sf_op_with_dl(&table, &clock, &spec, dl, is_warm, &panic_hs, &ready)
                },
            )
        })
    }

    fn spawn_scripted_pre_init_leader(
        table: Arc<SessionTable>,
        spec: NtsServerSpec,
        host: &'static str,
        now_sec: Arc<std::sync::atomic::AtomicI64>,
        pre_gate: ReleaseHandle,
        is_warm: bool,
    ) -> std::thread::JoinHandle<Result<TrustBackend, NtsError>> {
        use crate::nts::boottime::test_sync;
        std::thread::spawn(move || {
            test_sync::adopt_exclusive();
            with_scripted_sec_clock(&now_sec, |clock| {
                let dl = clock
                    .instant()
                    .unwrap()
                    .checked_add(Duration::from_secs(60))
                    .unwrap();
                let pre_hs =
                    |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                        assert!(pre_gate.wait_release(Duration::from_secs(5)).is_ok());
                        Ok((
                            pre_init_webpki_session(host, 1, 4),
                            KePhaseTimings::default(),
                        ))
                    };
                run_sf_op_with_dl(&table, clock, &spec, dl, is_warm, &pre_hs, &|| false)
            })
        })
    }

    #[derive(Clone, Copy)]
    enum JoinedSlotExpiryMode {
        AttachedWaiter,
        DirectCaller,
    }

    fn run_joined_slot_expiry_case(is_warm: bool, mode: JoinedSlotExpiryMode) {
        let host = match (mode, is_warm) {
            (JoinedSlotExpiryMode::AttachedWaiter, false) => "sf-joined-exp-co.test",
            (JoinedSlotExpiryMode::AttachedWaiter, true) => "sf-joined-exp-warm.test",
            (JoinedSlotExpiryMode::DirectCaller, false) => "sf-direct-retry-exp-co.test",
            (JoinedSlotExpiryMode::DirectCaller, true) => "sf-direct-retry-exp-warm.test",
        };
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460(host);
        let key = session_key(&spec);
        let now_sec = Arc::new(std::sync::atomic::AtomicI64::new(1_000));
        let (pre_rel, expire_rel, w2_rel, w3_rel) = (
            BoundedRelease::new(),
            BoundedRelease::new(),
            BoundedRelease::new(),
            BoundedRelease::new(),
        );
        let post_calls = Arc::new(AtomicUsize::new(0));
        let spawn_waiter = |rel: &BoundedRelease, can_run| {
            spawn_delayed_replacement_waiter(
                Arc::clone(&table),
                spec.clone(),
                host,
                Arc::clone(&now_sec),
                Arc::clone(&post_calls),
                rel.handle(),
                is_warm,
                can_run,
            )
        };

        let leader = spawn_scripted_pre_init_leader(
            Arc::clone(&table),
            spec.clone(),
            host,
            Arc::clone(&now_sec),
            pre_rel.handle(),
            is_warm,
        );
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());
        let pre_slot_ptr = {
            let g = lock_recover(&table.inflight);
            Arc::as_ptr(g.get(&default_sf_key(&key)).expect("pre slot")) as usize
        };
        let w1 = spawn_gated_expiring_leader(
            Arc::clone(&table),
            spec.clone(),
            Arc::clone(&now_sec),
            expire_rel.handle(),
            is_warm,
        );
        let attached_w2 = matches!(mode, JoinedSlotExpiryMode::AttachedWaiter)
            .then(|| spawn_waiter(&w2_rel, true));
        let w3 = spawn_waiter(&w3_rel, false);
        let pre_count = if attached_w2.is_some() { 5 } else { 4 };
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= pre_count)
        });
        pre_rel.release();
        assert!(leader.join().expect("leader").is_ok());
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| (Arc::as_ptr(s) as usize) != pre_slot_ptr)
        });
        let recoverer = if let Some(w2) = attached_w2 {
            w2_rel.release();
            w2
        } else {
            spawn_direct_post_init_caller(
                Arc::clone(&table),
                spec.clone(),
                host,
                Arc::clone(&now_sec),
                Arc::clone(&post_calls),
                is_warm,
            )
        };
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| {
                (Arc::as_ptr(s) as usize) != pre_slot_ptr && Arc::strong_count(s) >= 4
            })
        });
        expire_rel.release();
        assert!(matches!(
            w1.join().expect("w1"),
            Err(NtsError::Timeout {
                phase: TimeoutPhase::DnsTimeout,
                trust_backend: None,
            })
        ));
        assert_eq!(
            recoverer.join().expect("recoverer").expect("recovers"),
            TrustBackend::Platform
        );
        assert!(lock_recover(&table.inflight)
            .get(&default_sf_key(&key))
            .is_none());
        w3_rel.release();
        assert_eq!(
            w3.join().expect("w3").expect("shares replacement"),
            TrustBackend::Platform
        );
        assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn joined_waiter_recovers_when_attached_successor_expires_before_handshake() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        run_joined_slot_expiry_case(false, JoinedSlotExpiryMode::AttachedWaiter);
        run_joined_slot_expiry_case(true, JoinedSlotExpiryMode::AttachedWaiter);
    }

    #[test]
    fn checkout_drained_pre_init_cache_miss_links_successor_when_init_finishes_after_phase_a() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = Arc::new(SessionTable::new());
        let host = "sf-drained-after-phase-a.test";
        let spec = spec_4460(host);
        let key = session_key(&spec);
        let (pre_rel, delay_rel) = (BoundedRelease::new(), BoundedRelease::new());
        let (pre_h, delay_h) = (pre_rel.handle(), delay_rel.handle());
        let post_calls = Arc::new(AtomicUsize::new(0));
        let init_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));

        // Pre-bootstrap leader installs a 1-cookie session and consumes that single
        // cookie itself, leaving the cache drained for woken waiters.
        let (lt, ls) = (Arc::clone(&table), spec.clone());
        let leader = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let pre_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    assert!(pre_h.wait_release(Duration::from_secs(5)).is_ok());
                    Ok((
                        pre_init_webpki_session(host, 1, 1),
                        KePhaseTimings::default(),
                    ))
                };
            run_sf_op(&lt, &clock, &ls, false, &pre_hs, &|| false)
        });
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());

        // Waiter 1 sees `false` in BOTH Phase A probes (misses the drained cookie
        // cache), then JNI initialization completes *after* Phase A before W1's
        // failing handshake runs. Because W1 preserved its origin slot across the
        // drained cache miss, W1's slot is still linked onto `S0.post_init_successor`.
        let (t1, s1, c1, ir1) = (
            Arc::clone(&table),
            spec.clone(),
            Arc::clone(&post_calls),
            Arc::clone(&init_ready),
        );
        let draining_w1 = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let ready = || ir1.load(Ordering::SeqCst);
            let retry_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    ir1.store(true, Ordering::SeqCst);
                    c1.fetch_add(1, Ordering::SeqCst);
                    Err(platform_retry_error())
                };
            run_sf_op(&t1, &clock, &s1, false, &retry_hs, &ready)
        });

        // Delayed sibling W2 wakes after W1's failed attempt has completed and
        // observes `init_ready == true`; it must share W1's linked outcome rather
        // than starting a duplicate handshake.
        let (t2, s2, c2, ir2) = (
            Arc::clone(&table),
            spec.clone(),
            Arc::clone(&post_calls),
            Arc::clone(&init_ready),
        );
        let delayed_w2 = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let calls = AtomicUsize::new(0);
            let gated = || {
                if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                    assert!(delay_h.wait_release(Duration::from_secs(5)).is_ok());
                }
                ir2.load(Ordering::SeqCst)
            };
            let panic_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    c2.fetch_add(1, Ordering::SeqCst);
                    panic!(
                    "delayed sibling must share failed attempt linked across drained cache miss"
                );
                };
            run_sf_op(&t2, &clock, &s2, false, &panic_hs, &gated)
        });

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 4)
        });
        pre_rel.release();
        assert!(leader.join().expect("leader").is_ok());
        let w1_res = draining_w1.join().expect("w1");
        assert!(init_ready.load(Ordering::SeqCst));
        assert!(lock_recover(&table.inflight)
            .get(&default_sf_key(&key))
            .is_none());
        delay_rel.release();
        let w2_res = delayed_w2.join().expect("w2");
        for res in [w1_res, w2_res] {
            assert!(matches!(
                res,
                Err(NtsError::KeProtocol {
                    trust_backend: Some(TrustBackend::Platform),
                    ..
                })
            ));
        }
        assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn loopback_uninit_android_jni_provenance_propagates_to_session_retirement() {
        use crate::nts::aead::KEY_LEN_SIV_512;
        use crate::nts::ke::tests::loopback_preferred_aeads::{
            spawn_ke_server_with_config, test_ca_der, test_leaf_der, test_leaf_key_der,
            TestKeServerConfig, TEST_VERIFY_TIME_MS,
        };
        use crate::nts::ke::{
            build_tls_config_with_policy, nts_crypto_provider, perform_handshake_with_tls_builder,
            CustomRootsBytes, KeTrustBackend, KeTrustMode, OFFERED_AEAD_IDS,
        };
        use crate::nts::records::aead::AES_SIV_CMAC_512;

        let _shared = crate::nts::boottime::test_sync::shared();
        let clock = SequentialReader::bind();
        let policy = HandshakePolicy::standard(KeTrustMode::PlatformWithFallback);
        let (ok_port, ok_server) = spawn_ke_server_with_config(TestKeServerConfig {
            provider: nts_crypto_provider(),
            leaf_der_bytes: test_leaf_der(),
            leaf_key_bytes: test_leaf_key_der(),
            expected_offered_aeads: OFFERED_AEAD_IDS,
            selected_aead_id: AES_SIV_CMAC_512,
            expected_key_len: KEY_LEN_SIV_512,
            server_cookie: vec![0xAA; 16],
            ntp_port: None,
        });
        let ok_spec = test_spec("127.0.0.1", ok_port);
        let table = SessionTable::new();
        let hs_calls = AtomicUsize::new(0);
        let init_ready = std::sync::atomic::AtomicBool::new(false);
        let do_hs = |s: &NtsServerSpec,
                     dl: BootInstant,
                     cap: usize,
                     rep: Option<&PhaseReporter>|
         -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
            if hs_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                let (mut session, timings) = establish_session_with_handshake(
                    &clock,
                    s,
                    dl,
                    cap,
                    policy.clone(),
                    None,
                    rep,
                    |req, clk| {
                        let mut loopback_req = req.clone();
                        loopback_req.deadline = None;
                        let test_time = VerificationTimePolicy::Exact(UnixTime::since_unix_epoch(
                            Duration::from_millis(TEST_VERIFY_TIME_MS as u64),
                        ));
                        let outcome =
                            perform_handshake_with_tls_builder(&loopback_req, clk, |_, cp, _| {
                                let mut build = build_tls_config_with_policy(
                                    KeTrustMode::Custom(CustomRootsBytes::new(test_ca_der())),
                                    cp,
                                    Some(test_time),
                                )?;
                                build.initial_backend = KeTrustBackend::WebpkiRoots;
                                build.fallback_due_to_uninit_android_jni = true;
                                Ok(build)
                            })?;
                        assert!(outcome.fallback_due_to_uninit_android_jni);
                        Ok(outcome)
                    },
                )?;
                assert!(session.retire_on_android_platform_init);
                session.jar.put_many(vec![Zeroizing::new(vec![0xBB; 16])]);
                Ok((session, timings))
            } else {
                Ok((platform_session(&s.host, 2, 4), KePhaseTimings::default()))
            }
        };
        let checkout_now = || {
            let dl = test_deadline_5s(&clock);
            table.checkout_with_android_init(&clock, &ok_spec, dl, 4, &do_hs, &|| {
                init_ready.load(Ordering::SeqCst)
            })
        };
        let (ctx1, _) = checkout_now().expect("pre-init loopback checkout");
        assert_eq!(ctx1.meta.trust_backend, TrustBackend::WebpkiRoots);
        ok_server.join().expect("ok loopback server");

        // Pre-init follow-up MUST hit cache (proves retirement, not policy miss).
        let (ctx_cached, _) = checkout_now().expect("pre-init follow-up checkout hits cache");
        assert_eq!(ctx_cached.meta.trust_backend, TrustBackend::WebpkiRoots);
        assert_eq!(hs_calls.load(Ordering::SeqCst), 1);

        // Replenish one cookie so post-init checkout has a non-empty jar to retire.
        let extra = vec![Zeroizing::new(vec![0xCC; 16])];
        table.deposit_cookies(&session_key(&ok_spec), ctx1.session_generation, extra);

        init_ready.store(true, Ordering::SeqCst);
        let (ctx2, _) =
            checkout_now().expect("post-init checkout retires loopback pre-init session");
        assert_eq!(ctx2.meta.trust_backend, TrustBackend::Platform);
        assert_eq!(hs_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn loopback_uninit_android_jni_provenance_propagates_to_retry_classification() {
        use crate::nts::ke::tests::loopback_preferred_aeads::{
            spawn_reject_ke_server, test_mldsa44_ca_der, TEST_VERIFY_TIME_MS,
        };
        use crate::nts::ke::{
            build_tls_config_with_policy, perform_handshake_with_tls_builder, CustomRootsBytes,
            KeTrustBackend, KeTrustMode,
        };

        let _shared = crate::nts::boottime::test_sync::shared();
        let clock = SequentialReader::bind();
        let policy = HandshakePolicy::standard(KeTrustMode::PlatformWithFallback);
        for uninit_jni in [true, false] {
            let (rej_port, rej_server) = spawn_reject_ke_server();
            let rej_spec = test_spec("127.0.0.1", rej_port);
            let slot_err = establish_session_with_handshake(
                &clock,
                &rej_spec,
                test_deadline_5s(&clock),
                4,
                policy.clone(),
                Some(VerificationTimePolicy::Exact(UnixTime::since_unix_epoch(
                    Duration::from_millis(TEST_VERIFY_TIME_MS as u64),
                ))),
                None,
                |req, clk| {
                    let mut loopback_req = req.clone();
                    loopback_req.deadline = None;
                    let err =
                        perform_handshake_with_tls_builder(&loopback_req, clk, |_, cp, vt| {
                            let mut build = build_tls_config_with_policy(
                                KeTrustMode::Custom(CustomRootsBytes::new(test_mldsa44_ca_der())),
                                cp,
                                vt,
                            )?;
                            build.initial_backend = KeTrustBackend::WebpkiRoots;
                            build.fallback_due_to_uninit_android_jni = uninit_jni;
                            Ok(build)
                        })
                        .expect_err("mismatched CA must fail loopback TLS verification");
                    assert_eq!(err.due_to_uninit_android_jni, uninit_jni);
                    assert!(err.error.is_unknown_issuer_error());
                    Err(err)
                },
            )
            .err()
            .expect("establish_session must surface loopback TLS failure");
            assert_eq!(
                slot_err.kind == SlotFailureKind::RetryOnAndroidInit,
                uninit_jni
            );
            assert!(matches!(
                slot_err.error,
                NtsError::KeProtocol {
                    trust_backend: Some(TrustBackend::WebpkiRoots),
                    ..
                }
            ));
            rej_server.join().expect("reject loopback server");
        }
    }

    #[test]
    fn checkout_never_ready_waiter_does_not_reuse_completed_successor_error() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = Arc::new(SessionTable::new());
        let host = "sf-never-ready.test";
        let spec = spec_4460(host);
        let key = session_key(&spec);
        let (pre_rel, delay_rel) = (BoundedRelease::new(), BoundedRelease::new());
        let (pre_h, delay_h) = (pre_rel.handle(), delay_rel.handle());
        let attempt_calls = Arc::new(AtomicUsize::new(0));

        // Pre-bootstrap leader installs a 1-cookie session and consumes it, leaving the cache drained.
        let (lt, ls) = (Arc::clone(&table), spec.clone());
        let leader = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let pre_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    assert!(pre_h.wait_release(Duration::from_secs(5)).is_ok());
                    Ok((
                        pre_init_webpki_session(host, 1, 1),
                        KePhaseTimings::default(),
                    ))
                };
            lt.checkout_with_android_init(
                &clock,
                &ls,
                test_deadline_5s(&clock),
                4,
                &pre_hs,
                &|| false,
            )
        });
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());

        // Waiter 1 misses the drained cache while JNI readiness remains `false`
        // and fails with a shorter-deadline timeout on its follow-up handshake.
        let (t1, s1, c1) = (Arc::clone(&table), spec.clone(), Arc::clone(&attempt_calls));
        let failing_w1 = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let timeout_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    c1.fetch_add(1, Ordering::SeqCst);
                    Err(HandshakeSlotErr::non_retriable(NtsError::Timeout {
                        phase: TimeoutPhase::Connect,
                        trust_backend: Some(TrustBackend::WebpkiRoots),
                    }))
                };
            t1.checkout_with_android_init(
                &clock,
                &s1,
                test_deadline_5s(&clock),
                4,
                &timeout_hs,
                &|| false,
            )
        });

        // Delayed sibling W2 still observes `false` after W1 completes; it must NOT
        // reuse W1's completed timeout error and instead runs its own handshake.
        let (t2, s2, c2) = (Arc::clone(&table), spec.clone(), Arc::clone(&attempt_calls));
        let delayed_w2 = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let calls = AtomicUsize::new(0);
            let gated_false = || {
                if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                    assert!(delay_h.wait_release(Duration::from_secs(5)).is_ok());
                }
                false
            };
            let ok_hs = |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                c2.fetch_add(1, Ordering::SeqCst);
                Ok((
                    pre_init_webpki_session(host, 2, 4),
                    KePhaseTimings::default(),
                ))
            };
            t2.checkout_with_android_init(
                &clock,
                &s2,
                test_deadline_5s(&clock),
                4,
                &ok_hs,
                &gated_false,
            )
        });

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 4)
        });
        pre_rel.release();
        assert!(leader.join().expect("leader").is_ok());
        assert!(matches!(
            failing_w1.join().expect("w1"),
            Err(NtsError::Timeout {
                phase: TimeoutPhase::Connect,
                trust_backend: Some(TrustBackend::WebpkiRoots),
            })
        ));
        assert!(lock_recover(&table.inflight)
            .get(&default_sf_key(&key))
            .is_none());
        delay_rel.release();
        let (ctx2, _) = delayed_w2
            .join()
            .expect("w2")
            .expect("never-ready sibling runs its own handshake instead of inheriting timeout");
        assert_eq!(ctx2.meta.trust_backend, TrustBackend::WebpkiRoots);
        assert_eq!(attempt_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn checkout_post_init_waiter_replaces_completed_pre_init_error_successor() {
        use crate::nts::ke::{KeError, KeFailure, KeTimeoutPhase, KeTrustBackend, KeTrustMode};

        let _shared = crate::nts::boottime::test_sync::shared();
        let table = Arc::new(SessionTable::new());
        let host = "sf-pre-init-err-succ.test";
        let spec = spec_4460(host);
        let key = session_key(&spec);
        let (pre_rel, delay_rel) = (BoundedRelease::new(), BoundedRelease::new());
        let (pre_h, delay_h) = (pre_rel.handle(), delay_rel.handle());
        let init_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let post_calls = Arc::new(AtomicUsize::new(0));

        let (lt, ls) = (Arc::clone(&table), spec.clone());
        let leader = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let pre_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    assert!(pre_h.wait_release(Duration::from_secs(5)).is_ok());
                    Ok((
                        pre_init_webpki_session(host, 1, 1),
                        KePhaseTimings::default(),
                    ))
                };
            run_sf_op(&lt, &clock, &ls, false, &pre_hs, &|| false)
        });
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());

        // Waiter 1 misses the drained cache BEFORE JNI init and fails with a
        // pre-bootstrap Connect timeout (`pre_android_init == true`).
        let (t1, s1) = (Arc::clone(&table), spec.clone());
        let pre_init_w1 = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let pre_timeout_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    Err(classify_ke_failure(
                        &KeTrustMode::PlatformWithFallback,
                        KeFailure::with_backend_and_uninit_jni(
                            KeError::PhaseTimeout(KeTimeoutPhase::Connect),
                            Some(KeTrustBackend::WebpkiRoots),
                            true,
                        ),
                    ))
                };
            run_sf_op(&t1, &clock, &s1, false, &pre_timeout_hs, &|| false)
        });

        // Delayed sibling W2 wakes AFTER W1's pre-init timeout completed AND JNI
        // init became ready; it must replace W1's pre-bootstrap error successor
        // and run a fresh platform-trust handshake.
        let (t2, s2, c2, ir2) = (
            Arc::clone(&table),
            spec.clone(),
            Arc::clone(&post_calls),
            Arc::clone(&init_ready),
        );
        let post_init_w2 = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let calls = AtomicUsize::new(0);
            let gated = || {
                if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                    assert!(delay_h.wait_release(Duration::from_secs(5)).is_ok());
                }
                ir2.load(Ordering::SeqCst)
            };
            let post_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    c2.fetch_add(1, Ordering::SeqCst);
                    Ok((platform_session(host, 2, 4), KePhaseTimings::default()))
                };
            run_sf_op(&t2, &clock, &s2, false, &post_hs, &gated)
        });

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 4)
        });
        pre_rel.release();
        assert!(leader.join().expect("leader").is_ok());
        assert!(matches!(
            pre_init_w1.join().expect("w1"),
            Err(NtsError::Timeout {
                phase: TimeoutPhase::Connect,
                trust_backend: Some(TrustBackend::WebpkiRoots),
            })
        ));
        assert!(lock_recover(&table.inflight)
            .get(&default_sf_key(&key))
            .is_none());

        init_ready.store(true, Ordering::SeqCst);
        delay_rel.release();
        let backend2 = post_init_w2
            .join()
            .expect("w2")
            .expect("post-init waiter replaces completed pre-init timeout successor");
        assert_eq!(backend2, TrustBackend::Platform);
        assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn checkout_rechecks_readiness_in_election_to_share_completed_post_init_retry() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = Arc::new(SessionTable::new());
        let host = "sf-recheck-inflight.test";
        let spec = spec_4460(host);
        let key = session_key(&spec);
        let (pre_rel, delay_rel) = (BoundedRelease::new(), BoundedRelease::new());
        let (pre_h, delay_h) = (pre_rel.handle(), delay_rel.handle());
        let post_calls = Arc::new(AtomicUsize::new(0));

        let (lt, ls) = (Arc::clone(&table), spec.clone());
        let leader = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let pre_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    assert!(pre_h.wait_release(Duration::from_secs(5)).is_ok());
                    Ok((
                        pre_init_webpki_session(host, 1, 4),
                        KePhaseTimings::default(),
                    ))
                };
            lt.checkout_with_android_init(
                &clock,
                &ls,
                test_deadline_5s(&clock),
                4,
                &pre_hs,
                &|| false,
            )
        });
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());

        // Waiter 1 observes `true`, retires the pre-init session, and completes a
        // failing post-bootstrap retry on `S0.post_init_successor`.
        let (t1, s1, c1) = (Arc::clone(&table), spec.clone(), Arc::clone(&post_calls));
        let retrying_w1 = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let retry_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    c1.fetch_add(1, Ordering::SeqCst);
                    Err(platform_retry_error())
                };
            t1.checkout_with_android_init(
                &clock,
                &s1,
                test_deadline_5s(&clock),
                4,
                &retry_hs,
                &|| true,
            )
        });

        // Waiter 2 returns `false` on its post-wake Phase A probe (call 1, gated
        // until W1's retry has already retired the cache and completed), simulating
        // a stale `false` sample right before JNI bootstrap + W1's retry finished;
        // the fresh probe inside `elect_or_join` (call 2) returns `true`, so W2
        // reuses W1's completed post-bootstrap retry without a duplicate handshake.
        let (t2, s2, c2) = (Arc::clone(&table), spec.clone(), Arc::clone(&post_calls));
        let stale_phase_a_w2 = std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let calls = AtomicUsize::new(0);
            let flip_after_phase_a = || match calls.fetch_add(1, Ordering::SeqCst) {
                0 => false,
                1 => {
                    assert!(delay_h.wait_release(Duration::from_secs(5)).is_ok());
                    false
                }
                _ => true,
            };
            let panic_hs = |_: &NtsServerSpec,
                            _: BootInstant,
                            _: usize,
                            _: Option<&PhaseReporter>| {
                c2.fetch_add(1, Ordering::SeqCst);
                panic!("waiter must recheck readiness in elect_or_join and share completed retry");
            };
            t2.checkout_with_android_init(
                &clock,
                &s2,
                test_deadline_5s(&clock),
                4,
                &panic_hs,
                &flip_after_phase_a,
            )
        });

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 4)
        });
        pre_rel.release();
        assert!(leader.join().expect("leader").is_ok());
        let w1_res = retrying_w1.join().expect("w1");
        assert!(lock_recover(&table.inflight)
            .get(&default_sf_key(&key))
            .is_none());
        delay_rel.release();
        let w2_res = stale_phase_a_w2.join().expect("w2");
        for res in [w1_res, w2_res] {
            assert!(matches!(
                res,
                Err(NtsError::KeProtocol {
                    trust_backend: Some(TrustBackend::Platform),
                    ..
                })
            ));
        }
        assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    }

    fn spawn_pre_init_one_cookie_leader(
        table: Arc<SessionTable>,
        spec: NtsServerSpec,
        host: &'static str,
        generation: u64,
        gate: ReleaseHandle,
    ) -> std::thread::JoinHandle<Result<(QueryContext, KePhaseTimings), NtsError>> {
        std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let hs = |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                assert!(gate.wait_release(Duration::from_secs(5)).is_ok());
                Ok((
                    pre_init_webpki_session(host, generation, 1),
                    KePhaseTimings::default(),
                ))
            };
            table.checkout_with_android_init(
                &clock,
                &spec,
                test_deadline_5s(&clock),
                4,
                &hs,
                &|| false,
            )
        })
    }

    fn spawn_delayed_chain_waiter(
        table: Arc<SessionTable>,
        spec: NtsServerSpec,
        post_calls: Arc<AtomicUsize>,
        init_ready: Arc<std::sync::atomic::AtomicBool>,
        gate: ReleaseHandle,
        is_warm: bool,
    ) -> std::thread::JoinHandle<Result<TrustBackend, NtsError>> {
        std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let calls = AtomicUsize::new(0);
            let gate_idx = usize::from(!is_warm);
            let gated = || {
                if calls.fetch_add(1, Ordering::SeqCst) == gate_idx {
                    assert!(gate.wait_release(Duration::from_secs(5)).is_ok());
                }
                init_ready.load(Ordering::SeqCst)
            };
            let panic_hs =
                |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                    post_calls.fetch_add(1, Ordering::SeqCst);
                    panic!("delayed waiter from S0/S1 chain must share completed S2 failure");
                };
            run_sf_op_with_dl(
                &table,
                &clock,
                &spec,
                test_deadline_5s(&clock),
                is_warm,
                &panic_hs,
                &gated,
            )
        })
    }

    fn spawn_failing_post_init_retry_waiter(
        table: Arc<SessionTable>,
        spec: NtsServerSpec,
        post_calls: Arc<AtomicUsize>,
        init_ready: Arc<std::sync::atomic::AtomicBool>,
    ) -> std::thread::JoinHandle<Result<TrustBackend, NtsError>> {
        std::thread::spawn(move || {
            let clock = SequentialReader::bind();
            let hs = |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                post_calls.fetch_add(1, Ordering::SeqCst);
                Err(platform_retry_error())
            };
            table
                .checkout_with_android_init(
                    &clock,
                    &spec,
                    test_deadline_5s(&clock),
                    4,
                    &hs,
                    &|| init_ready.load(Ordering::SeqCst),
                )
                .map(|(c, _)| c.meta.trust_backend)
        })
    }

    fn run_multi_hop_chain_case(delayed_is_warm: bool) {
        let table = Arc::new(SessionTable::new());
        let host = if delayed_is_warm {
            "sf-chain-warm.test"
        } else {
            "sf-chain-co.test"
        };
        let spec = spec_4460(host);
        let key = session_key(&spec);
        let (s0_rel, s1_rel) = (BoundedRelease::new(), BoundedRelease::new());
        let (s0_waiter_rel, s1_waiter_rel) = (BoundedRelease::new(), BoundedRelease::new());
        let init_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let post_calls = Arc::new(AtomicUsize::new(0));

        let l0 = spawn_pre_init_one_cookie_leader(
            Arc::clone(&table),
            spec.clone(),
            host,
            1,
            s0_rel.handle(),
        );
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());
        let s0_ptr = Arc::as_ptr(
            lock_recover(&table.inflight)
                .get(&default_sf_key(&key))
                .expect("s0"),
        ) as usize;

        // L1 wakes from S0 while init_ready == false, misses the drained cache,
        // and links pre-bootstrap round S1 onto S0.post_init_successor.
        let l1 = spawn_pre_init_one_cookie_leader(
            Arc::clone(&table),
            spec.clone(),
            host,
            2,
            s1_rel.handle(),
        );
        let delayed_s0 = spawn_delayed_chain_waiter(
            Arc::clone(&table),
            spec.clone(),
            Arc::clone(&post_calls),
            Arc::clone(&init_ready),
            s0_waiter_rel.handle(),
            delayed_is_warm,
        );
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 4)
        });
        s0_rel.release();
        assert!(l0.join().expect("l0").is_ok());

        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| (Arc::as_ptr(s) as usize) != s0_ptr)
        });
        let s1_retrying = spawn_failing_post_init_retry_waiter(
            Arc::clone(&table),
            spec.clone(),
            Arc::clone(&post_calls),
            Arc::clone(&init_ready),
        );
        let delayed_s1 = spawn_delayed_chain_waiter(
            Arc::clone(&table),
            spec.clone(),
            Arc::clone(&post_calls),
            Arc::clone(&init_ready),
            s1_waiter_rel.handle(),
            delayed_is_warm,
        );
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| (Arc::as_ptr(s) as usize) != s0_ptr && Arc::strong_count(s) >= 5)
        });

        init_ready.store(true, Ordering::SeqCst);
        s1_rel.release();
        assert!(l1.join().expect("l1").is_ok());
        let s2_res = s1_retrying.join().expect("s1_retrying");
        assert!(lock_recover(&table.inflight)
            .get(&default_sf_key(&key))
            .is_none());

        s0_waiter_rel.release();
        s1_waiter_rel.release();
        for res in [
            s2_res,
            delayed_s0.join().expect("delayed_s0"),
            delayed_s1.join().expect("delayed_s1"),
        ] {
            assert!(matches!(
                res,
                Err(NtsError::KeProtocol {
                    trust_backend: Some(TrustBackend::Platform),
                    ..
                })
            ));
        }
        assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn delayed_waiters_from_multi_hop_pre_init_chain_share_post_init_failure() {
        let _shared = crate::nts::boottime::test_sync::shared();
        run_multi_hop_chain_case(false);
        run_multi_hop_chain_case(true);
    }

    fn spawn_direct_post_init_caller(
        table: Arc<SessionTable>,
        spec: NtsServerSpec,
        host: &'static str,
        now_sec: Arc<std::sync::atomic::AtomicI64>,
        post_calls: Arc<AtomicUsize>,
        is_warm: bool,
    ) -> std::thread::JoinHandle<Result<TrustBackend, NtsError>> {
        std::thread::spawn(move || {
            crate::nts::boottime::test_sync::adopt_exclusive();
            with_scripted_sec_clock(&now_sec, |clock| {
                let dl = clock
                    .instant()
                    .unwrap()
                    .checked_add(Duration::from_secs(60))
                    .unwrap();
                let post_hs =
                    |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                        post_calls.fetch_add(1, Ordering::SeqCst);
                        Ok((platform_session(host, 2, 6), KePhaseTimings::default()))
                    };
                run_sf_op_with_dl(&table, clock, &spec, dl, is_warm, &post_hs, &|| true)
            })
        })
    }

    #[test]
    fn direct_caller_recovers_when_joined_retry_slot_expires_before_handshake() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        run_joined_slot_expiry_case(false, JoinedSlotExpiryMode::DirectCaller);
        run_joined_slot_expiry_case(true, JoinedSlotExpiryMode::DirectCaller);
    }

    fn run_unrelated_non_retry_no_attempt_case(is_warm: bool) {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};

        let host = if is_warm {
            "sf-non-retry-exp-warm.test"
        } else {
            "sf-non-retry-exp-co.test"
        };
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460(host);
        let key = session_key(&spec);
        let now_sec = Arc::new(std::sync::atomic::AtomicI64::new(1_000));
        let expire_rel = BoundedRelease::new();
        let expire_h = expire_rel.handle();

        let (lt, ls, lsec) = (Arc::clone(&table), spec.clone(), Arc::clone(&now_sec));
        let leader = std::thread::spawn(move || {
            test_sync::adopt_exclusive();
            let reads = AtomicUsize::new(0);
            // Checkout reads: 0 = deadline anchor, 1 = Phase A `now`, 2 = leader `remaining_until`.
            // Warm reads: 0 = deadline anchor, 1 = leader `remaining_until`.
            let gate_read_idx = if is_warm { 1 } else { 2 };
            let clk_sec = Arc::clone(&lsec);
            with_raw_override(
                move || {
                    if reads.fetch_add(1, Ordering::SeqCst) == gate_read_idx {
                        assert!(expire_h.wait_release(Duration::from_secs(5)).is_ok());
                        clk_sec.store(1_005, Ordering::SeqCst);
                    }
                    Ok(RawSample::Linux {
                        sec: clk_sec.load(Ordering::SeqCst),
                        nsec: 0,
                    })
                },
                move || {
                    let clock = SequentialReader::bind();
                    let dl = clock
                        .instant()
                        .unwrap()
                        .checked_add(Duration::from_secs(2))
                        .unwrap();
                    let panic_hs =
                        |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                            panic!("expired non-retry leader must not invoke handshake");
                        };
                    run_sf_op_with_dl(&lt, &clock, &ls, dl, is_warm, &panic_hs, &|| true)
                },
            )
        });
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| slot.is_some());

        let (wt, ws, wsec) = (Arc::clone(&table), spec.clone(), Arc::clone(&now_sec));
        let waiter = std::thread::spawn(move || {
            test_sync::adopt_exclusive();
            with_scripted_sec_clock(&wsec, |clock| {
                let dl = clock
                    .instant()
                    .unwrap()
                    .checked_add(Duration::from_secs(60))
                    .unwrap();
                let panic_hs =
                    |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                        panic!("waiter on unrelated non-retry slot must not retry");
                    };
                run_sf_op_with_dl(&wt, clock, &ws, dl, is_warm, &panic_hs, &|| true)
            })
        });
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 3)
        });

        expire_rel.release();
        for res in [
            leader.join().expect("leader"),
            waiter.join().expect("waiter"),
        ] {
            assert!(matches!(
                res,
                Err(NtsError::Timeout {
                    phase: TimeoutPhase::DnsTimeout,
                    trust_backend: None,
                })
            ));
        }
    }

    #[test]
    fn unrelated_waiter_does_not_retry_non_retry_slot_no_attempt_deadline() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        run_unrelated_non_retry_no_attempt_case(false);
        run_unrelated_non_retry_no_attempt_case(true);
    }
}

mod floor_revalidation {
    use super::*;
    use crate::nts::ke::tests::loopback_preferred_aeads::{
        loopback_floor_handshake, loopback_floor_verifier, spawn_ke_server_on,
        spawn_ke_server_with_config, test_leaf_der, test_leaf_key_der, TestKeServerConfig,
    };
    use std::cell::Cell;
    use std::net::TcpListener;
    use std::time::UNIX_EPOCH;

    const START: u64 = 1_800_000_000;

    fn floor(seconds: u64) -> Option<VerificationTimePolicy> {
        Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
            Duration::from_secs(seconds),
        )))
    }

    fn fixture() -> (Arc<SessionTable>, NtsServerSpec, SessionKey) {
        let mut table = SessionTable::new();
        table.floor_verifier = Some(loopback_floor_verifier(
            KeCryptoPolicy::Standard,
            UNIX_EPOCH,
        ));
        let spec = spec_4460("127.0.0.1");
        let mut s = make_test_session_with_cookies(&spec.host, 123, 71, 2);
        s.peer_chain = Some(Arc::from([rustls::pki_types::CertificateDer::from(
            test_leaf_der(),
        )]));
        s.meta.trust_backend = TrustBackend::WebpkiRoots;
        table.install_with_policy(&spec, floor(START), s);
        let target = SessionKey::new(session_key(&spec), floor(START + 1));
        (Arc::new(table), spec, target)
    }

    fn floor_server_config(
        client: &NtsClient,
        server_cookie: Vec<u8>,
        ntp_port: Option<u16>,
    ) -> TestKeServerConfig {
        TestKeServerConfig {
            provider: client.crypto_policy.crypto_provider(),
            leaf_der_bytes: test_leaf_der(),
            leaf_key_bytes: test_leaf_key_der(),
            expected_offered_aeads: client.crypto_policy.offered_aead_ids(),
            selected_aead_id: aead_ids::AES_SIV_CMAC_512,
            expected_key_len: crate::nts::aead::KEY_LEN_SIV_512,
            server_cookie,
            ntp_port,
        }
    }

    fn loopback_checkout(
        client: &NtsClient,
        listener: &TcpListener,
        spec: &NtsServerSpec,
        requested: Option<VerificationTimePolicy>,
        calls: &Cell<usize>,
    ) -> (QueryContext, KePhaseTimings) {
        let clock = SequentialReader::bind();
        let deadline = test_deadline_5s(&clock);
        client
            .table
            .checkout_with_policy_and_android_init(
                &clock,
                spec,
                deadline,
                // Even loopback KE shares DNS workers with parallel tests.
                64,
                requested,
                &|s, d, cap, rep| {
                    assert_eq!(d, deadline);
                    establish_session_with_handshake(
                        &clock,
                        s,
                        d,
                        cap,
                        client.handshake_policy(),
                        requested,
                        rep,
                        |req, reader| {
                            assert_eq!(req.verification_time_override, requested);
                            let server = spawn_ke_server_on(
                                listener.try_clone().unwrap(),
                                floor_server_config(client, vec![0; 16], None),
                            );
                            calls.set(calls.get() + 1);
                            let outcome = loopback_floor_handshake(req, reader)?;
                            server.join().unwrap();
                            Ok(outcome)
                        },
                    )
                },
                || false,
            )
            .unwrap()
    }

    #[test]
    fn loopback_ke_rechecks_later_floors_without_refreshing_or_rekeying() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let spec = test_spec("127.0.0.1", listener.local_addr().unwrap().port());
        let host = session_key(&spec);
        let key = SessionKey::new(host.clone(), floor(START));
        for crypto in [CryptoPolicy::Standard, CryptoPolicy::StrictPostQuantum] {
            for opt_in in [false, true] {
                let mut client = if opt_in {
                    NtsClient::with_bundled_revalidation(crypto)
                } else {
                    NtsClient::with_policy(TrustMode::BundledOnly, crypto)
                };
                assert_eq!(client.trust_mode(), TrustMode::BundledOnly);
                assert_eq!(client.handshake_policy().retain_peer_chain, opt_in);
                if opt_in {
                    client.table.floor_verifier =
                        Some(loopback_floor_verifier(client.crypto_policy, UNIX_EPOCH));
                }
                let table = &client.table;
                let calls = Cell::new(0);
                let checkout = |step| {
                    loopback_checkout(&client, &listener, &spec, floor(START + step), &calls)
                };
                let (first, _) = checkout(0);
                let stamp = lock_recover(&table.map)[&key].atime;
                let mut previous = first.session_generation;
                for step in 1..=9 {
                    // Synthetic replenishment, not a UDP exchange or latency measurement.
                    table.deposit_cookies(&host, previous, vec![Zeroizing::new(vec![0; 16])]);
                    let (ctx, timing) = checkout(step);
                    assert_eq!(ctx.session_generation == first.session_generation, opt_in);
                    if opt_in {
                        assert_eq!(timing, KePhaseTimings::default());
                        assert_eq!(
                            ctx.meta.tls_key_exchange_group,
                            first.meta.tls_key_exchange_group
                        );
                        assert_eq!(ctx.meta.tls_cipher_suite, first.meta.tls_cipher_suite);
                    }
                    previous = ctx.session_generation;
                }
                let expected = if opt_in { 1 } else { 10 };
                assert_eq!(calls.get(), expected);
                {
                    let map = lock_recover(&table.map);
                    assert_eq!(map.len(), expected);
                    assert_eq!(map[&key].atime, stamp);
                    assert_eq!(map[&key].peer_chain.is_some(), opt_in);
                    assert_eq!(map[&key].cookies_remaining(), usize::from(!opt_in));
                }
                if opt_in {
                    // The prior successes must not substitute for a new check.
                    // Corrupt the retained chain only; the server is still valid.
                    table.deposit_cookies(&host, previous, vec![Zeroizing::new(vec![0; 16])]);
                    lock_recover(&table.map).get_mut(&key).unwrap().peer_chain = Some(Arc::from([
                        rustls::pki_types::CertificateDer::from(vec![0]),
                    ]));
                    let (fresh, _) = checkout(9);
                    assert_eq!(calls.get(), 2);
                    assert_ne!(fresh.session_generation, previous);
                    let map = lock_recover(&table.map);
                    assert_eq!(map[&key].cookies_remaining(), 1);
                    assert_eq!(
                        map[&SessionKey::new(host.clone(), floor(START + 9))].generation,
                        fresh.session_generation
                    );
                }
            }
        }
    }

    #[test]
    fn advancing_floor_queries_reuse_authenticated_response_cookies() {
        let _shared = crate::nts::boottime::test_sync::shared();
        for crypto in [CryptoPolicy::Standard, CryptoPolicy::StrictPostQuantum] {
            let mut client = NtsClient::with_bundled_revalidation(crypto);
            client.table.floor_verifier =
                Some(loopback_floor_verifier(client.crypto_policy, UNIX_EPOCH));
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let cookies = [1u8, 2, 3, 4].map(|id| [id; 64]);
            let (port, server) = spawn_ke_server_with_config(floor_server_config(
                &client,
                cookies[0].to_vec(),
                Some(udp.local_addr().unwrap().port()),
            ));
            let spec = test_spec("127.0.0.1", port);
            // Warm through the normal install path with the test CA and fixed
            // clock. Join the one-shot KE server before any public query: a
            // fallback handshake cannot rescue a lost deposit.
            let clock = SequentialReader::bind();
            let warm = client
                .table
                .warm_cookies_with_policy_and_android_init(
                    &clock,
                    &spec,
                    test_deadline_5s(&clock),
                    64,
                    floor(START),
                    &|s, deadline, cap, reporter| {
                        establish_session_with_handshake(
                            &clock,
                            s,
                            deadline,
                            cap,
                            client.handshake_policy(),
                            floor(START),
                            reporter,
                            loopback_floor_handshake,
                        )
                    },
                    || false,
                )
                .unwrap();
            assert_eq!(warm.fresh_cookies, 1);
            let ke = server.join().unwrap();
            let key = SessionKey::new(session_key(&spec), floor(START));
            let generation = lock_recover(&client.table.map)[&key].generation;
            std::thread::scope(|scope| {
                scope.spawn(|| serve_loopback_ntp(&udp, &ke, &cookies));
                for step in 1..u64::try_from(cookies.len()).unwrap() {
                    let millis = i64::try_from((START + step) * 1_000).unwrap();
                    let sample = client
                        .query(
                            spec.clone(),
                            5_000,
                            64,
                            Some(VerificationTime::AtLeast(millis)),
                        )
                        .unwrap();
                    assert_eq!(sample.fresh_cookies, 1);
                    assert_eq!(sample.phase_timings.connect_micros, 0);
                    assert_eq!(sample.phase_timings.tls_handshake_micros, 0);
                    assert_eq!(sample.phase_timings.ke_record_io_micros, 0);
                    let map = lock_recover(&client.table.map);
                    assert_eq!(map.len(), 1);
                    assert_eq!(map[&key].generation, generation);
                    assert_eq!(map[&key].cookies_remaining(), 1);
                }
            });
        }
    }

    #[test]
    fn auth_failure_requires_fresh_ke_before_another_cross_floor_draw() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let spec = test_spec("127.0.0.1", listener.local_addr().unwrap().port());
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut client = NtsClient::with_bundled_revalidation(CryptoPolicy::Standard);
        client.table.floor_verifier = Some(loopback_floor_verifier(
            KeCryptoPolicy::Standard,
            UNIX_EPOCH,
        ));
        let host = session_key(&spec);
        let failed = next_session_generation();
        let sibling = next_session_generation();
        // The lower floor was established later, but still before the query.
        // Comparing generation numbers to the failed one would miss it.
        for (at, generation) in [(START + 1, failed), (START, sibling)] {
            let mut s = make_test_session_with_cookies(&spec.host, 123, generation, 2);
            s.ntpv4_port = udp.local_addr().unwrap().port();
            s.meta.trust_backend = TrustBackend::WebpkiRoots;
            s.peer_chain = Some(Arc::from([rustls::pki_types::CertificateDer::from(
                test_leaf_der(),
            )]));
            client.table.install_with_policy(&spec, floor(at), s);
        }
        expect_loopback_auth_failure(
            &client,
            spec.clone(),
            udp,
            Some(VerificationTime::AtLeast(
                i64::try_from(START + 2).unwrap() * 1000,
            )),
        );
        let calls = Cell::new(0);
        let checkout = |at| loopback_checkout(&client, &listener, &spec, floor(at), &calls).0;
        let fresh = checkout(START + 2);
        assert_eq!(calls.get(), 1, "must not fall back to the sibling");
        let map = lock_recover(&client.table.map);
        assert!(!map.contains_key(&SessionKey::new(host.clone(), floor(START + 1))));
        assert_eq!(
            map[&SessionKey::new(host.clone(), floor(START))].cookies_remaining(),
            2
        );
        drop(map);
        assert_eq!(checkout(START).session_generation, sibling);
        client.table.deposit_cookies(
            &host,
            fresh.session_generation,
            vec![Zeroizing::new(vec![0; 16])],
        );
        assert_eq!(
            checkout(START + 3).session_generation,
            fresh.session_generation
        );
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn warm_still_performs_ke_and_exact_hit_wins_over_revalidation() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let clock = SequentialReader::bind();
        let (table, spec, target) = fixture();
        let requested = target.verification_time;
        let warm = table
            .warm_cookies_with_policy_and_android_init(
                &clock,
                &spec,
                test_deadline_5s(&clock),
                4,
                requested,
                &|s, _, _, _| {
                    Ok((
                        make_test_session_with_cookies(&s.host, 123, 72, 3),
                        KePhaseTimings::default(),
                    ))
                },
                || false,
            )
            .unwrap();
        assert_eq!(warm.fresh_cookies, 3);
        let (ctx, _) = table
            .checkout_with_policy_and_android_init(
                &clock,
                &spec,
                test_deadline_5s(&clock),
                4,
                requested,
                &|_, _, _, _| panic!("exact hit should use the warm result"),
                || false,
            )
            .unwrap();
        assert_eq!(ctx.session_generation, 72);
        let map = lock_recover(&table.map);
        assert_eq!(map[&target].cookies_remaining(), 2);
        assert_eq!(
            map[&SessionKey::new(session_key(&spec), floor(START))].cookies_remaining(),
            2
        );
    }

    #[test]
    fn rejected_check_uses_fresh_ke_only_for_requested_floor() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let clock = SequentialReader::bind();
        let (table, spec, _) = fixture();
        let expired = floor(1_830_297_600);
        let (ctx, _) = table
            .checkout_with_policy_and_android_init(
                &clock,
                &spec,
                test_deadline_5s(&clock),
                4,
                expired,
                &|s, _, _, _| {
                    Ok((
                        make_test_session_with_cookies(&s.host, 123, 72, 2),
                        KePhaseTimings::default(),
                    ))
                },
                || false,
            )
            .unwrap();
        assert_eq!(ctx.session_generation, 72);
        let map = lock_recover(&table.map);
        assert_eq!(map.len(), 2);
        assert_eq!(
            map[&SessionKey::new(session_key(&spec), floor(START))].cookies_remaining(),
            2
        );
    }

    #[test]
    fn ineligible_sources_are_skipped_without_spending_a_cookie() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let clock = SequentialReader::bind();
        let bundled = TrustBackend::WebpkiRoots;
        // Vary one field at a time on an otherwise eligible source. Policy
        // mismatch is unrepresentable once `SessionKey::verification_time` is
        // the single source of truth.
        for (backend, retire) in [(TrustBackend::Platform, false), (bundled, true)] {
            let (table, spec, target) = fixture();
            let source = SessionKey::new(session_key(&spec), floor(START));
            {
                let mut map = lock_recover(&table.map);
                let session = map.get_mut(&source).unwrap();
                session.meta.trust_backend = backend;
                session.retire_on_android_platform_init = retire;
            }
            let draw = table
                .revalidated_draw(&clock, test_deadline_5s(&clock), &spec, &target)
                .unwrap();
            assert!(draw.is_none(), "{backend:?}, retire={retire}");
            assert_eq!(lock_recover(&table.map)[&source].cookies_remaining(), 2);
        }
    }

    #[test]
    fn skips_other_policies_endpoints_expired_budgets_and_stale_sessions() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let clock = SequentialReader::bind();
        let (table, spec, target) = fixture();
        let deadline = test_deadline_5s(&clock);
        let exact = Some(VerificationTimePolicy::Exact(UnixTime::since_unix_epoch(
            Duration::from_secs(START + 1),
        )));
        for policy in [None, exact, floor(START - 1), floor(START)] {
            let key = SessionKey::new(session_key(&spec), policy);
            assert!(table
                .revalidated_draw(&clock, deadline, &spec, &key)
                .unwrap()
                .is_none());
        }
        let other = test_spec(spec.clone().host, 4461);
        let key = SessionKey::new(session_key(&other), target.verification_time);
        assert!(table
            .revalidated_draw(&clock, deadline, &other, &key)
            .unwrap()
            .is_none());
        assert!(matches!(
            table.revalidated_draw(&clock, clock.instant().unwrap(), &spec, &target),
            Err(NtsError::Timeout {
                phase: TimeoutPhase::DnsTimeout,
                ..
            })
        ));
        let source = SessionKey::new(session_key(&spec), floor(START));
        let ttl = i64::try_from(SESSION_TABLE_IDLE_TTL.as_micros()).unwrap();
        lock_recover(&table.map).get_mut(&source).unwrap().atime =
            BootInstant::from_micros(clock.instant().unwrap().micros() - ttl);
        assert!(table
            .revalidated_draw(&clock, deadline, &spec, &target)
            .unwrap()
            .is_none());
        assert_eq!(lock_recover(&table.map)[&source].cookies_remaining(), 2);
    }

    fn hit(
        table: &SessionTable,
        spec: &NtsServerSpec,
        policy: Option<VerificationTimePolicy>,
    ) -> QueryContext {
        let clock = SequentialReader::bind();
        table
            .checkout_with_policy_and_android_init(
                &clock,
                spec,
                test_deadline_5s(&clock),
                4,
                policy,
                &|_, _, _, _| panic!("unexpected KE"),
                || false,
            )
            .unwrap()
            .0
    }

    #[test]
    fn rounded_floors_compare_to_the_ke_not_the_previous_draw_or_udp_name() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let (table, spec, _) = fixture();
        let host = session_key(&spec);
        let key = SessionKey::new(host.clone(), floor(START));
        lock_recover(&table.map).get_mut(&key).unwrap().ntpv4_host = "redirect.invalid".into();
        let rounded = |offset| {
            validate_verification_time(Some(VerificationTime::AtLeast(
                i64::try_from(START).unwrap() * 1000 + offset,
            )))
            .unwrap()
        };
        let checked = std::rc::Rc::new(Cell::new(0));
        for (offset, expected_checks) in [(-999, 0), (0, 0), (2_001, 1), (1, 2), (999, 3)] {
            let count = checked.clone();
            AFTER_FLOOR_CHECK.set(Some(Box::new(move || count.set(count.get() + 1))));
            let ctx = hit(&table, &spec, rounded(offset));
            AFTER_FLOOR_CHECK.set(None);
            assert_eq!(checked.get(), expected_checks);
            assert_eq!(ctx.session_generation, 71);
            assert_eq!(ctx.ntpv4_host, "redirect.invalid");
            table.deposit_cookies(
                &host,
                ctx.session_generation,
                vec![Zeroizing::new(vec![0; 16])],
            );
        }
        assert_eq!(lock_recover(&table.map)[&key].cookies_remaining(), 2);
        table.install_with_policy(
            &spec,
            floor(START + 2),
            make_test_session_with_cookies(&spec.host, 123, 72, 1),
        );
        table.evict_session(&host, 71, Some(72));
        let map = lock_recover(&table.map);
        assert!(!map.contains_key(&key));
        assert_eq!(map.len(), 1);
        assert_eq!(map.values().next().unwrap().generation, 72);
    }

    #[test]
    fn highest_eligible_source_wins_and_a_rejection_never_tries_a_second_chain() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let (table, spec, _) = fixture();
        let host = session_key(&spec);
        let original = SessionKey::new(host.clone(), floor(START));
        let newer = SessionKey::new(host.clone(), floor(START + 1));
        let mut session = make_test_session_with_cookies(&spec.host, 123, 72, 2);
        session.meta.trust_backend = TrustBackend::WebpkiRoots;
        session.peer_chain = lock_recover(&table.map)[&original].peer_chain.clone();
        table.install_with_policy(&spec, newer.verification_time, session);
        assert_eq!(hit(&table, &spec, floor(START + 2)).session_generation, 72);
        lock_recover(&table.map).get_mut(&newer).unwrap().peer_chain = Some(Arc::from([]));
        let clock = SequentialReader::bind();
        let target = SessionKey::new(host.clone(), floor(START + 2));
        let draw = || {
            table
                .revalidated_draw(&clock, test_deadline_5s(&clock), &spec, &target)
                .unwrap()
        };
        assert!(draw().is_none());
        lock_recover(&table.map).get_mut(&newer).unwrap().peer_chain = None;
        assert_eq!(draw().unwrap().session_generation, 71);
        table.install_with_policy(
            &spec,
            floor(START),
            make_test_session_with_cookies(&spec.host, 123, 73, 1),
        );
        table.deposit_cookies(&host, 71, vec![Zeroizing::new(vec![0; 16])]);
        table.evict_session(&host, 71, Some(72));
        assert_eq!(lock_recover(&table.map)[&original].cookies_remaining(), 1);
        assert!(draw().is_none());
    }

    #[test]
    fn late_rekey_preserves_concurrent_ke_and_other_endpoints() {
        let _shared = crate::nts::boottime::test_sync::shared();
        for warm in [false, true] {
            for fail_first in [false, true] {
                let (table, spec, target) = fixture();
                let host = session_key(&spec);
                let source = SessionKey::new(host.clone(), floor(START));
                let other = test_spec(spec.clone().host, 4461);
                let evidence = lock_recover(&table.map)[&source].peer_chain.clone();
                let session = |generation| {
                    let mut s = make_test_session_with_cookies(&spec.host, 123, generation, 2);
                    s.meta.trust_backend = TrustBackend::WebpkiRoots;
                    s.peer_chain = evidence.clone();
                    s
                };
                let sibling = next_session_generation();
                table.install_with_policy(&other, floor(START), session(sibling));
                table.install_with_policy(&spec, floor(START), session(next_session_generation()));
                // The new KE has returned but has not yet been installed.
                let pending = Cell::new(Some(session(0)));
                let cutoff = next_session_generation();
                let failed = hit(&table, &spec, target.verification_time);
                // Exhaust the old pool so even a query can replace it.
                hit(&table, &spec, floor(START));
                let fail = || table.evict_session(&host, failed.session_generation, Some(cutoff));
                if fail_first {
                    fail();
                }
                let clock = SequentialReader::bind();
                let handshake = |_: &NtsServerSpec, _, _, _: Option<&PhaseReporter>| {
                    Ok((pending.take().unwrap(), KePhaseTimings::default()))
                };
                let deadline = test_deadline_5s(&clock);
                if warm {
                    table
                        .warm_cookies_with_policy_and_android_init(
                            &clock,
                            &spec,
                            deadline,
                            4,
                            floor(START),
                            &handshake,
                            || false,
                        )
                        .unwrap();
                } else {
                    table
                        .checkout_with_policy_and_android_init(
                            &clock,
                            &spec,
                            deadline,
                            4,
                            floor(START),
                            &handshake,
                            || false,
                        )
                        .unwrap();
                }
                if !fail_first {
                    fail();
                }
                let fresh = hit(&table, &spec, target.verification_time);
                assert!(fresh.session_generation > cutoff);
                assert_eq!(
                    hit(&table, &other, target.verification_time).session_generation,
                    sibling
                );
            }
        }
    }

    #[test]
    fn opt_in_does_not_share_another_clients_chain_or_another_floors_handshake() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let (table, spec, target) = fixture();
        let other = NtsClient::with_bundled_revalidation(CryptoPolicy::StrictPostQuantum);
        let clock = SequentialReader::bind();
        assert!(other
            .table
            .revalidated_draw(&clock, test_deadline_5s(&clock), &spec, &target)
            .unwrap()
            .is_none());
        // No usable evidence: the two misses must lead independent KEs.
        lock_recover(&table.map)
            .values_mut()
            .next()
            .unwrap()
            .peer_chain = None;
        let calls = Arc::new(AtomicUsize::new(0));
        let release = BoundedRelease::new();
        let mut leaders = Vec::new();
        for step in [1, 2] {
            let entered = Arc::new(BoundedRelease::new());
            leaders.push(spawn_blocking_policy_leader(
                &table,
                &spec,
                floor(START + step),
                71 + step,
                &calls,
                &entered,
                &release,
            ));
            entered
                .handle()
                .wait_release(Duration::from_secs(5))
                .unwrap();
        }
        assert_eq!(lock_recover(&table.inflight).len(), 2);
        release.release();
        for (i, leader) in leaders.into_iter().enumerate() {
            assert_eq!(
                leader.join().unwrap().unwrap().0.session_generation,
                72 + i as u64
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn concurrent_mutations_cannot_authorize_a_stale_draw() {
        #[derive(Clone, Copy)]
        enum Race {
            Invalidate,
            Clear,
            Replace,
            InstallTarget,
            LastCookie,
            SiblingRekey,
        }
        let _shared = crate::nts::boottime::test_sync::shared();
        for race in [
            Race::Invalidate,
            Race::Clear,
            Race::Replace,
            Race::InstallTarget,
            Race::LastCookie,
            Race::SiblingRekey,
        ] {
            let (table, spec, target) = fixture();
            let source = SessionKey::new(session_key(&spec), floor(START));
            let unrelated = test_spec(spec.clone().host, 4461);
            table.install(
                &unrelated,
                make_test_session_with_cookies(&unrelated.host, 123, 80, 1),
            );
            // Leave a single cookie. Pause the verifier after its verdict but
            // before it can re-lock the map, while another caller runs.
            assert_eq!(hit(&table, &spec, floor(START)).session_generation, 71);
            let entered = Arc::new(BoundedRelease::new());
            let release = BoundedRelease::new();
            let ready = entered.clone();
            let resume = release.handle();
            let other = table.clone();
            let endpoint = spec.clone();
            let requested = target.clone();
            let worker = thread::spawn(move || {
                let clock = SequentialReader::bind();
                AFTER_FLOOR_CHECK.set(Some(Box::new(move || {
                    ready.release();
                    resume.wait_release(Duration::from_secs(5)).unwrap();
                })));
                other.revalidated_draw(&clock, test_deadline_5s(&clock), &endpoint, &requested)
            });
            entered
                .handle()
                .wait_release(Duration::from_secs(5))
                .unwrap();
            assert_eq!(hit(&table, &unrelated, None).session_generation, 80);
            match race {
                Race::Invalidate => assert!(table.invalidate(&spec)),
                Race::Clear => table.clear(),
                Race::Replace => {
                    table.install_with_policy(
                        &spec,
                        floor(START),
                        make_test_session_with_cookies(&spec.host, 123, 72, 1),
                    );
                }
                Race::InstallTarget => table.install_with_policy(
                    &spec,
                    target.verification_time,
                    make_test_session_with_cookies(&spec.host, 123, 73, 1),
                ),
                Race::LastCookie => {
                    assert_eq!(hit(&table, &spec, floor(START + 2)).session_generation, 71);
                }
                Race::SiblingRekey => {
                    table.install_with_policy(
                        &spec,
                        floor(START + 2),
                        make_test_session_with_cookies(&spec.host, 123, 72, 1),
                    );
                    table.evict_session(&session_key(&spec), 72, Some(73));
                }
            }
            release.release();
            assert!(worker.join().unwrap().unwrap().is_none());
            let map = lock_recover(&table.map);
            match race {
                Race::Invalidate | Race::Clear => assert!(!map.contains_key(&source)),
                Race::Replace => assert_eq!(map[&source].cookies_remaining(), 1),
                Race::InstallTarget => {
                    assert_eq!(map[&source].cookies_remaining(), 1);
                    assert_eq!(map[&target].cookies_remaining(), 1);
                }
                Race::LastCookie => assert_eq!(map[&source].cookies_remaining(), 0),
                Race::SiblingRekey => {
                    assert!(map[&source].peer_chain.is_none());
                    assert_eq!(map[&source].cookies_remaining(), 1);
                }
            }
        }
    }

    #[test]
    fn foreign_generation_is_a_miss_but_a_future_session_stamp_is_a_clock_fault() {
        use crate::nts::boottime::{invalidate_generation, test_sync};
        let _exclusive = test_sync::exclusive();
        let (table, spec, target) = fixture();
        invalidate_generation();
        let clock = SequentialReader::bind();
        let deadline = test_deadline_5s(&clock);
        assert!(table
            .revalidated_draw(&clock, deadline, &spec, &target)
            .unwrap()
            .is_none());
        let source = SessionKey::new(session_key(&spec), floor(START));
        lock_recover(&table.map).get_mut(&source).unwrap().atime = deadline;
        assert!(matches!(
            table.revalidated_draw(&clock, deadline, &spec, &target),
            Err(NtsError::ClockFault {
                stage: ClockFaultStage::Session,
                fault: NtsClockFault::Regression { .. },
                ..
            })
        ));
        assert_eq!(lock_recover(&table.map)[&source].cookies_remaining(), 2);
    }

    #[test]
    fn expired_election_after_target_install_spends_neither_pool() {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};
        let _shared = test_sync::shared();
        let seconds = std::rc::Rc::new(Cell::new(100));
        let read = seconds.clone();
        with_raw_override(
            move || {
                Ok(RawSample::Linux {
                    sec: read.get(),
                    nsec: 0,
                })
            },
            || {
                let clock = SequentialReader::bind();
                let (table, spec, target) = fixture();
                let requested = target.verification_time;
                let other = table.clone();
                let endpoint = spec.clone();
                AFTER_FLOOR_CHECK.set(Some(Box::new(move || {
                    other.install_with_policy(
                        &endpoint,
                        requested,
                        make_test_session_with_cookies(&endpoint.host, 123, 72, 1),
                    );
                })));
                BEFORE_QUERY_ELECTION.set(Some(Box::new(move || seconds.set(105))));
                let result = table.checkout_with_policy_and_android_init(
                    &clock,
                    &spec,
                    test_deadline_5s(&clock),
                    4,
                    requested,
                    &|_, _, _, _| panic!("expired fallback must not start KE"),
                    || false,
                );
                assert!(matches!(
                    result,
                    Err(NtsError::Timeout {
                        phase: TimeoutPhase::DnsTimeout,
                        ..
                    })
                ));
                let map = lock_recover(&table.map);
                assert_eq!(
                    map[&SessionKey::new(session_key(&spec), floor(START))].cookies_remaining(),
                    2
                );
                assert_eq!(map[&target].cookies_remaining(), 1);
                assert_eq!(map[&target].atime.micros(), 100_000_000);
            },
        );
    }

    #[test]
    fn clock_and_deadline_are_checked_again_before_spending_a_cookie_or_retrying() {
        use crate::nts::boottime::{
            invalidate_generation, test_sync, with_raw_override, RawSample,
        };
        let _exclusive = test_sync::exclusive();
        for (elapsed, rejected) in [(5, false), (5, true), (1, false), (0, false)] {
            let seconds = std::rc::Rc::new(Cell::new(100));
            let read = seconds.clone();
            with_raw_override(
                move || {
                    Ok(RawSample::Linux {
                        sec: read.get(),
                        nsec: 0,
                    })
                },
                || {
                    let clock = SequentialReader::bind();
                    let (table, spec, target) = fixture();
                    let key = SessionKey::new(session_key(&spec), floor(START));
                    if elapsed == 1 {
                        // Original idle TTL expires during verification; the call
                        // itself still has four seconds to run a fresh handshake.
                        let ttl = i64::try_from(SESSION_TABLE_IDLE_TTL.as_micros()).unwrap();
                        lock_recover(&table.map).get_mut(&key).unwrap().atime =
                            BootInstant::from_micros(101_000_000 - ttl);
                    }
                    let deadline = test_deadline_5s(&clock);
                    AFTER_FLOOR_CHECK.set(Some(Box::new(move || {
                        seconds.set(100 + elapsed);
                        if elapsed == 0 {
                            invalidate_generation();
                        }
                    })));
                    let requested = if rejected {
                        floor(1_830_297_600)
                    } else {
                        target.verification_time
                    };
                    let result = table.checkout_with_policy_and_android_init(
                        &clock,
                        &spec,
                        deadline,
                        4,
                        requested,
                        &|s, d, _, _| {
                            assert_eq!(elapsed, 1);
                            assert_eq!(d, deadline);
                            assert_eq!(clock.remaining_until(d).unwrap(), Duration::from_secs(4));
                            Ok((
                                make_test_session_with_cookies(&s.host, 123, 72, 1),
                                KePhaseTimings::default(),
                            ))
                        },
                        || false,
                    );
                    match elapsed {
                        0 => assert!(matches!(
                            result,
                            Err(NtsError::ClockFault {
                                stage: ClockFaultStage::Session,
                                ..
                            })
                        )),
                        1 => assert_eq!(result.unwrap().0.session_generation, 72),
                        _ => assert!(matches!(
                            result,
                            Err(NtsError::Timeout {
                                phase: TimeoutPhase::DnsTimeout,
                                ..
                            })
                        )),
                    }
                    if elapsed != 1 {
                        assert_eq!(lock_recover(&table.map)[&key].cookies_remaining(), 2);
                    }
                },
            );
        }
    }
}

thread_local! {
    pub(super) static AFTER_FLOOR_CHECK: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    pub(super) static BEFORE_QUERY_ELECTION: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    pub(super) static BEFORE_RETRY_ELECTION: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
}

fn spawn_blocking_policy_leader(
    table: &Arc<SessionTable>,
    spec: &NtsServerSpec,
    policy: Option<VerificationTimePolicy>,
    generation: u64,
    calls: &Arc<AtomicUsize>,
    entered: &Arc<BoundedRelease>,
    release: &BoundedRelease,
) -> thread::JoinHandle<Result<(QueryContext, KePhaseTimings), NtsError>> {
    let table_clone = Arc::clone(table);
    let spec_clone = spec.clone();
    let calls_clone = Arc::clone(calls);
    let entered_clone = Arc::clone(entered);
    let release_handle = release.handle();
    thread::spawn(move || {
        let _shared = crate::nts::boottime::test_sync::shared();
        let clock = SequentialReader::bind();
        let hs = |sp: &NtsServerSpec,
                  _: BootInstant,
                  _: usize,
                  _: Option<&PhaseReporter>|
         -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            entered_clone.release();
            release_handle
                .wait_release(Duration::from_secs(5))
                .expect("release");
            Ok((
                make_test_session_with_cookies(&sp.host, 123, generation, 4),
                KePhaseTimings::default(),
            ))
        };
        table_clone.checkout_with_policy_and_android_init(
            &clock,
            &spec_clone,
            test_deadline_5s(&clock),
            4,
            policy,
            &hs,
            || false,
        )
    })
}

mod policy_and_invalidation {
    use super::*;

    /// SessionTable Phase A cache-hit enforcement:
    /// - Unpinned (`None`) cache does NOT satisfy `AtLeast(floor)`.
    /// - Lower-floor `AtLeast(f1)` cache does NOT satisfy `AtLeast(f2 > f1)`.
    /// - Higher-floor `AtLeast(f2)` cache does NOT satisfy `AtLeast(f_mid < f2)`
    ///   (prevents accepting a cert not yet valid at `f_mid` on a rolled-back RTC).
    /// - Matching-floor `AtLeast(f1)` cache DOES hit its own entry (0 handshakes).
    /// - `Exact(t)` cache does NOT satisfy `AtLeast(floor)` (even when `t >= floor`),
    ///   and `AtLeast(f2)` cache does NOT satisfy `Exact(f2)`.
    #[test]
    fn session_table_cache_enforces_verification_time_policy() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let clock = SequentialReader::bind();
        let spec = spec_4460("vt-cache.example");
        let floor1 = UnixTime::since_unix_epoch(Duration::from_secs(1_700_000_000));
        let floor_mid = UnixTime::since_unix_epoch(Duration::from_secs(1_750_000_000));
        let floor2 = UnixTime::since_unix_epoch(Duration::from_secs(1_800_000_000));
        let at_least_1 = Some(VerificationTimePolicy::AtLeast(floor1));
        let at_least_mid = Some(VerificationTimePolicy::AtLeast(floor_mid));
        let at_least_2 = Some(VerificationTimePolicy::AtLeast(floor2));
        let exact_2 = Some(VerificationTimePolicy::Exact(floor2));

        let table = SessionTable::new();
        let calls = AtomicUsize::new(0);
        let run = |policy: Option<VerificationTimePolicy>| -> QueryContext {
            let hs = |s: &NtsServerSpec,
                      _dl: BootInstant,
                      _cap: usize,
                      _rep: Option<&PhaseReporter>|
             -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
                let n = calls.fetch_add(1, Ordering::SeqCst) as u64 + 1;
                Ok((
                    make_test_session_with_cookies(&s.host, 123, n, 4),
                    KePhaseTimings::default(),
                ))
            };
            table
                .checkout_with_policy_and_android_init(
                    &clock,
                    &spec,
                    test_deadline_5s(&clock),
                    4,
                    policy,
                    &hs,
                    || false,
                )
                .expect("checkout")
                .0
        };

        run(None);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // Unpinned cache must miss AtLeast(floor1).
        run(at_least_1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // Lower-floor cache must miss AtLeast(floor2).
        run(at_least_2);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        // Exact-key hit: AtLeast(floor1) hits its own still-cached gen 2 session.
        let ctx_exact_key = run(at_least_1);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(ctx_exact_key.session_generation, 2);
        // Distinct lower floor (floor_mid < floor2) MUST NOT reuse higher-floor
        // AtLeast(floor2): triggers its own handshake (gen 4).
        let ctx_mid = run(at_least_mid);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert_eq!(ctx_mid.session_generation, 4);
        // Exact(floor2) misses AtLeast(floor2) cache and installs under its own key.
        run(exact_2);
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        // Because the table is policy-scoped, Exact(floor2) did not overwrite
        // AtLeast(floor_mid), so AtLeast(floor_mid) still hits gen 4 (0 extra handshakes).
        let ctx_preserved = run(at_least_mid);
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        assert_eq!(ctx_preserved.session_generation, 4);

        // On a fresh table seeded ONLY with Exact(floor2), AtLeast(floor1) MUST
        // NOT reuse Exact(floor2) even though floor2 > floor1.
        let exact_only_table = SessionTable::new();
        exact_only_table.install_with_policy(
            &spec,
            exact_2,
            make_test_session_with_cookies(&spec.host, 123, 99, 4),
        );
        let exact_only_calls = AtomicUsize::new(0);
        let hs = |s: &NtsServerSpec,
                  _: BootInstant,
                  _: usize,
                  _: Option<&PhaseReporter>|
         -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
            exact_only_calls.fetch_add(1, Ordering::SeqCst);
            Ok((
                make_test_session_with_cookies(&s.host, 123, 100, 4),
                KePhaseTimings::default(),
            ))
        };
        let (ctx_fresh, _) = exact_only_table
            .checkout_with_policy_and_android_init(
                &clock,
                &spec,
                test_deadline_5s(&clock),
                4,
                at_least_1,
                &hs,
                || false,
            )
            .expect("atLeast must not reuse Exact cache");
        assert_eq!(exact_only_calls.load(Ordering::SeqCst), 1);
        assert_eq!(ctx_fresh.session_generation, 100);
    }

    /// Two concurrent `AtLeast(floor)` callers with the same floor collapse
    /// onto a single singleflight handshake.
    #[test]
    fn singleflight_coalesces_matching_at_least_floor() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let spec = spec_4460("vt-sf-same.example");
        let floor = Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
            Duration::from_secs(1_700_000_000),
        )));
        let sf_key = SessionKey {
            host_port: session_key(&spec),
            verification_time: floor,
        };
        let table = Arc::new(SessionTable::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(BoundedRelease::new());
        let release = BoundedRelease::new();

        let t1 = Arc::clone(&table);
        let c1 = Arc::clone(&calls);
        let e1 = Arc::clone(&entered);
        let r1 = release.handle();
        let s1 = spec.clone();
        let h1 = thread::spawn(move || {
            let _shared = crate::nts::boottime::test_sync::shared();
            let clock = SequentialReader::bind();
            let hs = |s: &NtsServerSpec,
                      _: BootInstant,
                      _: usize,
                      _: Option<&PhaseReporter>|
             -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
                c1.fetch_add(1, Ordering::SeqCst);
                e1.release();
                r1.wait_release(Duration::from_secs(5)).expect("release");
                Ok((
                    make_test_session_with_cookies(&s.host, 123, 10, 4),
                    KePhaseTimings::default(),
                ))
            };
            t1.checkout_with_policy_and_android_init(
                &clock,
                &s1,
                test_deadline_5s(&clock),
                4,
                floor,
                &hs,
                || false,
            )
        });

        entered
            .handle()
            .wait_release(Duration::from_secs(5))
            .expect("entered");
        let t2 = Arc::clone(&table);
        let c2 = Arc::clone(&calls);
        let s2 = spec.clone();
        let h2 = thread::spawn(move || {
            let _shared = crate::nts::boottime::test_sync::shared();
            let clock = SequentialReader::bind();
            let hs = |_: &NtsServerSpec,
                      _: BootInstant,
                      _: usize,
                      _: Option<&PhaseReporter>|
             -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
                c2.fetch_add(1, Ordering::SeqCst);
                panic!("same-floor waiter must coalesce onto leader");
            };
            t2.checkout_with_policy_and_android_init(
                &clock,
                &s2,
                test_deadline_5s(&clock),
                4,
                floor,
                &hs,
                || false,
            )
        });

        await_singleflight_state_for_policy(&table, &sf_key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 3)
        });
        release.release();

        assert!(h1.join().expect("leader").is_ok());
        assert!(h2.join().expect("waiter").is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// An in-flight unpinned (`None`) leader that fails (e.g. `NotValidYet`
    /// on a rolled-back RTC) must NOT block or fail a concurrent
    /// `AtLeast(floor)` caller on the same host.
    #[test]
    fn singleflight_isolates_at_least_from_failing_unpinned_leader() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let spec = spec_4460("vt-sf-unpinned.example");
        let floor = Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
            Duration::from_secs(1_800_000_000),
        )));
        let table = Arc::new(SessionTable::new());
        let entered = Arc::new(BoundedRelease::new());
        let release = BoundedRelease::new();

        let t1 = Arc::clone(&table);
        let e1 = Arc::clone(&entered);
        let r1 = release.handle();
        let s1 = spec.clone();
        let unpinned = thread::spawn(move || {
            let _shared = crate::nts::boottime::test_sync::shared();
            let clock = SequentialReader::bind();
            let hs = |_: &NtsServerSpec,
                      _: BootInstant,
                      _: usize,
                      _: Option<&PhaseReporter>|
             -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
                e1.release();
                r1.wait_release(Duration::from_secs(5)).expect("release");
                Err(HandshakeSlotErr::non_retriable(NtsError::KeProtocol {
                    message: "simulated NotValidYet on rolled-back RTC".into(),
                    trust_backend: Some(TrustBackend::WebpkiRoots),
                    cert_reason: None,
                }))
            };
            t1.checkout_with_policy_and_android_init(
                &clock,
                &s1,
                test_deadline_5s(&clock),
                4,
                None,
                &hs,
                || false,
            )
        });

        entered
            .handle()
            .wait_release(Duration::from_secs(5))
            .expect("entered");
        let clock = SequentialReader::bind();
        let al_calls = AtomicUsize::new(0);
        let hs_al = |s: &NtsServerSpec,
                     _: BootInstant,
                     _: usize,
                     _: Option<&PhaseReporter>|
         -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
            al_calls.fetch_add(1, Ordering::SeqCst);
            Ok((
                make_test_session_with_cookies(&s.host, 123, 20, 4),
                KePhaseTimings::default(),
            ))
        };
        let (ctx, _) = table
            .checkout_with_policy_and_android_init(
                &clock,
                &spec,
                test_deadline_5s(&clock),
                4,
                floor,
                &hs_al,
                || false,
            )
            .expect("AtLeast caller must succeed independently of in-flight unpinned failure");
        assert_eq!(al_calls.load(Ordering::SeqCst), 1);
        assert_eq!(ctx.session_generation, 20);

        release.release();
        assert!(unpinned.join().expect("unpinned").is_err());
    }

    /// An in-flight lower-floor `warm_cookies` leader must NOT satisfy a
    /// concurrent higher-floor `warm_cookies` caller.
    #[test]
    fn singleflight_isolates_higher_floor_from_lower_floor_leader() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let spec = spec_4460("vt-sf-floors.example");
        let floor1 = Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
            Duration::from_secs(1_700_000_000),
        )));
        let floor2 = Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
            Duration::from_secs(1_800_000_000),
        )));
        let table = Arc::new(SessionTable::new());
        let entered = Arc::new(BoundedRelease::new());
        let release = BoundedRelease::new();

        let t1 = Arc::clone(&table);
        let e1 = Arc::clone(&entered);
        let r1 = release.handle();
        let s1 = spec.clone();
        let low = thread::spawn(move || {
            let _shared = crate::nts::boottime::test_sync::shared();
            let clock = SequentialReader::bind();
            let hs = |s: &NtsServerSpec,
                      _: BootInstant,
                      _: usize,
                      _: Option<&PhaseReporter>|
             -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
                e1.release();
                r1.wait_release(Duration::from_secs(5)).expect("release");
                Ok((
                    make_test_session_with_cookies(&s.host, 123, 30, 4),
                    KePhaseTimings::default(),
                ))
            };
            t1.warm_cookies_with_policy_and_android_init(
                &clock,
                &s1,
                test_deadline_5s(&clock),
                4,
                floor1,
                &hs,
                || false,
            )
        });

        entered
            .handle()
            .wait_release(Duration::from_secs(5))
            .expect("entered");
        let clock = SequentialReader::bind();
        let high_calls = AtomicUsize::new(0);
        let hs_high = |s: &NtsServerSpec,
                       _: BootInstant,
                       _: usize,
                       _: Option<&PhaseReporter>|
         -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
            high_calls.fetch_add(1, Ordering::SeqCst);
            Ok((
                make_test_session_with_cookies(&s.host, 123, 31, 6),
                KePhaseTimings::default(),
            ))
        };
        let high_res = table
            .warm_cookies_with_policy_and_android_init(
                &clock,
                &spec,
                test_deadline_5s(&clock),
                4,
                floor2,
                &hs_high,
                || false,
            )
            .expect("higher-floor warm must run its own handshake");
        assert_eq!(high_calls.load(Ordering::SeqCst), 1);
        assert_eq!(high_res.fresh_cookies, 6);

        release.release();
        let low_res = low.join().expect("low").expect("low warm ok");
        assert_eq!(low_res.fresh_cookies, 4);
    }

    #[test]
    fn checkout_rechecks_a_missed_session_after_election() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460("election.test");
        let calls = Arc::new(AtomicUsize::new(0));
        let policy = Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
            Duration::from_secs(1_800_000_000),
        )));
        let other = table.clone();
        let s = spec.clone();
        let count = calls.clone();
        BEFORE_QUERY_ELECTION.set(Some(Box::new(move || {
            // Complete and retire another leader entirely within the gap.
            let clock = SequentialReader::bind();
            let (ctx, _) = other
                .checkout_with_policy_and_android_init(
                    &clock,
                    &s,
                    test_deadline_5s(&clock),
                    4,
                    policy,
                    &|_, _, _, _| {
                        count.fetch_add(1, Ordering::SeqCst);
                        Ok((
                            make_test_session_with_cookies(&s.host, 123, 40, 4),
                            KePhaseTimings::default(),
                        ))
                    },
                    || false,
                )
                .unwrap();
            assert_eq!(ctx.session_generation, 40);
            assert!(lock_recover(&other.inflight).is_empty());
        })));
        let clock = SequentialReader::bind();
        let (ctx, _) = table
            .checkout_with_policy_and_android_init(
                &clock,
                &spec,
                test_deadline_5s(&clock),
                4,
                policy,
                &|_, _, _, _| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok((
                        make_test_session_with_cookies(&spec.host, 123, 41, 4),
                        KePhaseTimings::default(),
                    ))
                },
                || false,
            )
            .unwrap();
        assert_eq!(ctx.session_generation, 40);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(lock_recover(&table.inflight).is_empty());
    }

    #[test]
    fn checkout_recheck_skips_expired_entries() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460("expired-gap.test");
        let t = table.clone();
        let s = spec.clone();
        BEFORE_QUERY_ELECTION.set(Some(Box::new(move || {
            let mut session = make_test_session_with_cookies(&s.host, 123, 40, 4);
            let ttl = i64::try_from(SESSION_TABLE_IDLE_TTL.as_micros()).unwrap();
            session.atime = BootInstant::from_micros(boottime_micros().saturating_sub(ttl));
            t.install(&s, session);
        })));
        let clock = SequentialReader::bind();
        let (ctx, _) = table
            .checkout_with(&clock, &spec, test_deadline_5s(&clock), 4, &|s, _, _, _| {
                Ok((
                    make_test_session_with_cookies(&s.host, 123, 41, 4),
                    KePhaseTimings::default(),
                ))
            })
            .unwrap();
        assert_eq!(ctx.session_generation, 41);
    }

    #[test]
    fn warm_waiter_on_a_cache_only_leader_still_forces_a_handshake() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460("warm-gap.test");
        let resume = BoundedRelease::new();
        let gate = resume.handle();
        let (rechecking, ready) = std::sync::mpsc::channel();
        let t = table.clone();
        let s = spec.clone();
        let query = thread::spawn(move || {
            let _shared = crate::nts::boottime::test_sync::shared();
            let other = t.clone();
            let sp = s.clone();
            BEFORE_QUERY_ELECTION.set(Some(Box::new(move || {
                other.install(&sp, make_test_session_with_cookies(&sp.host, 123, 40, 4));
            })));
            let clock = SequentialReader::bind();
            let first = std::cell::Cell::new(true);
            t.checkout_with_android_init(
                &clock,
                &s,
                test_deadline_5s(&clock),
                4,
                &|_, _, _, _| panic!("cache hit"),
                &|| {
                    if !first.replace(false) {
                        rechecking.send(()).unwrap();
                        gate.wait_release(Duration::from_secs(5)).unwrap();
                    }
                    false
                },
            )
            .unwrap()
            .0
            .session_generation
        });
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        let t = table.clone();
        let s = spec.clone();
        let warm = thread::spawn(move || {
            let _shared = crate::nts::boottime::test_sync::shared();
            let clock = SequentialReader::bind();
            t.warm_cookies_with(&clock, &s, test_deadline_5s(&clock), 4, &|sp, _, _, _| {
                Ok((
                    make_test_session_with_cookies(&sp.host, 123, 41, 7),
                    KePhaseTimings::default(),
                ))
            })
            .unwrap()
            .fresh_cookies
        });
        await_singleflight_state(
            &table,
            &session_key(&spec),
            Duration::from_secs(3),
            |slot| slot.is_some_and(|s| Arc::strong_count(s) == 3),
        );
        resume.release();
        assert_eq!(query.join().unwrap(), 40);
        assert_eq!(warm.join().unwrap(), 7);
        assert_eq!(
            lock_recover(&table.map)[&default_sf_key(&session_key(&spec))].generation,
            41
        );
    }

    /// Spawn a query that misses the cache, has a session installed before its
    /// election, and so becomes a cache-only leader. It holds at the election-time
    /// readiness recheck (after announcing on `rechecking`) until `gate` is
    /// released, keeping its slot in flight for the callers that join it.
    fn spawn_cache_only_query_leader(
        table: &Arc<SessionTable>,
        spec: &NtsServerSpec,
        retirable: bool,
        rechecking: std::sync::mpsc::Sender<()>,
        gate: ReleaseHandle,
    ) -> thread::JoinHandle<u64> {
        let (t, s) = (Arc::clone(table), spec.clone());
        thread::spawn(move || {
            let _shared = crate::nts::boottime::test_sync::shared();
            let (other, sp) = (t.clone(), s.clone());
            BEFORE_QUERY_ELECTION.set(Some(Box::new(move || {
                let session = if retirable {
                    pre_init_webpki_session(&sp.host, 40, 4)
                } else {
                    make_test_session_with_cookies(&sp.host, 123, 40, 4)
                };
                other.install(&sp, session);
            })));
            let clock = SequentialReader::bind();
            let samples = AtomicUsize::new(0);
            t.checkout_with_android_init(
                &clock,
                &s,
                test_deadline_5s(&clock),
                4,
                &|_, _, _, _| panic!("cache-only leader must not handshake"),
                &|| {
                    // Sample 0 is Phase A; sample 1 is the election-time recheck.
                    if samples.fetch_add(1, Ordering::SeqCst) == 1 {
                        rechecking.send(()).unwrap();
                        gate.wait_release(Duration::from_secs(5)).unwrap();
                    }
                    false
                },
            )
            .unwrap()
            .0
            .session_generation
        })
    }

    /// A cache-only query leader that served a retirable pre-bootstrap session
    /// must leave its waiters the same retry origin a fresh retirable handshake
    /// would: once JNI is ready one waiter retries and fails, and a sibling that
    /// only resumes afterwards shares that failure instead of handshaking again.
    #[test]
    fn checkout_cache_only_retirable_leader_shares_failed_retry_with_delayed_sibling() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = Arc::new(SessionTable::new());
        let host = "cache-only-retire.test";
        let spec = spec_4460(host);
        let key = session_key(&spec);
        let (enter, recheck, delay) = (
            BoundedRelease::new(),
            BoundedRelease::new(),
            BoundedRelease::new(),
        );
        let (at_election, both_missed) = std::sync::mpsc::channel();
        let (rechecking, leader_ready) = std::sync::mpsc::channel();
        let retry_calls = Arc::new(AtomicUsize::new(0));

        // Both siblings miss the empty cache, then hold before election so the
        // cache-only leader below is the one that registers the slot.
        let spawn_sibling = |delayed: bool| {
            let (t, s, calls) = (Arc::clone(&table), spec.clone(), Arc::clone(&retry_calls));
            let (enter, delay, at_election) = (enter.handle(), delay.handle(), at_election.clone());
            thread::spawn(move || {
                let _shared = crate::nts::boottime::test_sync::shared();
                BEFORE_QUERY_ELECTION.set(Some(Box::new(move || {
                    at_election.send(()).unwrap();
                    enter.wait_release(Duration::from_secs(5)).unwrap();
                })));
                let clock = SequentialReader::bind();
                let ready_calls = AtomicUsize::new(0);
                let hs =
                    |_: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        assert!(!delayed, "delayed sibling must share the failed retry");
                        Err(platform_retry_error())
                    };
                // The second sample is the post-wake Phase A probe: hold the
                // delayed sibling there until the other one has finished.
                let ready = || {
                    if delayed && ready_calls.fetch_add(1, Ordering::SeqCst) == 1 {
                        delay.wait_release(Duration::from_secs(5)).unwrap();
                    }
                    true
                };
                t.checkout_with_android_init(&clock, &s, test_deadline_5s(&clock), 4, &hs, &ready)
            })
        };
        let fast = spawn_sibling(false);
        let slow = spawn_sibling(true);
        for _ in 0..2 {
            both_missed.recv_timeout(Duration::from_secs(5)).unwrap();
        }

        let leader =
            spawn_cache_only_query_leader(&table, &spec, true, rechecking, recheck.handle());
        leader_ready.recv_timeout(Duration::from_secs(5)).unwrap();
        enter.release();
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) == 4)
        });
        recheck.release();
        assert_eq!(leader.join().expect("leader"), 40);
        let fast_res = fast.join().expect("fast sibling");
        assert!(lock_recover(&table.inflight)
            .get(&default_sf_key(&key))
            .is_none());
        delay.release();
        let slow_res = slow.join().expect("delayed sibling");
        for res in [fast_res, slow_res] {
            assert!(matches!(
                res,
                Err(NtsError::KeProtocol {
                    trust_backend: Some(TrustBackend::Platform),
                    ..
                })
            ));
        }
        assert_eq!(retry_calls.load(Ordering::SeqCst), 1);
    }

    #[derive(Clone, Copy)]
    enum SiblingRefresh {
        Success,
        Failure,
        Retirable,
        TimedOut,
        ClockFault,
    }

    impl SiblingRefresh {
        fn host(self) -> &'static str {
            match self {
                Self::Success => "warm-cache-only-ok.test",
                Self::Failure => "warm-cache-only-err.test",
                Self::Retirable => "warm-cache-only-retire.test",
                Self::TimedOut => "warm-cache-only-timeout.test",
                Self::ClockFault => "warm-cache-only-clock.test",
            }
        }

        /// Outcome of the `n`th handshake: the scripted refresh first, then, for
        /// the cases where a sibling must refresh for itself, a plain success.
        fn handshake(
            self,
            host: &str,
            n: usize,
        ) -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
            let ok = |session| Ok((session, KePhaseTimings::default()));
            let fail = |err| Err(HandshakeSlotErr::non_retriable(err));
            match (n, self) {
                (0, Self::Success) => ok(make_test_session_with_cookies(host, 123, 41, 7)),
                (0, Self::Failure) => Err(platform_retry_error()),
                (0, Self::Retirable) => ok(pre_init_webpki_session(host, 41, 5)),
                (0, Self::TimedOut) => fail(NtsError::Timeout {
                    phase: TimeoutPhase::Connect,
                    trust_backend: None,
                }),
                (0, Self::ClockFault) => fail(NtsError::clock_fault(
                    ClockFaultStage::Session,
                    &SequentialReader::bind(),
                )(
                    crate::nts::boottime::ClockFault::SyscallFailed { errno: 5 },
                )),
                (1, Self::Retirable | Self::TimedOut | Self::ClockFault) => {
                    ok(platform_session(host, 42, 7))
                }
                (n, _) => panic!("unexpected handshake #{n}"),
            }
        }

        /// Check what the first (fast) and second (delayed) warm-up returned.
        fn assert_outcomes(
            self,
            fast: Result<WarmCookiesResult, NtsError>,
            slow: Result<WarmCookiesResult, NtsError>,
            handshakes: usize,
        ) {
            let cookies =
                |r: Result<WarmCookiesResult, NtsError>| r.expect("refresh").fresh_cookies;
            match self {
                Self::Success => {
                    assert_eq!((cookies(fast), cookies(slow), handshakes), (7, 7, 1));
                }
                Self::Failure => {
                    assert!(matches!(fast, Err(NtsError::KeProtocol { .. })));
                    assert!(matches!(slow, Err(NtsError::KeProtocol { .. })));
                    assert_eq!(handshakes, 1);
                }
                // A retirable refresh is a pre-bootstrap outcome: never shared
                // while JNI readiness is unobserved, so the sibling refreshes.
                Self::Retirable => {
                    assert_eq!((cookies(fast), cookies(slow), handshakes), (5, 7, 2));
                }
                // A timeout belongs to the leader's own budget and a clock fault
                // to its reader. The delayed sibling still has budget, so it runs
                // its own handshake rather than inheriting either.
                Self::TimedOut => {
                    assert!(matches!(fast, Err(NtsError::Timeout { .. })));
                    assert_eq!((cookies(slow), handshakes), (7, 2));
                }
                Self::ClockFault => {
                    assert!(matches!(fast, Err(NtsError::ClockFault { .. })));
                    assert_eq!((cookies(slow), handshakes), (7, 2));
                }
            }
        }
    }

    /// Two warm-ups park on a cache-only query leader's slot. The first one
    /// refreshes; the second only resumes after that refresh has completed.
    fn run_warm_siblings_on_cache_only_slot_case(refresh: SiblingRefresh) {
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460(refresh.host());
        let key = session_key(&spec);
        let (recheck, delay) = (BoundedRelease::new(), BoundedRelease::new());
        let (rechecking, leader_ready) = std::sync::mpsc::channel();
        let handshakes = Arc::new(AtomicUsize::new(0));

        let leader =
            spawn_cache_only_query_leader(&table, &spec, false, rechecking, recheck.handle());
        leader_ready.recv_timeout(Duration::from_secs(5)).unwrap();

        let spawn_warm = |delayed: bool| {
            let (t, s, calls) = (Arc::clone(&table), spec.clone(), Arc::clone(&handshakes));
            let delay = delay.handle();
            thread::spawn(move || {
                let _shared = crate::nts::boottime::test_sync::shared();
                if delayed {
                    // Resume only once the other warm-up's refresh has completed.
                    BEFORE_RETRY_ELECTION.set(Some(Box::new(move || {
                        delay.wait_release(Duration::from_secs(5)).unwrap();
                    })));
                }
                let clock = SequentialReader::bind();
                let hs =
                    |sp: &NtsServerSpec, _: BootInstant, _: usize, _: Option<&PhaseReporter>| {
                        refresh.handshake(&sp.host, calls.fetch_add(1, Ordering::SeqCst))
                    };
                t.warm_cookies_with_android_init(
                    &clock,
                    &s,
                    test_deadline_5s(&clock),
                    4,
                    &hs,
                    &|| false,
                )
            })
        };
        let fast = spawn_warm(false);
        let slow = spawn_warm(true);
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) == 4)
        });
        recheck.release();
        assert_eq!(leader.join().expect("cache-only leader"), 40);
        let fast_res = fast.join().expect("fast warm-up");
        assert!(lock_recover(&table.inflight)
            .get(&default_sf_key(&key))
            .is_none());
        delay.release();
        let slow_res = slow.join().expect("delayed warm-up");
        refresh.assert_outcomes(fast_res, slow_res, handshakes.load(Ordering::SeqCst));
    }

    #[test]
    fn warm_waiters_on_a_cache_only_slot_share_a_completed_refresh() {
        let _shared = crate::nts::boottime::test_sync::shared();
        run_warm_siblings_on_cache_only_slot_case(SiblingRefresh::Success);
    }

    #[test]
    fn warm_waiters_on_a_cache_only_slot_share_a_completed_refresh_failure() {
        let _shared = crate::nts::boottime::test_sync::shared();
        run_warm_siblings_on_cache_only_slot_case(SiblingRefresh::Failure);
    }

    #[test]
    fn warm_waiters_on_a_cache_only_slot_do_not_share_a_retirable_refresh() {
        let _shared = crate::nts::boottime::test_sync::shared();
        run_warm_siblings_on_cache_only_slot_case(SiblingRefresh::Retirable);
    }

    #[test]
    fn warm_waiters_on_a_cache_only_slot_do_not_inherit_a_leaders_timeout_or_clock_fault() {
        let _shared = crate::nts::boottime::test_sync::shared();
        run_warm_siblings_on_cache_only_slot_case(SiblingRefresh::TimedOut);
        run_warm_siblings_on_cache_only_slot_case(SiblingRefresh::ClockFault);
    }

    /// Regression test for two concurrent incompatible leaders with a delayed
    /// query waiter:
    /// 1. Leader A (`AtLeast(floor2)`) starts and Waiter A (`AtLeast(floor2)`)
    ///    parks on Leader A's singleflight slot.
    /// 2. Leader B (`None`, incompatible) runs concurrently on its own slot.
    /// 3. Leader A succeeds (`gen 40`, 4 cookies), then Leader B succeeds
    ///    (`gen 41`, 4 cookies) into the same `SessionTable`.
    /// 4. Because `SessionTable::map` is policy-scoped (`SessionKey`), Leader B
    ///    does NOT overwrite Leader A's session: both Waiter A and a later
    ///    delayed `AtLeast(floor2)` caller draw cookies from `gen 40` with
    ///    **0 extra handshakes**.
    #[test]
    fn policy_scoped_session_cache_preserves_waiters_session_across_incompatible_leader() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let spec = spec_4460("vt-coexist.example");
        let floor2 = Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
            Duration::from_secs(1_800_000_000),
        )));
        let sf_key_a = SessionKey::new(session_key(&spec), floor2);
        let table = Arc::new(SessionTable::new());
        let a_calls = Arc::new(AtomicUsize::new(0));
        let b_calls = Arc::new(AtomicUsize::new(0));
        let a_entered = Arc::new(BoundedRelease::new());
        let a_release = BoundedRelease::new();
        let b_entered = Arc::new(BoundedRelease::new());
        let b_release = BoundedRelease::new();

        let leader_a = spawn_blocking_policy_leader(
            &table, &spec, floor2, 40, &a_calls, &a_entered, &a_release,
        );
        let leader_b =
            spawn_blocking_policy_leader(&table, &spec, None, 41, &b_calls, &b_entered, &b_release);

        a_entered
            .handle()
            .wait_release(Duration::from_secs(5))
            .expect("a entered");
        b_entered
            .handle()
            .wait_release(Duration::from_secs(5))
            .expect("b entered");

        // Waiter A parks on Leader A's slot and must NOT run a handshake.
        let tw = Arc::clone(&table);
        let sw = spec.clone();
        let resume = BoundedRelease::new();
        let parked = resume.handle();
        let (awake, woke) = std::sync::mpsc::channel();
        let waiter_a = thread::spawn(move || {
            let _shared = crate::nts::boottime::test_sync::shared();
            let clock = SequentialReader::bind();
            let hs = |_: &NtsServerSpec,
                      _: BootInstant,
                      _: usize,
                      _: Option<&PhaseReporter>|
             -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
                panic!("waiter A must reuse leader A's session, not start a second handshake");
            };
            let first_lookup = std::cell::Cell::new(true);
            tw.checkout_with_policy_and_android_init(
                &clock,
                &sw,
                test_deadline_5s(&clock),
                4,
                floor2,
                &hs,
                || {
                    // Phase A probes readiness before acquiring the map lock.
                    if !first_lookup.replace(false) {
                        awake.send(()).unwrap();
                        parked.wait_release(Duration::from_secs(5)).unwrap();
                    }
                    false
                },
            )
        });
        await_singleflight_state_for_policy(&table, &sf_key_a, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) >= 3)
        });

        a_release.release();
        let (ctx_a, _) = leader_a.join().expect("leader A").expect("leader A ok");
        woke.recv_timeout(Duration::from_secs(5))
            .expect("waiter A woke");
        b_release.release();
        let (ctx_b, _) = leader_b.join().expect("leader B").expect("leader B ok");
        resume.release();
        let (ctx_w, _) = waiter_a.join().expect("waiter A").expect("waiter A ok");
        assert_eq!(
            (ctx_a.session_generation, ctx_b.session_generation),
            (40, 41)
        );
        assert_eq!(ctx_w.session_generation, 40);
        assert_eq!(
            (
                a_calls.load(Ordering::SeqCst),
                b_calls.load(Ordering::SeqCst)
            ),
            (1, 1)
        );

        // A later delayed `AtLeast(floor2)` caller STILL hits Leader A's cached session.
        let clock = SequentialReader::bind();
        let (ctx_delayed, _) = table
            .checkout_with_policy_and_android_init(
                &clock,
                &spec,
                test_deadline_5s(&clock),
                4,
                floor2,
                &|_, _, _, _| panic!("delayed caller must hit Leader A's still-cached session"),
                || false,
            )
            .expect("delayed AtLeast caller hits gen 40");
        assert_eq!(ctx_delayed.session_generation, 40);
    }

    /// Generation-aware `deposit_cookies` / `evict_session` and host-wide
    /// `invalidate` work cleanly when multiple policies coexist in
    /// `SessionTable::map` for the same host.
    #[test]
    fn policy_scoped_cache_preserves_generation_deposit_eviction_and_host_invalidate() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let spec = spec_4460("vt-ops.example");
        let host_port = session_key(&spec);
        let floor = Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
            Duration::from_secs(1_800_000_000),
        )));
        let table = SessionTable::new();
        table.install(
            &spec,
            make_test_session_with_cookies(&spec.host, 123, 100, 1),
        );
        table.install_with_policy(
            &spec,
            floor,
            make_test_session_with_cookies(&spec.host, 123, 101, 1),
        );

        // Deposit targets only gen 101 (AtLeast), leaving gen 100 (None) at 1 cookie.
        table.deposit_cookies(&host_port, 101, vec![Zeroizing::new(vec![9, 9])]);
        {
            let g = table.map.lock().expect("table lock");
            assert_eq!(
                g.get(&SessionKey::new(host_port.clone(), None))
                    .expect("unpinned present")
                    .cookies_remaining(),
                1,
            );
            assert_eq!(
                g.get(&SessionKey::new(host_port.clone(), floor))
                    .expect("atLeast present")
                    .cookies_remaining(),
                2,
            );
        }

        // Evicting gen 100 drops ONLY the unpinned entry; gen 101 survives.
        table.evict_session(&host_port, 100, None);
        {
            let g = table.map.lock().expect("table lock");
            assert!(g.get(&SessionKey::new(host_port.clone(), None)).is_none());
            assert!(g.get(&SessionKey::new(host_port.clone(), floor)).is_some());
        }

        // Re-install unpinned, then verify `invalidate(spec)` drops BOTH policies.
        table.install(
            &spec,
            make_test_session_with_cookies(&spec.host, 123, 102, 1),
        );
        assert!(table.invalidate(&spec));
        assert!(!table.invalidate(&spec));
        assert!(table.map.lock().expect("table lock").is_empty());
    }

    #[test]
    fn invalidation_detaches_old_leaders_before_and_after_publication() {
        let _shared = crate::nts::boottime::test_sync::shared();
        for clear in [false, true] {
            for immediate in [false, true] {
                check_invalidation_order(clear, immediate);
            }
        }
    }

    fn check_invalidation_order(clear: bool, immediate: bool) {
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460("retire.test");
        let other = test_spec(spec.host.clone(), 4461);
        let floor = Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
            Duration::from_secs(123),
        )));
        let key = SessionKey::new(session_key(&spec), floor);
        table.install(
            &spec,
            make_test_session_with_cookies(&spec.host, 123, 38, 2),
        );
        table.install_with_policy(
            &other,
            floor,
            make_test_session_with_cookies(&other.host, 123, 39, 2),
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(BoundedRelease::new());
        let release = BoundedRelease::new();
        let old =
            spawn_blocking_policy_leader(&table, &spec, floor, 40, &calls, &started, &release);
        started
            .handle()
            .wait_release(Duration::from_secs(3))
            .unwrap();
        if clear {
            table.clear();
        } else {
            assert!(table.invalidate(&spec));
            assert!(!table.invalidate(&spec));
        }
        assert_eq!(
            lock_recover(&table.map).contains_key(&SessionKey::new(session_key(&other), floor)),
            !clear
        );
        assert!(!lock_recover(&table.map).contains_key(&SessionKey::unpinned(&session_key(&spec))));

        let finish_old = || {
            release.release();
            assert_eq!(old.join().unwrap().unwrap().0.session_generation, 40);
        };
        let next_started = Arc::new(BoundedRelease::new());
        let next_release = BoundedRelease::new();
        let start_next = || {
            spawn_blocking_policy_leader(
                &table,
                &spec,
                floor,
                41,
                &calls,
                &next_started,
                &next_release,
            )
        };
        let next = if immediate {
            let next = start_next();
            next_started
                .handle()
                .wait_release(Duration::from_secs(3))
                .expect("new caller must not join old slot");
            finish_old();
            assert!(
                lock_recover(&table.inflight).contains_key(&key),
                "old completion removed new leader"
            );
            next
        } else {
            finish_old();
            assert!(
                !lock_recover(&table.map).contains_key(&key),
                "old leader repopulated cache"
            );
            start_next()
        };
        next_release.release();
        assert_eq!(next.join().unwrap().unwrap().0.session_generation, 41);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(lock_recover(&table.map)[&key].generation, 41);
        assert!(lock_recover(&table.inflight).is_empty());
    }

    /// A detached leader publishes success to its waiters, but only its own
    /// caller can use that session. The parked query must elect a replacement
    /// with the time left on its original deadline.
    #[test]
    fn parked_query_replaces_a_detached_leader_within_its_original_deadline() {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample};
        let _exclusive = test_sync::exclusive();
        for clear in [false, true] {
            let table = Arc::new(SessionTable::new());
            let spec = spec_4460("retire-waiter.test");
            let key = session_key(&spec);
            let now = Arc::new(std::sync::atomic::AtomicI64::new(1_000));
            let release = BoundedRelease::new();
            let gate = release.handle();
            let (entered, started) = std::sync::mpsc::channel();
            let leader = {
                let (t, s, n) = (table.clone(), spec.clone(), now.clone());
                thread::spawn(move || {
                    test_sync::adopt_exclusive();
                    with_scripted_sec_clock(&n, |clock| {
                        let deadline = deadline_after(clock, Duration::from_secs(20));
                        t.checkout_with(clock, &s, deadline, 4, &|sp, _, _, _| {
                            entered.send(()).unwrap();
                            gate.wait_release(Duration::from_secs(5)).unwrap();
                            Ok((
                                make_test_session_with_cookies(&sp.host, 123, 40, 2),
                                KePhaseTimings::default(),
                            ))
                        })
                    })
                })
            };
            started.recv_timeout(Duration::from_secs(2)).unwrap();

            let (parking, parked) = std::sync::mpsc::channel();
            let waiter = {
                let (t, s, n) = (table.clone(), spec.clone(), now.clone());
                thread::spawn(move || {
                    test_sync::adopt_exclusive();
                    let mut reads = 0;
                    with_raw_override(
                        move || {
                            let sec = n.load(Ordering::SeqCst);
                            // Deadline anchor, cache lookup, then wait_until reads
                            // under the slot mutex, which it releases when parking.
                            reads += 1;
                            if reads == 3 {
                                parking.send(()).unwrap();
                            }
                            Ok(RawSample::Linux { sec, nsec: 0 })
                        },
                        || {
                            let clock = SequentialReader::bind();
                            let deadline = test_deadline_5s(&clock);
                            t.checkout_with(&clock, &s, deadline, 4, &|sp, retry_deadline, _, _| {
                                assert_eq!(retry_deadline, deadline);
                                assert_eq!(
                                    clock.remaining_until(retry_deadline).unwrap(),
                                    Duration::from_secs(1)
                                );
                                Ok((
                                    make_test_session_with_cookies(&sp.host, 123, 41, 2),
                                    KePhaseTimings::default(),
                                ))
                            })
                        },
                    )
                })
            };
            parked.recv_timeout(Duration::from_secs(2)).unwrap();
            {
                let inflight = lock_recover(&table.inflight);
                let slot = &inflight[&default_sf_key(&key)];
                assert_eq!(Arc::strong_count(slot), 3); // Registry, leader, waiter.
                assert!(lock_recover(&slot.result).is_none());
            }
            if clear {
                table.clear();
            } else {
                assert!(!table.invalidate(&spec));
            }
            now.store(1_004, Ordering::SeqCst);
            release.release();
            assert_eq!(leader.join().unwrap().unwrap().0.session_generation, 40);
            assert_eq!(waiter.join().unwrap().unwrap().0.session_generation, 41);
            assert_eq!(
                lock_recover(&table.map)[&default_sf_key(&key)].generation,
                41
            );
            assert!(lock_recover(&table.inflight).is_empty());
        }
    }

    #[test]
    fn invalidated_warm_up_cannot_overwrite_a_newer_session() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460("warm-retire.test");
        let (tx, rx) = std::sync::mpsc::channel();
        let release = BoundedRelease::new();
        let gate = release.handle();
        let t = table.clone();
        let s = spec.clone();
        let warm = thread::spawn(move || {
            let _shared = crate::nts::boottime::test_sync::shared();
            let clock = SequentialReader::bind();
            t.warm_cookies_with(&clock, &s, test_deadline_5s(&clock), 4, &|sp, _, _, _| {
                tx.send(()).unwrap();
                gate.wait_release(Duration::from_secs(5)).unwrap();
                Ok((
                    make_test_session_with_cookies(&sp.host, 123, 40, 2),
                    KePhaseTimings::default(),
                ))
            })
            .unwrap()
            .fresh_cookies
        });
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        // No cached entry, but this must still retire the active handshake.
        assert!(!table.invalidate(&spec));
        table.install(
            &spec,
            make_test_session_with_cookies(&spec.host, 123, 41, 3),
        );
        release.release();
        assert_eq!(warm.join().unwrap(), 2);
        assert_eq!(
            lock_recover(&table.map)[&SessionKey::unpinned(&session_key(&spec))].generation,
            41
        );
        assert!(lock_recover(&table.inflight).is_empty());
    }

    /// A detached leader that panics must still wake its own waiters with the
    /// abort error, and must leave the replacement slot a later caller elected
    /// for the same key registered, so callers keep joining it.
    #[test]
    fn panicking_detached_leader_aborts_old_waiters_and_spares_the_replacement() {
        let _shared = crate::nts::boottime::test_sync::shared();
        for clear in [false, true] {
            check_detached_leader_panic(clear);
        }
    }

    type HandshakeBody =
        Box<dyn Fn(&NtsServerSpec) -> Result<(Session, KePhaseTimings), NtsError> + Send>;

    fn check_detached_leader_panic(clear: bool) {
        let table = Arc::new(SessionTable::new());
        let spec = spec_4460(if clear {
            "retire-panic-clear.test"
        } else {
            "retire-panic.test"
        });
        let key = session_key(&spec);
        let (old_gate, new_gate) = (BoundedRelease::new(), BoundedRelease::new());
        let (old_entered, old_started) = std::sync::mpsc::channel();
        let (new_entered, new_started) = std::sync::mpsc::channel();
        let spawn_caller = |hs: HandshakeBody| {
            let (t, s) = (Arc::clone(&table), spec.clone());
            thread::spawn(move || {
                let _shared = crate::nts::boottime::test_sync::shared();
                let clock = SequentialReader::bind();
                t.checkout_with(&clock, &s, test_deadline_5s(&clock), 4, &|sp, _, _, _| {
                    hs(sp)
                })
            })
        };

        let gate = old_gate.handle();
        let old_leader = spawn_caller(Box::new(move |_| {
            old_entered.send(()).unwrap();
            gate.wait_release(Duration::from_secs(5)).unwrap();
            panic!("detached handshake panics");
        }));
        old_started.recv_timeout(Duration::from_secs(5)).unwrap();
        let old_waiter = spawn_caller(Box::new(|_| panic!("old waiter must not handshake")));
        // Registry entry + leader guard + parked waiter.
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) == 3)
        });

        if clear {
            table.clear();
        } else {
            assert!(!table.invalidate(&spec));
        }
        assert!(lock_recover(&table.inflight).is_empty());

        let gate = new_gate.handle();
        let replacement = spawn_caller(Box::new(move |sp| {
            new_entered.send(()).unwrap();
            gate.wait_release(Duration::from_secs(5)).unwrap();
            Ok((
                make_test_session_with_cookies(&sp.host, 123, 41, 4),
                KePhaseTimings::default(),
            ))
        }));
        new_started.recv_timeout(Duration::from_secs(5)).unwrap();
        let replacement_slot = Arc::as_ptr(
            lock_recover(&table.inflight)
                .get(&default_sf_key(&key))
                .expect("replacement leader registers its own slot"),
        );
        let late_joiner = spawn_caller(Box::new(|_| {
            panic!("late caller must join the replacement")
        }));
        await_singleflight_state(&table, &key, Duration::from_secs(5), |slot| {
            slot.is_some_and(|s| Arc::strong_count(s) == 3)
        });

        old_gate.release();
        assert!(
            old_leader.join().is_err(),
            "old handshake must have panicked"
        );
        match old_waiter.join().expect("old waiter").err() {
            Some(NtsError::Internal(msg)) => assert!(msg.contains("aborted"), "{msg}"),
            other => panic!("old waiter must receive the abort error, got {other:?}"),
        }
        {
            let inflight = lock_recover(&table.inflight);
            let survivor = inflight
                .get(&default_sf_key(&key))
                .expect("old leader's unwind removed the replacement slot");
            assert!(std::ptr::eq(Arc::as_ptr(survivor), replacement_slot));
            assert_eq!(Arc::strong_count(survivor), 3, "late caller left the slot");
        }

        new_gate.release();
        assert_eq!(
            replacement.join().unwrap().unwrap().0.session_generation,
            41
        );
        assert_eq!(
            late_joiner.join().unwrap().unwrap().0.session_generation,
            41
        );
        assert_eq!(
            lock_recover(&table.map)[&default_sf_key(&key)].generation,
            41
        );
        assert!(lock_recover(&table.inflight).is_empty());
    }

    /// `invalidate(spec)` detaches only that endpoint's in-flight handshake. The
    /// handshake of another port on the same host, and of another host, stays
    /// registered, is joined by a later caller and still installs its session.
    #[test]
    fn targeted_invalidation_leaves_other_endpoints_in_flight_handshakes_alone() {
        let _shared = crate::nts::boottime::test_sync::shared();
        let table = Arc::new(SessionTable::new());
        let target = spec_4460("invalidate-target.test");
        let same_host = test_spec(target.host.clone(), 4461);
        let other_host = spec_4460("invalidate-other.test");
        let calls = Arc::new(AtomicUsize::new(0));
        let release = BoundedRelease::new();
        let leaders: Vec<_> = [(&target, 40), (&same_host, 41), (&other_host, 42)]
            .into_iter()
            .map(|(spec, generation)| {
                let entered = Arc::new(BoundedRelease::new());
                let leader = spawn_blocking_policy_leader(
                    &table, spec, None, generation, &calls, &entered, &release,
                );
                entered
                    .handle()
                    .wait_release(Duration::from_secs(3))
                    .expect("leader enters its handshake");
                leader
            })
            .collect();
        assert_eq!(lock_recover(&table.inflight).len(), 3);

        assert!(!table.invalidate(&target));

        {
            let inflight = lock_recover(&table.inflight);
            assert!(!inflight.contains_key(&default_sf_key(&session_key(&target))));
            for survivor in [&same_host, &other_host] {
                let slot = inflight
                    .get(&default_sf_key(&session_key(survivor)))
                    .expect("an unrelated endpoint's slot stays registered");
                assert!(!slot.retired.load(Ordering::Acquire));
            }
        }
        // A later caller for a surviving endpoint joins its handshake.
        let (t, s) = (Arc::clone(&table), same_host.clone());
        let joiner = thread::spawn(move || {
            let _shared = crate::nts::boottime::test_sync::shared();
            let clock = SequentialReader::bind();
            t.checkout_with(&clock, &s, test_deadline_5s(&clock), 4, &|_, _, _, _| {
                panic!("a caller for a surviving endpoint must join its handshake")
            })
        });
        await_singleflight_state(
            &table,
            &session_key(&same_host),
            Duration::from_secs(5),
            |slot| slot.is_some_and(|s| Arc::strong_count(s) == 3),
        );

        release.release();
        for leader in leaders {
            leader.join().unwrap().unwrap();
        }
        assert_eq!(joiner.join().unwrap().unwrap().0.session_generation, 41);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            3,
            "the joiner ran no handshake"
        );
        let map = lock_recover(&table.map);
        assert!(!map.contains_key(&default_sf_key(&session_key(&target))));
        assert_eq!(
            map[&default_sf_key(&session_key(&same_host))].generation,
            41
        );
        assert_eq!(
            map[&default_sf_key(&session_key(&other_host))].generation,
            42
        );
        drop(map);
        assert!(lock_recover(&table.inflight).is_empty());
    }

    #[test]
    fn sixty_fifth_policy_evicts_oldest_entry_across_the_shared_table() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        let now = Arc::new(std::sync::atomic::AtomicI64::new(1_000));
        with_scripted_sec_clock(&now, |clock| {
            let table = SessionTable::new();
            let spec = spec_4460("policy-cap.test");
            let key = SessionKey::unpinned(&session_key(&spec));
            let mut original = make_test_session_with_cookies(&spec.host, 123, 1, 2);
            original.atime = clock.instant().unwrap();
            lock_recover(&table.map).insert(key.clone(), original);
            for i in 1..=64 {
                now.fetch_add(1, Ordering::SeqCst);
                let floor = Some(VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(
                    Duration::from_secs(i),
                )));
                table
                    .warm_cookies_with_policy_and_android_init(
                        clock,
                        &spec,
                        test_deadline_5s(clock),
                        4,
                        floor,
                        &|sp, _, _, _| {
                            Ok((
                                make_test_session_with_cookies(&sp.host, 123, i + 1, 2),
                                KePhaseTimings::default(),
                            ))
                        },
                        || false,
                    )
                    .unwrap();
                let map = lock_recover(&table.map);
                assert_eq!(map.contains_key(&key), i < 64);
                assert!(map.contains_key(&SessionKey::new(session_key(&spec), floor)));
            }
            assert_eq!(lock_recover(&table.map).len(), 64);
        });
    }

    /// Phase A retirement on `checkout` drops a cached entry stamped under a
    /// retired clock generation (`ClockFault::GenerationChanged`) instead of
    /// serving it, and falls through to a fresh handshake.
    #[test]
    fn checkout_retires_foreign_generation_session_and_rehandshakes() {
        let _exclusive = crate::nts::boottime::test_sync::exclusive();
        let spec = spec_4460("vt-foreign-gen.example");
        let table = SessionTable::new();
        table.install(
            &spec,
            make_test_session_with_cookies(&spec.host, 123, 200, 4),
        );

        // Advance the clock generation so the cached entry's `atime` is foreign.
        crate::nts::boottime::invalidate_generation();

        let clock = SequentialReader::bind();
        let calls = AtomicUsize::new(0);
        let hs = |s: &NtsServerSpec,
                  _: BootInstant,
                  _: usize,
                  _: Option<&PhaseReporter>|
         -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok((
                make_test_session_with_cookies(&s.host, 123, 201, 4),
                KePhaseTimings::default(),
            ))
        };
        let (ctx, _) = table
            .checkout_with_policy_and_android_init(
                &clock,
                &spec,
                test_deadline_5s(&clock),
                4,
                None,
                &hs,
                || false,
            )
            .expect("foreign-generation entry must be retired and re-handshaken");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(ctx.session_generation, 201);
    }
}

mod wire_and_cookie_logging {
    use super::*;

    #[test]
    #[expect(
        unsafe_code,
        reason = "constructs a test-only FRB Dart2RustMessageSse from an owned \
              leaked Vec via the exact `from_wire` path used at FFI entry"
    )]
    fn frb_sse_decode_verification_time_matches_canonical_wire_frames() {
        use crate::frb_generated::SseDecode;
        use flutter_rust_bridge::for_generated::{
            into_leak_vec_ptr, Dart2RustMessageSse, SseDeserializer,
        };

        fn decode_wire(bytes: Vec<u8>) -> Option<VerificationTime> {
            let (ptr, len) = into_leak_vec_ptr(bytes);
            // SAFETY: `(ptr, len)` came from `into_leak_vec_ptr` with exact length `len`.
            let msg = unsafe { Dart2RustMessageSse::from_wire(ptr, len, len) };
            let mut deserializer = SseDeserializer::new(msg);
            let decoded = <Option<VerificationTime> as SseDecode>::sse_decode(&mut deserializer);
            deserializer.end();
            decoded
        }

        fn tagged_frame(tag: i32, ms: i64) -> Vec<u8> {
            let mut out = Vec::with_capacity(13);
            out.push(1u8);
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&ms.to_le_bytes());
            out
        }

        // Canonical wire vectors mirrored in Dart's `test/api_smoke_test.dart`
        // ("generated FRB SSE encoder serializes null, exact, and sub-second
        // atLeast onto the canonical tagged wire frame through ntsQuery"):
        // 2026-06-01T00:00:00Z = 1_780_272_000 s.
        assert_eq!(decode_wire(vec![0u8]), None);
        assert_eq!(
            validate_verification_time(decode_wire(vec![0u8])).expect("None resolves"),
            None
        );

        // Tag 0 = Exact: sub-second milliseconds truncate down to whole seconds.
        let exact_decoded = decode_wire(tagged_frame(0, 1_780_272_000_999));
        assert_eq!(
            exact_decoded,
            Some(VerificationTime::Exact(1_780_272_000_999))
        );
        assert_eq!(
            validate_verification_time(exact_decoded).expect("Exact resolves"),
            Some(VerificationTimePolicy::Exact(
                rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(1_780_272_000))
            ))
        );

        // Tag 1 = AtLeast: sub-second milliseconds (both +1ms and +500ms) round UP
        // to the next whole second so `effective_now >= floor` always holds.
        for ms in [1_780_272_000_001i64, 1_780_272_000_500i64] {
            let at_least_decoded = decode_wire(tagged_frame(1, ms));
            assert_eq!(at_least_decoded, Some(VerificationTime::AtLeast(ms)));
            assert_eq!(
                validate_verification_time(at_least_decoded).expect("AtLeast resolves"),
                Some(VerificationTimePolicy::AtLeast(
                    rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(
                        1_780_272_001
                    ))
                ))
            );
        }
    }

    /// Pin that `log_cookie_drops` logs aggregate `WARN` records on `nts::ntp`
    /// for both oversized (> `MAX_COOKIE_LEN`) and undersized
    /// (< `MIN_REQUEST_COOKIE_LEN`) encrypted cookies independently, stays
    /// silent when neither counter is non-zero, and never logs cookie bytes.
    #[test]
    fn log_cookie_drops_warns_on_undersized_and_oversized_without_leaking_cookie_bytes() {
        use crate::nts::ntp::{NtpHeader, ServerResponse, MIN_REQUEST_COOKIE_LEN};
        use crate::nts::test_helpers::capture_thread_logs;
        use zeroize::Zeroizing;

        let secret_marker = b"COOKIE-SECRET-MARKER-DO-NOT-LOG";
        let secret_debug = format!("{secret_marker:?}");
        let secret_hex = format!(
            "{:02x}{:02x}{:02x}{:02x}",
            secret_marker[0], secret_marker[1], secret_marker[2], secret_marker[3],
        );
        let assert_no_cookie_leak = |records: &[(log::Level, String, String)]| {
            for (_, _, msg) in records {
                assert!(
                    !msg.contains("COOKIE-SECRET-MARKER"),
                    "ASCII cookie marker leaked into log: {msg:?}",
                );
                assert!(
                    !msg.contains(&secret_debug),
                    "Debug byte-list cookie representation leaked into log: {msg:?}",
                );
                assert!(
                    !msg.to_ascii_lowercase().contains(&secret_hex),
                    "hex cookie prefix leaked into log: {msg:?}",
                );
            }
        };
        let base_response = |oversized: usize, undersized: usize| ServerResponse {
            header: NtpHeader::client_request(0),
            unique_id: vec![0xAA; 32],
            fresh_cookies: vec![Zeroizing::new(secret_marker.to_vec())],
            oversized_cookies_dropped: oversized,
            undersized_cookies_dropped: undersized,
        };

        // Zero drops -> no warnings.
        let (_, clean_logs) = capture_thread_logs(|| {
            super::log_cookie_drops(&base_response(0, 0), "ntp.example", 123);
        });
        assert!(
            clean_logs.is_empty(),
            "zero drops must not emit logs: {clean_logs:?}",
        );

        // Undersized drops only -> single aggregate WARN naming minimum,
        // host, kept count, and never leaking cookie bytes.
        let (_, under_logs) = capture_thread_logs(|| {
            super::log_cookie_drops(&base_response(0, 3), "ntp.under.example", 123);
        });
        assert_eq!(
            under_logs.len(),
            1,
            "expected 1 undersized warning, got {under_logs:?}",
        );
        assert_eq!(under_logs[0].0, log::Level::Warn);
        assert_eq!(under_logs[0].1, "nts::ntp");
        assert!(
            under_logs[0].2.contains(&format!(
                "3 cookie(s) below the {MIN_REQUEST_COOKIE_LEN}-byte minimum"
            )),
            "missing aggregate undersized drop message: {:?}",
            under_logs[0].2,
        );
        assert!(under_logs[0].2.contains("host=ntp.under.example port=123"));
        assert!(under_logs[0].2.contains("kept=1"));
        assert_no_cookie_leak(&under_logs);

        // Oversized drops only -> single aggregate WARN with existing wording
        // (IPv6 literal stays unambiguous with separate host/port fields).
        let (_, over_logs) = capture_thread_logs(|| {
            super::log_cookie_drops(&base_response(2, 0), "2001:db8::1", 123);
        });
        assert_eq!(
            over_logs.len(),
            1,
            "expected 1 oversized warning, got {over_logs:?}",
        );
        assert_eq!(over_logs[0].0, log::Level::Warn);
        assert_eq!(over_logs[0].1, "nts::ntp");
        assert!(
            over_logs[0].2.contains(&format!(
                "2 cookie(s) over the {}-byte cap",
                crate::nts::cookies::MAX_COOKIE_LEN
            )),
            "missing aggregate oversized drop message: {:?}",
            over_logs[0].2,
        );
        assert!(over_logs[0].2.contains("host=2001:db8::1 port=123"));
        assert!(over_logs[0].2.contains("kept=1"));
        assert_no_cookie_leak(&over_logs);

        // Both drops in one response -> two independent aggregate WARNs.
        let (_, both_logs) = capture_thread_logs(|| {
            super::log_cookie_drops(&base_response(1, 2), "ntp.both.example", 123);
        });
        assert_eq!(
            both_logs.len(),
            2,
            "expected 2 independent warnings, got {both_logs:?}",
        );
        assert!(both_logs.iter().all(|(lvl, _, _)| *lvl == log::Level::Warn));
        assert!(both_logs
            .iter()
            .any(|(_, t, m)| t == "nts::ntp" && m.contains("1 cookie(s) over the")));
        assert!(both_logs
            .iter()
            .any(|(_, t, m)| t == "nts::ntp" && m.contains("2 cookie(s) below the")));
        assert_no_cookie_leak(&both_logs);
    }

    /// Build an authenticated NTP reply for `req` (sealed under the all-zero S2C
    /// key of [`make_test_session`]) containing 1 conforming cookie, 1 undersized
    /// (4-byte) cookie, and 1 oversized cookie (`MAX_COOKIE_LEN + 1` bytes).
    fn seal_mixed_cookie_drop_reply(req: &[u8]) -> Vec<u8> {
        use crate::nts::ntp::{
            encode_authenticator_body, encode_extension, ext_type, mode, parse_extensions,
            NtpHeader, HEADER_LEN, VERSION_4,
        };

        let req_hdr_bytes: [u8; HEADER_LEN] = req[..HEADER_LEN].try_into().expect("NTP header");
        let req_t1 = NtpHeader::from_bytes(&req_hdr_bytes).transmit_timestamp;
        let req_uid = parse_extensions(&req[HEADER_LEN..])
            .expect("parse request extensions")
            .into_iter()
            .find(|e| e.field_type == ext_type::UNIQUE_IDENTIFIER)
            .expect("request UID")
            .body;

        let s2c = AeadKey::from_keying_material(aead_ids::AES_SIV_CMAC_256, &[0u8; 32])
            .expect("S2C key matching make_test_session");
        let mut reply_hdr = NtpHeader::client_request(0xCAFE_BABE_1234_5678);
        reply_hdr.li_vn_mode = (VERSION_4 << 3) | mode::SERVER;
        reply_hdr.stratum = 1;
        reply_hdr.origin_timestamp = req_t1;
        reply_hdr.receive_timestamp = 0xCAFE_BABE_1234_0000;
        reply_hdr.transmit_timestamp = 0xCAFE_BABE_1234_5678;

        let mut packet = reply_hdr.to_bytes().to_vec();
        packet.extend_from_slice(&encode_extension(ext_type::UNIQUE_IDENTIFIER, &req_uid));

        let mut plaintext = encode_extension(ext_type::NTS_COOKIE, &[0x42u8; 16]);
        plaintext.extend_from_slice(&[0x02, 0x04, 0x00, 0x08, 0x11, 0x22, 0x33, 0x44]);
        let oversized = vec![0xDDu8; crate::nts::cookies::MAX_COOKIE_LEN + 1];
        plaintext.extend_from_slice(&encode_extension(ext_type::NTS_COOKIE, &oversized));

        let mut nonce = vec![0u8; s2c.nonce_len()];
        getrandom::fill(&mut nonce).expect("generate reply nonce");
        let ct = s2c.seal_packet(&packet, &nonce, &plaintext).expect("seal");
        let auth = encode_authenticator_body(&nonce, &ct, 0).expect("encode auth");
        packet.extend_from_slice(&encode_extension(ext_type::NTS_AUTHENTICATOR, &auth));
        packet
    }

    /// Loopback regression for `nts_query_inner`: when a cached session's KE
    /// endpoint (`spec.host`/`spec.port`) differs from its redirected NTPv4
    /// endpoint (`ctx.ntpv4_host`/`ctx.ntpv4_port`), cookie-drop `WARN` logs
    /// must attribute the drops to the NTP endpoint rather than the KE endpoint.
    #[test]
    fn query_cookie_drop_warning_logs_ntp_endpoint_not_ke_endpoint() {
        use crate::nts::ntp::MIN_REQUEST_COOKIE_LEN;
        use crate::nts::test_helpers::capture_thread_logs;
        use std::net::UdpSocket;
        use std::thread;

        let _shared = crate::nts::boottime::test_sync::shared();
        let server = UdpSocket::bind("127.0.0.1:0").expect("bind loopback NTP server");
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set server read timeout");
        let ntp_port = server.local_addr().expect("server local addr").port();

        let ke_host = "ke.redirect.example";
        let ke_port: u16 = if ntp_port == 4460 { 4461 } else { 4460 };

        let client = NtsClient::new();
        let key = SessionKey::unpinned(&format!("{ke_host}:{ke_port}"));
        let mut session = make_test_session("127.0.0.1", ntp_port, next_session_generation());
        session.jar.put_many([vec![0xEF; 64]]);
        lock_recover(&client.table.map).insert(key, session);

        let handler = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (n, src) = server.recv_from(&mut buf).expect("server recv_from");
            let reply = seal_mixed_cookie_drop_reply(&buf[..n]);
            server.send_to(&reply, src).expect("send reply");
        });

        let (result, logs) = capture_thread_logs(|| {
            client.query(test_spec(ke_host.to_owned(), ke_port), 2_000, 64, None)
        });
        handler.join().expect("server thread panicked");

        let sample = result.expect("query with mixed cookie drops must still succeed");
        assert_eq!(sample.fresh_cookies, 1);

        let ntp_warns: Vec<&str> = logs
            .iter()
            .filter(|(lvl, target, _)| *lvl == log::Level::Warn && target == "nts::ntp")
            .map(|(_, _, msg)| msg.as_str())
            .collect();
        assert_eq!(
            ntp_warns.len(),
            2,
            "expected both undersized and oversized nts::ntp warnings, got {ntp_warns:?}",
        );
        let expected_endpoint = format!("host=127.0.0.1 port={ntp_port} ");
        let expected_port_field = format!("port={ntp_port}");
        let ke_port_field = format!("port={ke_port}");
        assert!(
            ntp_warns.iter().any(|m| m.contains(&format!(
                "1 cookie(s) below the {MIN_REQUEST_COOKIE_LEN}-byte minimum"
            ))),
            "missing undersized warning in {ntp_warns:?}",
        );
        assert!(
            ntp_warns.iter().any(|m| m.contains(&format!(
                "1 cookie(s) over the {}-byte cap",
                crate::nts::cookies::MAX_COOKIE_LEN
            ))),
            "missing oversized warning in {ntp_warns:?}",
        );
        for msg in &ntp_warns {
            let tokens: Vec<&str> = msg.split_whitespace().collect();
            assert!(
                msg.contains(&expected_endpoint) && tokens.contains(&expected_port_field.as_str()),
                "warning must attribute drops to NTP endpoint ({expected_endpoint}): {msg:?}",
            );
            assert!(
                tokens.contains(&"kept=1"),
                "missing kept count token: {msg:?}",
            );
            assert!(
            !msg.contains(ke_host) && !tokens.contains(&ke_port_field.as_str()),
            "warning must not attribute NTP reply to KE endpoint ({ke_host}:{ke_port}): {msg:?}",
        );
        }
    }
}
