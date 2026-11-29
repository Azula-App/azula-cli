//! Whether a send was delivered (cli-send-delivery-truthfulness).
//!
//! A write to a QUIC stream completes when the bytes are in the local send
//! buffer, so "the write succeeded" says nothing about the far side. Two ways a
//! send reported as delivered was in fact lost:
//!
//! - **The peer turned the session away.** The azula app reads a dialing
//!   session's `Hello` and, if it will not admit it (a session whose machine
//!   root is not a contact; on the CHAT ALPN, a request already pending), calls
//!   `finish()` on its own half and never reads again. Its receive half and the
//!   connection linger until the Kotlin object is collected, so our writes keep
//!   succeeding after the refusal and QUIC acknowledges every byte — the app's
//!   stack takes them whether or not the app reads them. A relay or a peer
//!   bridge refuses by closing the connection instead, and even that can read
//!   as fully acknowledged, because the peer's stack acknowledges the bytes
//!   before its application decides to close. The one sign either way is the
//!   end of *our* receive half, which arrives about a round trip plus the
//!   peer's processing after our `Hello` — after the first send's writes have
//!   already completed (measured in this module's tests).
//! - **A one-shot process exited first.** A verb wrote, printed `ok`, and
//!   dropped its endpoint a millisecond later, before the bytes were on the
//!   wire. That one QUIC does answer: `finish()` then `stopped()` resolves
//!   once the peer's stack has acknowledged everything.
//!
//! So a send counts as delivered once the connection it went out on has
//! outlived its **admission window** — twice the round trip plus
//! [`ADMISSION_GRACE`] after this session attached a connection it dialed (one
//! the peer dialed in is admitted on arrival) — without the peer ending it;
//! and, for a one-shot verb, once the peer has acknowledged every byte, so the
//! process can close and exit without losing them. The window is an inference
//! from the absence of a refusal, not a positive signal: the app sends nothing
//! when it admits a session. A refusal later than the window would be reported
//! as delivered once, and the next send would see the ended connection.

use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError, ReadError, StoppedError};
use tokio::time::Instant;

use super::device::DeviceMap;
use crate::mailbox;

/// Margin, on top of twice the round trip, that a peer has to turn a freshly
/// dialed connection away. The app decides as soon as it has read `Hello`, with
/// no network round trip of its own; on hardware its close landed about 60 ms
/// after connecting.
pub(crate) const ADMISSION_GRACE: Duration = Duration::from_millis(500);

/// Round trip assumed when a connection has no estimate yet.
const ASSUMED_RTT: Duration = Duration::from_millis(250);

/// How often a waiting send looks at its connection.
const POLL: Duration = Duration::from_millis(10);

/// How long a one-shot send waits for the peer to acknowledge its bytes before
/// treating them as lost.
pub(crate) const ACK_TIMEOUT: Duration = Duration::from_secs(10);

/// As [`ACK_TIMEOUT`], for the connections a closing session settles on its
/// way out (see `SessionCore::close`) — shorter, since a verb's own send has
/// already been confirmed by then and these only hold up its exit.
pub(crate) const CLOSE_ACK_TIMEOUT: Duration = Duration::from_secs(5);

/// How a connection's stream ended, as its reader saw it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StreamEnd {
    /// The peer ended it: finished its half, reset it, or closed the
    /// connection.
    ByPeer,
    /// Anything else: an idle timeout, a local close, a malformed frame.
    Lost,
}

impl StreamEnd {
    /// Classify a read error from a connection's reader.
    pub(crate) fn of_read_error(e: &anyhow::Error) -> Self {
        match read_error(e) {
            Some(ReadError::Reset(_)) => StreamEnd::ByPeer,
            Some(ReadError::ConnectionLost(e)) if closed_by_peer(e) => StreamEnd::ByPeer,
            _ => StreamEnd::Lost,
        }
    }
}

/// Whether a reader's error is only the connection closing in the ordinary
/// way — by the peer, or by this session on its way out (every one-shot verb
/// now closes its endpoint) — rather than a fault worth a warning.
pub(crate) fn is_orderly_close(e: &anyhow::Error) -> bool {
    match read_error(e) {
        Some(ReadError::ConnectionLost(e)) => {
            closed_by_peer(e) || matches!(e, ConnectionError::LocallyClosed)
        }
        _ => false,
    }
}

/// The QUIC read error under a reader's error, if that is what it is.
fn read_error(e: &anyhow::Error) -> Option<&ReadError> {
    e.downcast_ref::<std::io::Error>()
        .and_then(|io| io.get_ref())
        .and_then(|inner| inner.downcast_ref::<ReadError>())
}

fn closed_by_peer(e: &ConnectionError) -> bool {
    matches!(
        e,
        ConnectionError::ApplicationClosed(_) | ConnectionError::ConnectionClosed(_)
    )
}

/// What became of what was written on one connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Delivery {
    /// The peer kept the connection past its admission window (and, for a
    /// one-shot send, acknowledged every byte).
    Admitted,
    /// The peer ended the connection inside the window: it took the
    /// connection and then turned the session away.
    Refused,
    /// The connection went away for some other reason, or the bytes were never
    /// acknowledged.
    Lost,
}

/// The admission window for a connection this session just dialed.
pub(crate) fn admission_window(connection: &Connection) -> Duration {
    let rtt = connection
        .paths()
        .iter()
        .find(|p| p.is_selected())
        .map(|p| p.rtt())
        .unwrap_or(ASSUMED_RTT);
    ADMISSION_GRACE + rtt * 2
}

/// Wait out `generation`'s admission window on `name` (returning early if the
/// connection ends) and say whether the peer kept it. No side effects.
pub(crate) async fn admission(devices: &DeviceMap, name: &str, generation: u64) -> Delivery {
    loop {
        let wait = {
            let guard = devices.lock().await;
            let Some(conn) = guard.get(name) else {
                return Delivery::Lost;
            };
            if let Some((g, end)) = conn.ended {
                if g == generation {
                    return match end {
                        StreamEnd::ByPeer => Delivery::Refused,
                        StreamEnd::Lost => Delivery::Lost,
                    };
                }
            }
            if conn.generation != generation {
                // Replaced by a newer connection (the phone dialing in, an
                // explicit `connect`) without this one having ended: nothing
                // says the peer refused it.
                return Delivery::Admitted;
            }
            if !conn.connected {
                // Explicitly disconnected.
                return Delivery::Lost;
            }
            let now = Instant::now();
            match conn.admitted_at {
                Some(at) if at > now => at - now,
                _ => return Delivery::Admitted,
            }
        };
        tokio::time::sleep(wait.min(POLL)).await;
    }
}

/// `generation` on `name` is admitted: drop the queued mail its dial wrote into
/// it from the mailbox.
async fn release_flushed(devices: &DeviceMap, name: &str, generation: u64) {
    let flushed = {
        let mut guard = devices.lock().await;
        guard
            .get_mut(name)
            .and_then(|conn| conn.flushed.take_if(|(g, _)| *g == generation))
            .map(|(_, frames)| frames)
    };
    if let Some(frames) = flushed {
        mailbox::remove_delivered(name, &frames);
    }
}

/// For a connection that stays open: wait out its admission window and say
/// whether the peer kept it, clearing queued mail its dial flushed if so.
pub(crate) async fn await_admission(devices: &DeviceMap, name: &str, generation: u64) -> Delivery {
    let delivery = admission(devices, name, generation).await;
    if delivery == Delivery::Admitted {
        release_flushed(devices, name, generation).await;
    }
    delivery
}

/// For a one-shot session about to exit: wait out the admission window, then
/// finish the stream and wait (up to `ack_timeout`) for the peer to acknowledge
/// everything written on it, clearing queued mail its dial flushed only then.
///
/// The order matters. Finishing first would let a peer that closes once it has
/// read to the end — a relay, a peer bridge — look like one that refused us.
/// Once the window has passed, a peer that closes the connection is taken to
/// have read everything (it was admitted, and closing on our end-of-stream is
/// what those peers do); the close can race the final acknowledgement.
pub(crate) async fn finish_and_confirm(
    devices: &DeviceMap,
    name: &str,
    generation: u64,
    ack_timeout: Duration,
) -> Delivery {
    let delivery = admission(devices, name, generation).await;
    if delivery != Delivery::Admitted {
        return delivery;
    }
    let stopped = {
        let guard = devices.lock().await;
        match guard.get(name) {
            Some(conn) if conn.generation == generation => {
                let mut send = conn.send.lock().await;
                send.as_mut().map(|s| {
                    // An already-finished stream errors harmlessly; `stopped`
                    // still reports its acknowledgement.
                    let _ = s.finish();
                    s.stopped()
                })
            }
            _ => None,
        }
    };
    let delivery = match stopped {
        // No stream to finish: it ended after the window (say why) or was
        // replaced by a newer connection.
        None => admission(devices, name, generation).await,
        Some(stopped) => match tokio::time::timeout(ack_timeout, stopped).await {
            Ok(Ok(None)) => Delivery::Admitted,
            Ok(Err(StoppedError::ConnectionLost(e))) if closed_by_peer(&e) => Delivery::Admitted,
            // STOP_SENDING (the app stops a stream whose frame is too long),
            // a lost connection, or no acknowledgement in time.
            Ok(Ok(Some(_))) | Ok(Err(_)) | Err(_) => Delivery::Lost,
        },
    };
    if delivery == Delivery::Admitted {
        release_flushed(devices, name, generation).await;
    }
    delivery
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh::endpoint::{presets, ConnectionError, StoppedError};
    use iroh::Endpoint;
    use tokio::io::BufReader;

    use crate::core::device::dial_device;
    use crate::core::test_support::{core_knowing, isolate, unisolate, PhoneStub, StubMode};
    use crate::core::SendOutcome;
    use crate::mailbox;
    use crate::proto::{read_frame, write_frame, Frame};
    use crate::registry;

    const WITHIN: Duration = Duration::from_secs(10);
    /// The 2026-11-29 hardware evidence: the phone closed about 60 ms after the
    /// CLI connected.
    const APP_DELAY: Duration = Duration::from_millis(60);

    fn queued_text(device: &str) -> Vec<String> {
        mailbox::load(device)
            .into_iter()
            .filter_map(|f| match f {
                Frame::Token { delta, .. } if !delta.is_empty() => Some(delta),
                _ => None,
            })
            .collect()
    }

    /// What the transport shows a sender when the app turns a session away.
    /// The app finishes its own half and leaves its receive half alive, so the
    /// sender's writes keep succeeding after the refusal, and finishing and
    /// waiting for `stopped()` reports every byte acknowledged — QUIC's stack
    /// takes the bytes whether or not the app ever reads them. The only sign is
    /// the end of the sender's *receive* half.
    #[tokio::test]
    async fn an_app_style_refusal_is_invisible_to_writes_and_acks() {
        let stub = PhoneStub::with_mode(StubMode::FinishAfterHello(Duration::ZERO)).await;
        let ep = Endpoint::bind(presets::Minimal).await.unwrap();
        let (mut send, recv) = dial_device(&ep, &stub.ticket).await.expect("dial");
        let hello = Frame::Hello {
            name: "session".into(),
            invite: None,
            cert: None,
        };
        write_frame(&mut send, &hello).await.expect("hello");

        let mut reader = BufReader::new(recv);
        let end = tokio::time::timeout(WITHIN, read_frame(&mut reader))
            .await
            .expect("the refusal arrives");
        assert!(
            matches!(end, Ok(None)),
            "the refusal is a clean end of our receive half: {end:?}"
        );

        write_frame(&mut send, &Frame::token("after the refusal"))
            .await
            .expect("a write after the refusal still succeeds");
        send.finish().expect("finish");
        let stopped = tokio::time::timeout(WITHIN, send.stopped())
            .await
            .expect("acked or stopped");
        assert_eq!(
            stopped,
            Ok(None),
            "every byte is acknowledged although the app will never read it"
        );

        ep.close().await;
        stub.shutdown().await;
    }

    /// A relay or a peer bridge refuses by closing the connection. Even that is
    /// not reliably visible to `stopped()`: the peer's stack may acknowledge the
    /// bytes before its application decides to close.
    #[tokio::test]
    async fn a_connection_close_refusal_may_still_read_as_acknowledged() {
        for delay in [Duration::ZERO, APP_DELAY] {
            let stub = PhoneStub::with_mode(StubMode::CloseAfterHello(delay)).await;
            let ep = Endpoint::bind(presets::Minimal).await.unwrap();
            let (mut send, _recv) = dial_device(&ep, &stub.ticket).await.expect("dial");
            let hello = Frame::Hello {
                name: "session".into(),
                invite: None,
                cert: None,
            };
            write_frame(&mut send, &hello).await.expect("hello");
            write_frame(&mut send, &Frame::token("text"))
                .await
                .expect("text");
            send.finish().expect("finish");
            let stopped = tokio::time::timeout(WITHIN, send.stopped())
                .await
                .expect("stopped resolves");
            eprintln!("close-after-hello, delay {delay:?}: stopped() = {stopped:?}");
            assert!(
                matches!(
                    stopped,
                    Err(StoppedError::ConnectionLost(
                        ConnectionError::ApplicationClosed(_)
                    )) | Ok(None)
                ),
                "{stopped:?}"
            );
            ep.close().await;
            stub.shutdown().await;
        }
    }

    /// Task 1.2's measurement: when does an app-style refusal become visible
    /// to the session, relative to the first send's writes completing?
    #[tokio::test]
    async fn the_refusal_lands_after_the_first_sends_writes() {
        let _guard = registry::ENV_TEST_LOCK.lock().await;
        isolate("refusal_timing");

        for delay in [Duration::ZERO, APP_DELAY] {
            let stub = PhoneStub::with_mode(StubMode::FinishAfterHello(delay)).await;
            let core = core_knowing("phone", &stub.ticket).await;
            let dialed = std::time::Instant::now();
            assert!(core.dialer().ensure("phone", &stub.ticket, None).await);
            let attached = dialed.elapsed();
            let conn = core.lookup_device("phone").await.unwrap();
            {
                let mut send = conn.send.lock().await;
                if let Some(send) = send.as_mut() {
                    for f in [
                        Frame::thinking(true),
                        Frame::token("x"),
                        Frame::token_done(),
                        Frame::thinking(false),
                    ] {
                        write_frame(send, &f).await.expect("the writes succeed");
                    }
                }
            }
            let written = dialed.elapsed();
            let live_at_write = core.lookup_device("phone").await.unwrap().connected;
            let mut ended = None;
            while dialed.elapsed() < WITHIN {
                if !core.lookup_device("phone").await.unwrap().connected {
                    ended = Some(dialed.elapsed());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            eprintln!(
                "app refusal after {delay:?}: attached {attached:?}, writes done {written:?} (still connected: {live_at_write}), reader saw the end {ended:?}"
            );
            assert!(ended.is_some(), "the reader observes the refusal");
            stub.shutdown().await;
        }

        unisolate();
    }

    /// The bug as originally reported: the app reads `Hello`, will not admit
    /// the session, and closes its half — and `send_message` says `Sent`.
    #[tokio::test]
    async fn a_send_the_app_refuses_is_not_reported_sent_and_is_kept() {
        let _guard = registry::ENV_TEST_LOCK.lock().await;
        isolate("app_refuses");

        let stub = PhoneStub::with_mode(StubMode::FinishAfterHello(APP_DELAY)).await;
        let core = core_knowing("phone", &stub.ticket).await;

        let outcome = core
            .send_message("phone", "are you there?".into())
            .await
            .expect("send_message");
        assert_eq!(
            outcome,
            SendOutcome::Refused,
            "a refused send must not be reported sent"
        );
        assert_eq!(
            queued_text("phone"),
            vec!["are you there?".to_string()],
            "it enters the delivery chain"
        );

        stub.shutdown().await;
        unisolate();
    }

    /// The same for a peer that closes the whole connection.
    #[tokio::test]
    async fn a_send_whose_connection_is_closed_is_not_reported_sent_and_is_kept() {
        let _guard = registry::ENV_TEST_LOCK.lock().await;
        isolate("peer_closes");

        let stub = PhoneStub::with_mode(StubMode::CloseAfterHello(APP_DELAY)).await;
        let core = core_knowing("phone", &stub.ticket).await;

        let outcome = core
            .send_message("phone", "hello?".into())
            .await
            .expect("send_message");
        assert_eq!(
            outcome,
            SendOutcome::Refused,
            "a refused send must not be reported sent"
        );
        assert_eq!(
            queued_text("phone"),
            vec!["hello?".to_string()],
            "it enters the delivery chain"
        );

        stub.shutdown().await;
        unisolate();
    }

    /// A one-shot session confirms through `finish_and_confirm` instead; a
    /// refusal reads the same there.
    #[tokio::test]
    async fn a_one_shot_send_the_app_refuses_is_refused_too() {
        let _guard = registry::ENV_TEST_LOCK.lock().await;
        isolate("one_shot_refused");

        let stub = PhoneStub::with_mode(StubMode::FinishAfterHello(APP_DELAY)).await;
        let core = core_knowing("phone", &stub.ticket).await.into_one_shot();

        let outcome = core
            .send_message("phone", "are you there?".into())
            .await
            .expect("send_message");
        assert_eq!(outcome, SendOutcome::Refused);
        core.close().await;
        assert_eq!(
            queued_text("phone"),
            vec!["are you there?".to_string()],
            "kept for later delivery"
        );

        stub.shutdown().await;
        unisolate();
    }

    /// `send_file` has no queue to fall back on: a refused file is an error,
    /// never a "sent" report.
    #[tokio::test]
    async fn a_file_the_app_refuses_is_an_error() {
        let _guard = registry::ENV_TEST_LOCK.lock().await;
        let dir = isolate("file_refused");

        let stub = PhoneStub::with_mode(StubMode::FinishAfterHello(APP_DELAY)).await;
        let core = core_knowing("phone", &stub.ticket).await.into_one_shot();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("note.txt");
        std::fs::write(&path, b"hello").unwrap();

        let Err(err) = core.send_file("phone", &path, None).await else {
            panic!("a refused file is not sent")
        };
        assert!(
            matches!(err, crate::core::CoreError::Operational(_)),
            "{err:?}"
        );
        assert!(err.to_string().contains("not delivered"), "{err}");
        core.close().await;

        stub.shutdown().await;
        unisolate();
    }

    /// A one-shot verb that only dialed (`message recv`, or any verb whose
    /// startup dial flushed queued mail) settles that mail on `close`: the
    /// phone has it, and only then does the mailbox let it go.
    #[tokio::test]
    async fn closing_a_one_shot_session_delivers_and_clears_flushed_mail() {
        let _guard = registry::ENV_TEST_LOCK.lock().await;
        isolate("close_settles");

        mailbox::enqueue(
            "phone",
            &[
                Frame::thinking(true),
                Frame::token("queued earlier"),
                Frame::token_done(),
                Frame::thinking(false),
            ],
        );
        let mut stub = PhoneStub::listening().await;
        let core = core_knowing("phone", &stub.ticket).await.into_one_shot();
        assert!(core.dialer().ensure("phone", &stub.ticket, None).await);
        assert_eq!(
            queued_text("phone").len(),
            1,
            "a one-shot dial leaves the clearing to close"
        );
        core.close().await;
        assert!(
            queued_text("phone").is_empty(),
            "cleared once the phone acknowledged it"
        );

        let mut link = stub.next_link(WITHIN).await.expect("link");
        let mut got = None;
        while let Some(frame) = link.next_frame().await {
            if let Frame::Token { delta, .. } = frame {
                if !delta.is_empty() {
                    got = Some(delta);
                    break;
                }
            }
        }
        assert_eq!(got.as_deref(), Some("queued earlier"));

        stub.shutdown().await;
        unisolate();
    }

    /// Mail queued for a device is flushed into every new connection to it. A
    /// connection the app then refuses must not cost the queued mail.
    #[tokio::test]
    async fn queued_mail_flushed_into_a_refused_connection_is_kept() {
        let _guard = registry::ENV_TEST_LOCK.lock().await;
        isolate("refused_flush");

        mailbox::enqueue(
            "phone",
            &[
                Frame::thinking(true),
                Frame::token("queued earlier"),
                Frame::token_done(),
                Frame::thinking(false),
            ],
        );
        let stub = PhoneStub::with_mode(StubMode::FinishAfterHello(APP_DELAY)).await;
        let core = core_knowing("phone", &stub.ticket).await;

        assert!(
            core.dialer().ensure("phone", &stub.ticket, None).await,
            "the dial itself succeeds"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            queued_text("phone"),
            vec!["queued earlier".to_string()],
            "the refused flush must not clear the mailbox"
        );

        stub.shutdown().await;
        unisolate();
    }

    /// Control: an admitting peer gets the message and the send reports `Sent`.
    #[tokio::test]
    async fn a_send_the_app_admits_is_reported_sent_and_arrives() {
        let _guard = registry::ENV_TEST_LOCK.lock().await;
        isolate("app_admits");

        let mut stub = PhoneStub::listening().await;
        let core = core_knowing("phone", &stub.ticket).await;

        let outcome = core
            .send_message("phone", "hi".into())
            .await
            .expect("send_message");
        assert!(matches!(outcome, SendOutcome::Sent));
        assert!(
            queued_text("phone").is_empty(),
            "nothing queued for a delivered send"
        );

        let mut link = stub.next_link(WITHIN).await.expect("link");
        let mut got = None;
        while let Some(frame) = link.next_frame().await {
            if let Frame::Token { delta, .. } = frame {
                if !delta.is_empty() {
                    got = Some(delta);
                    break;
                }
            }
        }
        assert_eq!(got.as_deref(), Some("hi"));

        stub.shutdown().await;
        unisolate();
    }

    /// The second half of the 2026-11-29 evidence: a one-shot verb writes, the
    /// process exits, and nothing reaches the phone. The verb's code path runs
    /// on its own runtime, dropped right after it returns, as the process does
    /// when `main` returns (iroh: "Endpoint dropped without calling
    /// Endpoint::close").
    #[test]
    fn a_one_shot_send_reaches_the_peer_before_the_process_exits() {
        let _guard = registry::ENV_TEST_LOCK.blocking_lock();
        isolate("one_shot_exit");

        let phone_rt = tokio::runtime::Runtime::new().unwrap();
        let mut stub = phone_rt.block_on(PhoneStub::listening());
        let ticket = stub.ticket.clone();

        // What `azula message send` does: a one-shot session, one send, close.
        let cli_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let outcome = cli_rt.block_on(async move {
            let core = core_knowing("phone", &ticket).await.into_one_shot();
            let outcome = core.send_message("phone", "one-shot hello".into()).await;
            core.close().await;
            outcome
        });
        drop(cli_rt);
        assert!(
            matches!(outcome, Ok(SendOutcome::Sent)),
            "the verb reported the send as delivered"
        );

        let got = phone_rt.block_on(async {
            let mut link = stub.next_link(Duration::from_secs(5)).await?;
            while let Some(frame) = link.next_frame().await {
                if let Frame::Token { delta, .. } = frame {
                    if !delta.is_empty() {
                        return Some(delta);
                    }
                }
            }
            None
        });
        assert_eq!(
            got.as_deref(),
            Some("one-shot hello"),
            "a send reported delivered must be on the phone"
        );

        phone_rt.block_on(stub.shutdown());
        unisolate();
    }
}
