//! `azula message send|recv`.

use anyhow::Result;

#[derive(Debug, Clone, clap::Args)]
pub(super) struct MessageArgs {
    #[command(subcommand)]
    pub(super) action: MessageAction,
}

#[derive(Debug, Clone, clap::Subcommand)]
pub(super) enum MessageAction {
    /// Send a text message to a device (queues via the offline mailbox if unreachable).
    Send(MessageSendArgs),
    /// Drain (or long-poll for) inbound messages from a device.
    Recv(MessageRecvArgs),
}

#[derive(Debug, Clone, clap::Args)]
pub(super) struct MessageSendArgs {
    #[command(flatten)]
    device: super::DeviceArg,
    #[command(flatten)]
    session: super::SessionArg,
    /// The message text to send.
    text: String,
    /// Machine-readable output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, clap::Args)]
pub(super) struct MessageRecvArgs {
    #[command(flatten)]
    device: super::DeviceArg,
    #[command(flatten)]
    session: super::SessionArg,
    /// Long-poll up to this many seconds for a reply instead of draining
    /// whatever's already queued.
    #[arg(long, value_name = "SECS")]
    wait: Option<u64>,
    /// Machine-readable output: one JSON object per drained/received line.
    #[arg(long)]
    json: bool,
}

pub(super) async fn send(args: MessageSendArgs, label: &super::SessionLabel) -> Result<()> {
    let session_name = super::resolve_cli_session_name(args.session.session.clone());
    let est =
        crate::core::establish("cli", vec![], label.name.clone(), label.description.clone(), Some(session_name), true)
            .await?;
    let core = est.core;
    let device = super::resolve_or_exit(&core, args.device.device.as_deref()).await;

    let result = core.send_message(&device, args.text).await;
    core.close().await;
    match result {
        Ok(outcome) => {
            let (json, line) = send_report(&device, outcome);
            if args.json {
                super::print_json(&json);
            } else {
                println!("{line}");
            }
        }
        Err(e) => super::exit_core_error(&e),
    }
    Ok(())
}

/// The `--json` object and the human line for one `message send` outcome.
/// All three exit 0: a refused message, like an offline one, is queued and
/// delivered once the device accepts it; the status says which happened.
fn send_report(device: &str, outcome: crate::core::SendOutcome) -> (serde_json::Value, String) {
    use crate::core::SendOutcome;
    match outcome {
        SendOutcome::Sent => {
            (serde_json::json!({"status": "sent", "device": device}), format!("sent to '{device}'"))
        }
        SendOutcome::Queued => (
            serde_json::json!({"status": "queued", "device": device}),
            format!("queued for delivery to '{device}' (offline)"),
        ),
        SendOutcome::Refused => (
            serde_json::json!({"status": "refused", "device": device}),
            format!(
                "not delivered: '{device}' closed the connection without accepting this session; \
                 queued for delivery once it does (pair or approve this session on the device)"
            ),
        ),
    }
}

pub(super) async fn recv(args: MessageRecvArgs, label: &super::SessionLabel) -> Result<()> {
    let session_name = super::resolve_cli_session_name(args.session.session.clone());
    let est =
        crate::core::establish("cli", vec![], label.name.clone(), label.description.clone(), Some(session_name), true)
            .await?;
    let core = est.core;

    match args.wait {
        Some(secs) => {
            let device = super::resolve_or_exit(&core, args.device.device.as_deref()).await;
            match core.wait_for_reply(&device, secs).await {
                Ok(crate::core::WaitOutcome::Lines(lines)) => print_lines(&device, lines, args.json),
                Ok(crate::core::WaitOutcome::TimedOut) => {
                    if args.json {
                        super::print_json(&serde_json::json!({"status": "timeout", "device": device}));
                    } else {
                        println!("(no reply within {secs}s)");
                    }
                }
                Err(e) => super::exit_core_error(&e),
            }
        }
        None => match core.get_messages(args.device.device.as_deref()).await {
            Ok(lines) if lines.is_empty() => {
                if !args.json {
                    println!("(no new messages)");
                }
            }
            Ok(lines) => {
                for line in lines {
                    if args.json {
                        super::print_json(&serde_json::json!({"device": line.device, "text": line.text}));
                    } else {
                        println!("\u{300a}{}\u{300b} {}", line.device, line.text);
                    }
                }
            }
            Err(e) => super::exit_core_error(&e),
        },
    }
    // A dial at startup may have flushed queued mail to the device.
    core.close().await;
    Ok(())
}

fn print_lines(device: &str, lines: Vec<String>, json: bool) {
    for text in lines {
        if json {
            super::print_json(&serde_json::json!({"device": device, "text": text}));
        } else {
            println!("\u{300a}{device}\u{300b} {text}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::send_report;
    use crate::core::SendOutcome;

    /// cli-surface "JSON Output Contracts": `message send --json` tells a
    /// delivered message, a queued one and a refused one apart by `status`
    /// alone, and a refused one never carries the delivered status. The
    /// offline line is unchanged from before.
    #[test]
    fn the_three_send_outcomes_are_distinguishable() {
        let statuses: Vec<String> = [SendOutcome::Sent, SendOutcome::Queued, SendOutcome::Refused]
            .into_iter()
            .map(|o| send_report("phone", o).0["status"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(statuses, ["sent", "queued", "refused"]);

        let (json, line) = send_report("phone", SendOutcome::Queued);
        assert_eq!(json, serde_json::json!({"status": "queued", "device": "phone"}));
        assert_eq!(line, "queued for delivery to 'phone' (offline)");

        let (_, refused) = send_report("phone", SendOutcome::Refused);
        assert!(refused.starts_with("not delivered: 'phone'"), "{refused}");
        let (_, sent) = send_report("phone", SendOutcome::Sent);
        assert_ne!(sent, "ok", "the bare `ok` is gone");
    }
}
