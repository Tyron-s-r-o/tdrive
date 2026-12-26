// SPDX-License-Identifier: AGPL-3.0-or-later
//! Outgoing mail: a pluggable [`Mailer`] and a bounded background queue, so no request ever
//! waits for (or reveals timing of) mail delivery.

use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Notify, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::metrics::{self, MailResult};

/// Boxed future returned by [`Mailer::send`].
pub type MailFuture<'a> = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>>;

/// What a message is about (for tests and metrics; never logged with the address).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailKind {
    /// Signup verification code.
    SignupCode,
    /// Someone tried to sign up with an address that already has an account.
    AlreadyRegistered,
    /// Recovery verification code.
    RecoveryCode,
    /// The recovery phrase and code were just verified for this account.
    RecoveryVerified,
    /// The account was deleted (security notice).
    AccountDeleted,
    /// A share-link report (or the hourly digest) to `shares.report_email`.
    ShareReport,
}

/// One plain-text message.
#[derive(Clone, PartialEq, Eq)]
pub struct OutgoingMail {
    /// Recipient address (normalised).
    pub to: String,
    /// Subject line.
    pub subject: String,
    /// Plain-text body.
    pub body: String,
    /// Message kind.
    pub kind: MailKind,
}

impl Debug for OutgoingMail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the address or the body (codes) through Debug.
        f.debug_struct("OutgoingMail").field("kind", &self.kind).finish_non_exhaustive()
    }
}

/// A mail transport.
pub trait Mailer: Send + Sync + Debug {
    /// Delivers one message.
    fn send<'a>(&'a self, mail: &'a OutgoingMail) -> MailFuture<'a>;
}

/// Development mailer: prints messages, including codes, to standard output (not to the
/// structured log). Only allowed with an `http://localhost` public URL.
#[derive(Debug, Default)]
pub struct StdoutMailer;

impl Mailer for StdoutMailer {
    fn send<'a>(&'a self, mail: &'a OutgoingMail) -> MailFuture<'a> {
        Box::pin(async move {
            println!(
                "----- tdrive-server development mail -----\nTo: {}\nSubject: {}\n\n{}\n-------------------------------------------",
                mail.to, mail.subject, mail.body
            );
            Ok(())
        })
    }
}

/// In-memory mailer for tests: keeps every message.
#[derive(Debug, Default)]
pub struct MemoryMailer {
    messages: Mutex<Vec<OutgoingMail>>,
    notify: Notify,
}

impl MemoryMailer {
    /// All messages sent so far.
    #[must_use]
    pub fn messages(&self) -> Vec<OutgoingMail> {
        self.messages.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// Waits up to `timeout` for a message to `to` of `kind` beyond the first `skip` such
    /// messages, and returns it.
    pub async fn wait_for(
        &self,
        to: &str,
        kind: MailKind,
        skip: usize,
        timeout: Duration,
    ) -> Option<OutgoingMail> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.notify.notified();
            if let Some(m) =
                self.messages().into_iter().filter(|m| m.to == to && m.kind == kind).nth(skip)
            {
                return Some(m);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return None;
            }
        }
    }
}

impl Mailer for MemoryMailer {
    fn send<'a>(&'a self, mail: &'a OutgoingMail) -> MailFuture<'a> {
        Box::pin(async move {
            self.messages
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(mail.clone());
            self.notify.notify_waiters();
            Ok(())
        })
    }
}

/// SMTP submission through `lettre` (rustls, webpki roots).
pub struct SmtpMailer {
    transport: lettre::AsyncSmtpTransport<lettre::Tokio1Executor>,
    from: lettre::message::Mailbox,
}

impl Debug for SmtpMailer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SmtpMailer")
    }
}

impl SmtpMailer {
    /// Builds the transport from `[email]`.
    ///
    /// # Errors
    ///
    /// Fails for a malformed URL or `from`, a plaintext non-local SMTP URL, or an unreadable
    /// password file.
    pub fn from_config(config: &crate::config::EmailConfig) -> anyhow::Result<Self> {
        use lettre::transport::smtp::authentication::Credentials;
        let url = config
            .smtp_url
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("email.smtp_url is required"))?;
        let (scheme, rest) =
            url.split_once("://").ok_or_else(|| anyhow::anyhow!("bad email.smtp_url"))?;
        let authority = rest.split(['/', '?']).next().unwrap_or_default();
        let (userinfo, host) =
            authority.rsplit_once('@').map_or((None, authority), |(u, h)| (Some(u), h));
        let host_only = host.rsplit_once(':').map_or(host, |(h, _)| h);
        let local = matches!(host_only, "localhost" | "127.0.0.1" | "[::1]");
        if scheme == "smtp" && !url.contains("tls=required") && !local {
            anyhow::bail!(
                "email.smtp_url must use smtps:// or smtp://…?tls=required (plaintext only to localhost)"
            );
        }
        let mut builder = lettre::AsyncSmtpTransport::<lettre::Tokio1Executor>::from_url(url)?
            .timeout(Some(Duration::from_secs(20)));
        if let Some(user) = userinfo {
            let password = match &config.smtp_password_file {
                Some(path) => {
                    crate::secrets::warn_if_shared(path);
                    std::fs::read_to_string(path)
                }
                .map_err(|e| anyhow::anyhow!("reading email.smtp_password_file: {e}"))?
                .trim_end_matches(['\r', '\n'])
                .to_owned(),
                None => String::new(),
            };
            builder = builder.credentials(Credentials::new(percent_decode(user), password));
        }
        Ok(Self { transport: builder.build(), from: config.from.parse()? })
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz"), 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Mailer for SmtpMailer {
    fn send<'a>(&'a self, mail: &'a OutgoingMail) -> MailFuture<'a> {
        Box::pin(async move {
            use lettre::AsyncTransport;
            let message = lettre::Message::builder()
                .from(self.from.clone())
                .to(mail.to.parse()?)
                .subject(mail.subject.clone())
                .header(lettre::message::header::ContentType::TEXT_PLAIN)
                .body(mail.body.clone())?;
            self.transport.send(message).await?;
            Ok(())
        })
    }
}

/// Bounded queue in front of a [`Mailer`], drained by a background task.
#[derive(Debug, Clone)]
pub struct MailQueue {
    tx: mpsc::Sender<OutgoingMail>,
}

impl MailQueue {
    /// Starts the worker on `tasks`; it stops when `shutdown` is cancelled.
    #[must_use]
    pub fn start(
        mailer: Arc<dyn Mailer>,
        shutdown: CancellationToken,
        tasks: &TaskTracker,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel::<OutgoingMail>(1024);
        let concurrency = Arc::new(Semaphore::new(4));
        let inner_tasks = tasks.clone();
        tasks.spawn(async move {
            loop {
                let mail = tokio::select! {
                    () = shutdown.cancelled() => break,
                    mail = rx.recv() => match mail { Some(m) => m, None => break },
                };
                let Ok(permit) = concurrency.clone().acquire_owned().await else { break };
                let mailer = mailer.clone();
                inner_tasks.spawn(async move {
                    let _permit = permit;
                    deliver(&*mailer, &mail).await;
                });
            }
        });
        Self { tx }
    }

    /// Queues a message; never blocks. A full queue drops the message (counted in metrics).
    pub fn enqueue(&self, mail: OutgoingMail) {
        if self.tx.try_send(mail).is_err() {
            metrics::mail(MailResult::Dropped);
            tracing::warn!("mail queue full; message dropped");
        }
    }
}

/// A loggable class of a delivery error: the SMTP reply code at most. Never the error's text,
/// which for a refused recipient usually quotes the address.
#[must_use]
pub fn error_class(err: &anyhow::Error) -> String {
    if let Some(e) = err.downcast_ref::<lettre::transport::smtp::Error>() {
        return match e.status() {
            Some(code) => format!("smtp_{code}"),
            None if e.is_timeout() => "smtp_timeout".to_owned(),
            None if e.is_tls() => "smtp_tls".to_owned(),
            None => "smtp_connection".to_owned(),
        };
    }
    if err.downcast_ref::<lettre::address::AddressError>().is_some() {
        return "address".to_owned();
    }
    if err.downcast_ref::<lettre::error::Error>().is_some() {
        return "message".to_owned();
    }
    "other".to_owned()
}

async fn deliver(mailer: &dyn Mailer, mail: &OutgoingMail) {
    for attempt in 0..3u32 {
        match tokio::time::timeout(Duration::from_secs(30), mailer.send(mail)).await {
            Ok(Ok(())) => {
                metrics::mail(MailResult::Sent);
                return;
            }
            Ok(Err(err)) => {
                tracing::warn!(attempt, kind = ?mail.kind, error = error_class(&err), "mail delivery failed");
            }
            Err(_) => tracing::warn!(attempt, kind = ?mail.kind, "mail delivery timed out"),
        }
        tokio::time::sleep(Duration::from_secs(1 << (2 * attempt))).await;
    }
    metrics::mail(MailResult::Failed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding_handles_escapes_and_plain_text() {
        assert_eq!(percent_decode("user%40example.com"), "user@example.com");
        assert_eq!(percent_decode("plain"), "plain");
        assert_eq!(percent_decode("bad%zz"), "bad%zz");
        assert_eq!(percent_decode("trail%4"), "trail%4");
    }

    /// A delivery error is logged as a class, never with its text (an
    /// SMTP server's reply to a refused recipient quotes the address).
    #[test]
    fn delivery_errors_are_logged_without_addresses() {
        let parse = "not an address secret@example.org >".parse::<lettre::Address>().unwrap_err();
        let err = anyhow::Error::from(parse);
        assert_eq!(error_class(&err), "address");
        let other = anyhow::anyhow!("550 5.1.1 <secret@example.org>: Recipient address rejected");
        assert_eq!(error_class(&other), "other");
        assert!(!error_class(&other).contains("secret"));
    }

    #[test]
    fn debug_hides_address_and_body() {
        let mail = OutgoingMail {
            to: "secret@example.org".into(),
            subject: "s".into(),
            body: "code 12345678".into(),
            kind: MailKind::SignupCode,
        };
        let text = format!("{mail:?}");
        assert!(!text.contains("secret@") && !text.contains("12345678"));
    }
}
