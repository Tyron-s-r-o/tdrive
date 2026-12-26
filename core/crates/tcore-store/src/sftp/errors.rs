// SPDX-License-Identifier: Apache-2.0
//! Mapping of `russh` and `russh-sftp` errors onto [`StoreError`].

use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{Status, StatusCode};

use crate::error::StoreError;

/// Maps an SFTP client error. `Failure` stays a [`StoreError::Backend`]; callers
/// that know more (exclusive create, rename, write) refine it.
pub(crate) fn map_sftp(e: SftpError) -> StoreError {
    match e {
        SftpError::Status(s) => map_status(&s),
        SftpError::IO(msg) => StoreError::ConnectionLost(msg),
        SftpError::Timeout => StoreError::Timeout,
        SftpError::Limited(msg) => StoreError::InvalidArgument(format!("server limit: {msg}")),
        SftpError::UnexpectedPacket => StoreError::Backend("unexpected SFTP packet".into()),
        SftpError::UnexpectedBehavior(msg) => {
            // The client reports a dead channel or transport this way.
            let lower = msg.to_ascii_lowercase();
            if ["closed", "dropped", "senderror", "recverror", "eof", "broken"]
                .iter()
                .any(|k| lower.contains(k))
            {
                StoreError::ConnectionLost(msg)
            } else {
                StoreError::Backend(msg)
            }
        }
    }
}

/// Maps an SFTP status reply (OpenSSH `sftp-server` errno mapping).
pub(crate) fn map_status(s: &Status) -> StoreError {
    match s.status_code {
        StatusCode::NoSuchFile => StoreError::NotFound,
        StatusCode::PermissionDenied => StoreError::PermissionDenied,
        StatusCode::NoConnection | StatusCode::ConnectionLost => {
            StoreError::ConnectionLost(s.error_message.clone())
        }
        StatusCode::OpUnsupported => StoreError::Unsupported("SFTP operation"),
        StatusCode::BadMessage => StoreError::InvalidArgument(s.error_message.clone()),
        StatusCode::Eof => StoreError::Backend("unexpected end of file".into()),
        StatusCode::Ok | StatusCode::Failure => {
            StoreError::Backend(format!("SFTP failure: {}", s.error_message))
        }
    }
}

/// Whether an SFTP error is the generic `Failure` status (OpenSSH: any other errno,
/// including `EEXIST`, `ENOSPC`, `ENOTEMPTY`).
pub(crate) fn is_failure(e: &SftpError) -> bool {
    matches!(e, SftpError::Status(s) if s.status_code == StatusCode::Failure)
}

/// Whether an SFTP error is an end-of-file status.
pub(crate) fn is_eof(e: &SftpError) -> bool {
    matches!(e, SftpError::Status(s) if s.status_code == StatusCode::Eof)
}

/// Maps an SSH transport error.
pub(crate) fn map_ssh(e: &russh::Error) -> StoreError {
    match e {
        russh::Error::ChannelOpenFailure(f) => {
            StoreError::Busy(format!("server refused a channel: {f:?}"))
        }
        russh::Error::ConnectionTimeout => StoreError::Timeout,
        russh::Error::NotAuthenticated => StoreError::AuthFailed,
        russh::Error::Disconnect
        | russh::Error::HUP
        | russh::Error::SendError
        | russh::Error::IO(_)
        | russh::Error::KeepaliveTimeout
        | russh::Error::InactivityTimeout => StoreError::ConnectionLost(e.to_string()),
        _ => StoreError::Backend(format!("ssh: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(code: StatusCode) -> Status {
        Status { id: 1, status_code: code, error_message: "m".into(), language_tag: "en".into() }
    }

    #[test]
    fn statuses_map_to_store_errors() {
        assert_eq!(map_status(&status(StatusCode::NoSuchFile)), StoreError::NotFound);
        assert_eq!(map_status(&status(StatusCode::PermissionDenied)), StoreError::PermissionDenied);
        assert!(matches!(
            map_status(&status(StatusCode::ConnectionLost)),
            StoreError::ConnectionLost(_)
        ));
        assert!(matches!(
            map_status(&status(StatusCode::OpUnsupported)),
            StoreError::Unsupported(_)
        ));
        assert!(matches!(map_status(&status(StatusCode::Failure)), StoreError::Backend(_)));
    }

    #[test]
    fn client_errors_map_to_store_errors() {
        assert_eq!(map_sftp(SftpError::Timeout), StoreError::Timeout);
        assert!(matches!(map_sftp(SftpError::IO("x".into())), StoreError::ConnectionLost(_)));
        assert!(matches!(
            map_sftp(SftpError::UnexpectedBehavior("session closed".into())),
            StoreError::ConnectionLost(_)
        ));
        assert!(matches!(
            map_sftp(SftpError::UnexpectedBehavior("weird".into())),
            StoreError::Backend(_)
        ));
        assert!(is_failure(&SftpError::Status(status(StatusCode::Failure))));
        assert!(is_eof(&SftpError::Status(status(StatusCode::Eof))));
        assert!(matches!(
            map_ssh(&russh::Error::ChannelOpenFailure(russh::ChannelOpenFailure::ConnectFailed)),
            StoreError::Busy(_)
        ));
        assert!(matches!(map_ssh(&russh::Error::Disconnect), StoreError::ConnectionLost(_)));
    }
}
