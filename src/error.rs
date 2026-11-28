use std::fmt;

/// Why downloading a PDB failed.
///
/// `Display` is the text the CLI has always printed: `HTTP 404 Not Found`, the HTTP client's
/// own message for connection, timeout and body errors, `empty download`, or the I/O error
/// text. Use [`DownloadError::kind`] to decide whether asking again can help.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadError {
    /// The server answered with a non-success status.
    Http { status: u16 },
    /// The request failed before or while receiving the body: DNS, connect, TLS, timeout,
    /// connection reset (message of the HTTP client or of the read error).
    Network(String),
    /// The server answered successfully with a zero-length body.
    Empty,
    /// Local problem: cache directory, temp file or rename failed (message of the OS error).
    Io(String),
}

/// How a [`DownloadError`] should be treated when deciding to ask again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DownloadErrorKind {
    /// HTTP 404: the server does not have this PDB.
    NotFound,
    /// HTTP 401, 403 or 410: the server refuses or has withdrawn the PDB.
    Refused,
    /// Timeouts, connection errors, HTTP 408, 429 and 5xx, empty body: may succeed later.
    Transient,
    /// Anything else (other HTTP statuses, local I/O errors).
    Other,
}

impl DownloadError {
    /// Classification of this error; see [`DownloadErrorKind`].
    pub fn kind(&self) -> DownloadErrorKind {
        match self {
            DownloadError::Http { status: 404 } => DownloadErrorKind::NotFound,
            DownloadError::Http {
                status: 401 | 403 | 410,
            } => DownloadErrorKind::Refused,
            DownloadError::Http {
                status: 408 | 429 | 500..=599,
            } => DownloadErrorKind::Transient,
            DownloadError::Http { .. } => DownloadErrorKind::Other,
            DownloadError::Network(_) | DownloadError::Empty => DownloadErrorKind::Transient,
            DownloadError::Io(_) => DownloadErrorKind::Other,
        }
    }

    pub(crate) fn from_status(status: reqwest::StatusCode) -> Self {
        DownloadError::Http {
            status: status.as_u16(),
        }
    }
}

impl fmt::Display for DownloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DownloadError::Http { status } => match reqwest::StatusCode::from_u16(*status) {
                // `404 Not Found`: the status code with its canonical reason phrase.
                Ok(code) => write!(f, "HTTP {code}"),
                Err(_) => write!(f, "HTTP {status}"),
            },
            DownloadError::Network(message) | DownloadError::Io(message) => f.write_str(message),
            DownloadError::Empty => f.write_str("empty download"),
        }
    }
}

impl std::error::Error for DownloadError {}

impl From<std::io::Error> for DownloadError {
    fn from(error: std::io::Error) -> Self {
        DownloadError::Io(error.to_string())
    }
}

impl From<reqwest::Error> for DownloadError {
    fn from(error: reqwest::Error) -> Self {
        DownloadError::Network(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_maps_statuses() {
        let kind = |status| DownloadError::Http { status }.kind();
        assert_eq!(kind(404), DownloadErrorKind::NotFound);
        for status in [401, 403, 410] {
            assert_eq!(kind(status), DownloadErrorKind::Refused, "{status}");
        }
        for status in [408, 429, 500, 502, 503, 504, 599] {
            assert_eq!(kind(status), DownloadErrorKind::Transient, "{status}");
        }
        for status in [301, 400, 405, 406, 451, 600] {
            assert_eq!(kind(status), DownloadErrorKind::Other, "{status}");
        }
    }

    #[test]
    fn kind_maps_non_http_errors() {
        assert_eq!(
            DownloadError::Network("error sending request".into()).kind(),
            DownloadErrorKind::Transient
        );
        assert_eq!(DownloadError::Empty.kind(), DownloadErrorKind::Transient);
        assert_eq!(
            DownloadError::Io("access denied".into()).kind(),
            DownloadErrorKind::Other
        );
    }

    #[test]
    fn display_matches_the_historical_messages() {
        assert_eq!(
            DownloadError::Http { status: 404 }.to_string(),
            "HTTP 404 Not Found"
        );
        assert_eq!(
            DownloadError::Http { status: 403 }.to_string(),
            "HTTP 403 Forbidden"
        );
        assert_eq!(
            DownloadError::Http { status: 503 }.to_string(),
            "HTTP 503 Service Unavailable"
        );
        assert_eq!(DownloadError::Empty.to_string(), "empty download");
        assert_eq!(
            DownloadError::Http { status: 1000 }.to_string(),
            "HTTP 1000"
        );
        assert_eq!(
            DownloadError::Network("error sending request for url (x)".into()).to_string(),
            "error sending request for url (x)"
        );
        assert_eq!(
            DownloadError::Io("invalid cache path".into()).to_string(),
            "invalid cache path"
        );
    }

    #[test]
    fn from_status_keeps_the_code() {
        let error = DownloadError::from_status(reqwest::StatusCode::FORBIDDEN);
        assert_eq!(error, DownloadError::Http { status: 403 });
        assert_eq!(error.to_string(), "HTTP 403 Forbidden");
    }
}
