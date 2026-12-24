//! Errors carry a stable machine code (`code()`), and `Display` is "code: message" so the
//! web worker can pass them to the UI as a single string.

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// Authentication failed: wrong password, wrong key, or the data was modified.
    #[error("bad_password: wrong password, wrong key, or the data was changed")]
    BadPassword,
    /// The input is malformed (bad base64, too short, unknown format…).
    #[error("invalid: {0}")]
    Invalid(String),
    /// A key could not be parsed or is the wrong kind.
    #[error("bad_key: {0}")]
    BadKey(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// A handle does not exist (dropped, or the worker was locked).
    #[error("locked: {0}")]
    Locked(String),
    #[error("crypto: {0}")]
    Crypto(String),
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Error::BadPassword => "bad_password",
            Error::Invalid(_) => "invalid",
            Error::BadKey(_) => "bad_key",
            Error::Unsupported(_) => "unsupported",
            Error::Locked(_) => "locked",
            Error::Crypto(_) => "crypto",
        }
    }
    pub fn invalid(m: impl Into<String>) -> Self {
        Error::Invalid(m.into())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
