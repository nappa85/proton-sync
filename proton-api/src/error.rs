// proton-api/src/error.rs
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ProtonError {
    #[error("HTTP error: {}", with_causes(.0))]
    Http(#[from] reqwest::Error),

    /// Connectivity or server-availability failure without a single
    /// underlying `reqwest` error (aggregates, 5xx on token refresh).
    #[error("{0}")]
    Network(String),

    #[error("API error {code}: {message}")]
    Api { code: i32, message: String },

    #[error("Authentication failed: {0}")]
    Auth(String),

    /// Proton human-verification challenge (API code 9001). The Display
    /// deliberately carries NO token and NO verify URL (the URL embeds the
    /// token as a query param — hydroxide precedent: error strings must
    /// not leak it into UI or logs). The full challenge travels in the
    /// variant for the verification UI.
    #[error("Proton human verification required (methods: {})", .0.methods_display())]
    Captcha(CaptchaChallenge),

    #[error("Token expired")]
    TokenExpired,

    #[error("Crypto error: {0}")]
    Crypto(String),

    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

/// A parsed 9001 human-verification challenge. `token` is the API
/// challenge handle (NOT the solved proof — retrying with it unchanged
/// yields 12087; the proof only comes from an embedded verification
/// callback, see FINDINGS_CONTACTS_UPSYNC.md §8/PLAN CAPTCHA TODO).
/// `web_url` opens the challenge; `methods` names the alternatives
/// (e.g. captcha, email, sms) the user can complete on the web.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptchaChallenge {
    pub methods: Vec<String>,
    pub token: String,
    pub web_url: String,
}

impl CaptchaChallenge {
    /// Comma-joined method list for display/FFI (`"captcha, email"`).
    pub fn methods_display(&self) -> String {
        self.methods.join(", ")
    }
}

/// reqwest's own message stops at "error sending request"; the reason
/// (DNS, timeout, reset...) is only in the source chain.
fn with_causes(err: &reqwest::Error) -> String {
    let mut text = err.to_string();
    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        if !text.ends_with(&cause_text) {
            text.push_str(": ");
            text.push_str(&cause_text);
        }
        source = cause.source();
    }
    text
}

/// Statuses that say "try later", not "your request or login is wrong".
pub(crate) fn is_unavailable(status: u16) -> bool {
    status >= 500 || matches!(status, 408 | 429)
}

impl ProtonError {
    /// Error for an unsuccessful HTTP status, by who can fix it.
    pub(crate) fn from_status(status: u16, message: String) -> Self {
        match status {
            401 => ProtonError::Auth(message),
            s if is_unavailable(s) => ProtonError::Network(message),
            _ => ProtonError::Api { code: 0, message },
        }
    }

    /// Connectivity or server availability: retrying later can succeed and
    /// the credentials are not in question.
    pub fn is_network(&self) -> bool {
        match self {
            ProtonError::Network(_) => true,
            ProtonError::Http(e) => match e.status() {
                Some(status) => is_unavailable(status.as_u16()),
                // A complete body that is not the expected JSON is a
                // protocol problem; any other body failure is transport.
                None if e.is_decode() => {
                    !std::error::Error::source(e).is_some_and(|s| s.is::<serde_json::Error>())
                }
                None => !e.is_builder(),
            },
            _ => false,
        }
    }

    /// The credentials or session were rejected: the user has to act.
    pub fn is_auth(&self) -> bool {
        match self {
            ProtonError::Auth(_) | ProtonError::Captcha(_) | ProtonError::TokenExpired => true,
            ProtonError::Http(e) => e.status().is_some_and(|s| s.as_u16() == 401),
            _ => false,
        }
    }

    /// Structured challenge when `self` is a [`ProtonError::Captcha`].
    pub fn captcha_challenge(&self) -> Option<&CaptchaChallenge> {
        match self {
            ProtonError::Captcha(c) => Some(c),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, ProtonError>;
