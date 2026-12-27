pub mod anisette;
mod client;
use std::fmt::Display;

pub use client::{AppleAccount, LoginState, TfaPrompt, TfaAnswer, PhoneChoice, PhoneReason, SmsSendReceipt, SwitchRefused, TrustedPhoneNumber, AuthenticationExtras, VerifyBody, CircleSendMessage, GenerateVerificationTokenRequest};
pub use omnisette::{LoginClientInfo, default_provider, ArcAnisetteClient, DefaultAnisetteProvider};



use thiserror::Error;
#[derive(Debug, Error)]
pub enum Error {
    #[error("Failed to parse the response")]
    Parse,
    #[error("Failed to authenticate.")]
    AuthSrp,
    #[error("Failed to have a happy birthday!.")]
    HappyBirthdayError,
    #[error("Bad 2fa code.")]
    Bad2faCode,
    /// Apple refused a code but will take another for the same text or popup (-21669). `login`
    /// answers it by asking the prompt again, so only a direct caller of `verify_sms_2fa` or
    /// `verify_2fa` sees it.
    #[error("Incorrect verification code.")]
    IncorrectCode,
    #[error("{1} ({0})")]
    AuthSrpWithMessage(i64, String),
    #[error("Please login to appleid.apple.com to fix this account")]
    ExtraStep(String),
    #[error("Failed to parse a plist {0}")]
    PlistError(#[from] plist::Error),
    #[error("Request failed {0}")]
    ReqwestError(#[from] reqwest::Error),
    #[error("Failed getting anisette data {0}")]
    ErrorGettingAnisette(#[from] omnisette::AnisetteError),
    #[error("Disable Advanced Data Protection")]
    FailedGetting2FAConfig,
    #[error("Serde Error")]
    SerdeError(#[from] serde_json::Error),
    #[error("Disable hardware authentication keys and try again!")]
    HardwareKeyError,
    /// Apple refused to text the two-factor code. `message` is Apple's own
    /// wording when the response carried one, so it is safe to show the user.
    /// `code` is Apple's own reason (-28248, say), which `status` does not pin
    /// down; `None` when the response named none.
    #[error("{message}")]
    SmsSendFailed { status: u16, code: Option<i64>, message: String },
}