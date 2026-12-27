use std::{collections::HashMap, str::FromStr, sync::Arc, time::{Duration, SystemTime}};

// use crate::anisette::AnisetteData;
use crate::{anisette::AnisetteData, Error};
use aes::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use omnisette::{AnisetteClient, AnisetteProvider, ArcAnisetteClient, LoginClientInfo};
use plist::{Dictionary, Value};
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue}, Certificate, Client, ClientBuilder, Proxy, Response
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use srp::{
    client::{SrpClient, SrpClientVerifier},
    groups::G_2048,
};
use log::{debug, error, info, warn};
use tokio::sync::Mutex;
use uuid::Uuid;

const GSA_ENDPOINT: &str = "https://gsa.apple.com/grandslam/GsService2";
const APPLE_ROOT: &[u8] = include_bytes!("./apple_root.der");

#[derive(Debug, Serialize, Deserialize)]
pub struct InitRequestBody {
    #[serde(rename = "A2k")]
    a_pub: plist::Value,
    cpd: plist::Dictionary,
    #[serde(rename = "o")]
    operation: String,
    ps: Vec<String>,
    #[serde(rename = "u")]
    username: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RequestHeader {
    #[serde(rename = "Version")]
    version: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InitRequest {
    #[serde(rename = "Header")]
    header: RequestHeader,
    #[serde(rename = "Request")]
    request: InitRequestBody,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ChallengeRequestBody {
    #[serde(rename = "M1")]
    m: plist::Value,
    cpd: plist::Dictionary,
    c: String,
    #[serde(rename = "o")]
    operation: String,
    #[serde(rename = "u")]
    username: String,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct ChallengeRequest {
    #[serde(rename = "Header")]
    header: RequestHeader,
    #[serde(rename = "Request")]
    request: ChallengeRequestBody,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthTokenRequestBody {
    app: Vec<String>,
    c: plist::Value,
    cpd: plist::Dictionary,
    #[serde(rename = "o")]
    operation: String,
    t: String,
    u: String,
    checksum: plist::Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthTokenRequest {
    #[serde(rename = "Header")]
    header: RequestHeader,
    #[serde(rename = "Request")]
    request: AuthTokenRequestBody,
}

pub struct FetchedToken {
    token: String,
    expiration: SystemTime,
}

pub struct AppleAccount<T: AnisetteProvider> {
    //TODO: move this to omnisette
    pub anisette: ArcAnisetteClient<T>,
    pub client_info: LoginClientInfo,
    // pub spd:  Option<plist::Dictionary>,
    //mutable spd
    pub spd: Option<plist::Dictionary>,
    pub username: Option<String>,
    client: Client,
    pub tokens: HashMap<String, FetchedToken>,
    pub hashed_password: Option<Vec<u8>>,
}

#[derive(Serialize)]
pub struct CircleSendMessage {
    pub atxid: String,
    pub circlestep: u32,
    pub idmsdata: Option<String>,
    pub pakedata: Option<String>,
    pub ptkn: String,
    pub ec: Option<i32>,
}

#[derive(Clone)]
pub struct AppToken {
    pub app_tokens: plist::Dictionary,
    pub auth_token: String,
    pub app: String,
}
//Just make it return a custom enum, with LoggedIn(account: AppleAccount) or Needs2FA(FinishLoginDel: fn(i32) -> TFAResponse)
#[repr(C)]
#[derive(Debug)]
pub enum LoginState {
    LoggedIn,
    // NeedsSMS2FASent(Send2FAToDevices),
    NeedsDevice2FA,
    Needs2FAVerification,
    NeedsSMS2FA,
    NeedsSMS2FAVerification(VerifyBody),
    NeedsExtraStep(String),
    NeedsLogin,
}

#[derive(Serialize, Debug, Clone)]
struct VerifyCode {
    code: String,
}

#[derive(Serialize, Debug, Clone)]
#[repr(C)]
struct PhoneNumber {
    id: u32
}

#[derive(Serialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
#[repr(C)]
pub struct VerifyBody {
    phone_number: PhoneNumber,
    mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    security_code: Option<VerifyCode>
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum GenerateVerificationTokenRequest {
    Passkey {
        client_data_hash: String,
    }
}

#[derive(Deserialize)]
pub struct CircleResponse {
    pub sid: Option<String>,
}

#[repr(C)]
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrustedPhoneNumber {
    pub number_with_dial_code: String,
    pub last_two_digits: String,
    pub push_mode: String,
    pub id: u32
}

impl TrustedPhoneNumber {
    /// The country dial code before the masked rest of the number ("+386" of
    /// "+386 •• ••• ••75"), `None` for any other shape, so no further digit of the number leaks.
    pub fn dial_code(&self) -> Option<&str> {
        let (code, _) = self.number_with_dial_code.split_once(' ')?;
        let digits = code.strip_prefix('+')?;
        (!digits.is_empty() && digits.len() <= 4 && digits.bytes().all(|b| b.is_ascii_digit())).then_some(code)
    }

    /// `push_mode` when it is a plain word (`sms`, `voice`), so it can be logged.
    pub fn push_mode_word(&self) -> Option<&str> {
        plain_word(&self.push_mode)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationExtras {
    #[serde(default)]
    pub trusted_phone_numbers: Vec<TrustedPhoneNumber>,
    /// The id of the phone Apple itself would text (`trustedPhoneNumber`), the account holder's
    /// choice in their Apple ID settings.
    #[serde(default, rename = "trustedPhoneNumber", deserialize_with = "lenient_phone_id")]
    pub default_phone_id: Option<u32>,
    pub recovery_url: Option<String>,
    pub cant_use_phone_number_url: Option<String>,
    pub dont_have_access_url: Option<String>,
    pub recovery_web_url: Option<String>,
    pub repair_phone_number_url: Option<String>,
    pub repair_phone_number_web_url: Option<String>,
    #[serde(skip)]
    pub new_state: Option<LoginState>,
    /// What the 201 that set `new_state` said about the text Apple sent.
    #[serde(skip)]
    pub sent_receipt: Option<SmsSendReceipt>,
}

/// The id of Apple's default phone, or `None` when it has none we can read. Only the id is used, so
/// only the id is required: a default missing some other field must still win over id 1. Failing
/// the whole `GET /auth` parse over it would lose the phone list too, sending every account to the
/// blind id-1 fallback.
fn lenient_phone_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    let value = Option::<serde_json::Value>::deserialize(d)?;
    let id = value.as_ref().map(|v| v.get("id").and_then(|id| id.as_u64()).and_then(|id| u32::try_from(id).ok()));
    if let Some(None) = id {
        warn!("Could not read the id of Apple's default trusted phone; choosing without it");
    }
    Ok(id.flatten())
}

/// Why the code went to the phone it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneReason {
    /// Apple's own default (`trustedPhoneNumber`), the phone the account holder picked.
    AppleDefault,
    /// No usable default; id 1 is the account's oldest number.
    IdOne,
    /// No usable default and no id 1, so the first one listed.
    FirstListed,
    /// The trusted phones could not be read, so id 1 blind.
    LookupFailed,
    /// Apple texted the code itself (a 201 from `GET /auth`); the id is our same pick of its phone.
    AppleSent,
    /// The prompt asked for a text to this phone instead (`TfaAnswer::TextPhone`).
    UserSwitch,
}

/// The phone a code was texted to, and why that one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhoneChoice {
    pub id: u32,
    pub reason: PhoneReason,
}

/// The phone to text by default: Apple's own default when it is one of the listed phones, else id
/// 1, else the first listed. `None` for an account with no trusted phone at all.
fn default_phone(extras: &AuthenticationExtras) -> Option<PhoneChoice> {
    let phones = &extras.trusted_phone_numbers;
    let listed = |id: u32| phones.iter().any(|p| p.id == id);
    let (id, reason) = match extras.default_phone_id {
        Some(id) if listed(id) => (id, PhoneReason::AppleDefault),
        _ if listed(1) => (1, PhoneReason::IdOne),
        _ => (phones.first()?.id, PhoneReason::FirstListed),
    };
    Some(PhoneChoice { id, reason })
}

/// The trusted phone to send the SMS code to (see `default_phone`). A failed lookup falls back to
/// id 1, which works for most accounts. An account with no trusted phone at all (security keys
/// only) is an error: no SMS can succeed, and `HardwareKeyError` says why.
fn sms_phone_id(extras: Result<&AuthenticationExtras, &Error>) -> Result<PhoneChoice, Error> {
    match extras {
        Ok(extras) => default_phone(extras).ok_or(Error::HardwareKeyError),
        Err(Error::HardwareKeyError) => Err(Error::HardwareKeyError),
        Err(e) => {
            warn!("Could not read a trusted phone number ({:?}); sending SMS to phone id 1", e);
            Ok(PhoneChoice { id: 1, reason: PhoneReason::LookupFailed })
        }
    }
}

/// The masked number (Apple's `numberWithDialCode`, e.g. "+1 (•••) •••-••12") of the phone the
/// code was texted to, so the code prompt can say which phone to look at. `None` when the trusted
/// phones could not be read and the code went to the fallback id 1, whose number we never saw.
fn sms_sent_to(phones: &[TrustedPhoneNumber], phone_id: u32) -> Option<&str> {
    phones.iter().find(|p| p.id == phone_id).map(|p| p.number_with_dial_code.as_str())
}

#[cfg(test)]
mod sms_phone_id_tests {
    use super::*;

    fn phone(id: u32) -> serde_json::Value {
        json!({"numberWithDialCode": "+1 (•••) •••-••12", "lastTwoDigits": "12", "pushMode": "sms", "id": id})
    }

    /// An account with trusted phones `ids` and, when given, Apple's default `apple_default`.
    fn extras(ids: &[u32], apple_default: Option<serde_json::Value>) -> AuthenticationExtras {
        let phones: Vec<_> = ids.iter().map(|id| phone(*id)).collect();
        let mut v = json!({ "trustedPhoneNumbers": phones });
        if let Some(d) = apple_default {
            v["trustedPhoneNumber"] = d;
        }
        serde_json::from_value(v).unwrap()
    }

    fn choice(id: u32, reason: PhoneReason) -> PhoneChoice {
        PhoneChoice { id, reason }
    }

    // The bug this exists for: id 1 is the account's oldest number, which on a shared or handed-down
    // account is someone else's phone, so the code went to them (user 298: her husband's phone).
    // Apple's default is the one the account holder picked.
    #[test]
    fn apples_default_wins_over_id_one() {
        assert_eq!(sms_phone_id(Ok(&extras(&[1, 2], Some(phone(2))))).unwrap(), choice(2, PhoneReason::AppleDefault));
    }

    // A default that is not among the listed phones cannot be texted; Apple would refuse the send.
    #[test]
    fn ignores_a_default_that_is_not_listed() {
        assert_eq!(sms_phone_id(Ok(&extras(&[2, 1], Some(phone(7))))).unwrap(), choice(1, PhoneReason::IdOne));
    }

    // Without a default, id 1 is what accounts were texted at before, and they signed in fine.
    #[test]
    fn falls_back_to_id_one_without_a_default() {
        assert_eq!(sms_phone_id(Ok(&extras(&[2, 1], None))).unwrap(), choice(1, PhoneReason::IdOne));
    }

    // An account with no phone id 1 was sent to id 1 on every attempt, Apple refused, and the user
    // was told to wait and retry forever.
    #[test]
    fn uses_the_accounts_own_phone_id() {
        assert_eq!(sms_phone_id(Ok(&extras(&[3, 2], None))).unwrap(), choice(3, PhoneReason::FirstListed));
    }

    // Apple's default is in a shape nobody has logged in full. A shape we cannot read must cost only
    // the default, not the phone list beside it.
    #[test]
    fn an_unreadable_default_still_reads_the_phones() {
        let e = extras(&[3, 2], Some(json!({"id": "not a number"})));
        assert_eq!(e.default_phone_id, None);
        assert_eq!(sms_phone_id(Ok(&e)).unwrap(), choice(3, PhoneReason::FirstListed));
    }

    // Only the id is used. A default missing any other field (no `pushMode`, say) must still win:
    // dropped, the code would go to id 1, the bug this exists for.
    #[test]
    fn a_default_with_only_an_id_still_wins() {
        let e = extras(&[1, 2], Some(json!({"id": 2})));
        assert_eq!(sms_phone_id(Ok(&e)).unwrap(), choice(2, PhoneReason::AppleDefault));
    }

    // A failed lookup must not make things worse than the old hardcoded 1, which works for most accounts.
    #[test]
    fn falls_back_to_one_when_lookup_fails() {
        assert_eq!(sms_phone_id(Err(&Error::FailedGetting2FAConfig)).unwrap(), choice(1, PhoneReason::LookupFailed));
    }

    // With no trusted phone an SMS cannot succeed; sending to id 1 would turn a specific account
    // error into a generic AuthSrp, the "retry forever" message.
    #[test]
    fn no_trusted_phone_is_an_error_not_a_send() {
        assert!(matches!(sms_phone_id(Err(&Error::HardwareKeyError)), Err(Error::HardwareKeyError)));
        assert!(matches!(sms_phone_id(Ok(&extras(&[], None))), Err(Error::HardwareKeyError)));
    }

    // The prompt must name the phone the code actually went to: naming another of the account's
    // numbers sends the user to a phone with no text on it.
    #[test]
    fn names_the_phone_that_was_texted() {
        let phones: Vec<TrustedPhoneNumber> = serde_json::from_value(json!([
            {"numberWithDialCode": "+386 •• ••• ••34", "lastTwoDigits": "34", "pushMode": "sms", "id": 2},
            {"numberWithDialCode": "+1 (•••) •••-••12", "lastTwoDigits": "12", "pushMode": "sms", "id": 3},
        ])).unwrap();
        assert_eq!(sms_sent_to(&phones, 3), Some("+1 (•••) •••-••12"));
    }

    // After a failed lookup the code goes to id 1 blind; guessing a number there could be wrong.
    #[test]
    fn names_no_phone_when_the_lookup_failed() {
        assert_eq!(sms_sent_to(&[], 1), None);
    }
}

/// The reasons in one of Apple's JSON auth errors, listed under `serviceErrors` (some endpoints
/// spell it `service_errors`).
fn service_errors(v: &serde_json::Value) -> Option<&Vec<serde_json::Value>> {
    v.get("serviceErrors").or_else(|| v.get("service_errors"))?.as_array()
}

/// The error for a refused `PUT /auth/verify/phone`. The first of Apple's `service_errors` has a
/// `message` written for the account holder, so it becomes the error text. That this endpoint uses the
/// same shape is unconfirmed until the error log below captures a real refusal; any other body
/// gets fixed text that still names the step, never the generic "could not reach Apple".
fn sms_send_error(status: u16, body: &str) -> Error {
    let reply = serde_json::from_str::<serde_json::Value>(body).ok();
    let first = reply.as_ref().and_then(service_errors).and_then(|errors| errors.first());
    let apple_message = first.and_then(|e| {
        let text = e.get("message").or(e.get("title"))?.as_str()?.trim();
        (!text.is_empty()).then(|| text.to_string())
    });
    Error::SmsSendFailed {
        status,
        code: first.and_then(|e| e.get("code")).and_then(|c| c.as_i64().or_else(|| c.as_str()?.trim().parse().ok())),
        message: apple_message
            .unwrap_or_else(|| "Apple would not send the verification code to your phone".to_string()),
    }
}

/// Whether the sign-in can go on with the code in the popup on the account's Apple devices, after
/// `PUT /auth/verify/phone` failed with `e`. Two answers mean Apple will not text this number: a
/// 423, and -28248, which comes on a 500. Any other failure may be Apple's endpoint being down, so
/// it stays an error. `has_devices` is false for an account Apple says has no trusted device: it
/// has no popup to read a code from.
fn device_code_can_replace_text(e: &Error, has_devices: bool) -> bool {
    has_devices && matches!(e, Error::SmsSendFailed { status: 423, .. } | Error::SmsSendFailed { code: Some(-28248), .. })
}

#[cfg(test)]
mod device_code_can_replace_text_tests {
    use super::*;

    const REFUSED: &str = r#"{"serviceErrors":[{"code":"-24056","message":"This phone number cannot be used at this time."}]}"#;

    // Users whose number Apple would not text had no way past this step, though the popup on
    // their iPhone held a code.
    #[test]
    fn a_number_apple_will_not_text_falls_back_to_the_popup() {
        assert!(device_code_can_replace_text(&sms_send_error(423, REFUSED), true));
        assert!(device_code_can_replace_text(&sms_send_error(500, r#"{"serviceErrors":[{"code":"-28248"}]}"#), true));
    }

    // Asking for a popup code here would strand the user on a code that never comes; the refusal
    // tells them what happened.
    #[test]
    fn an_account_without_trusted_devices_keeps_the_refusal() {
        assert!(!device_code_can_replace_text(&sms_send_error(423, REFUSED), false));
    }

    // An outage must still reach the caller as one, or nothing alerts on it.
    #[test]
    fn other_failures_stay_errors() {
        for e in [sms_send_error(500, "<html>"), sms_send_error(400, r#"{"serviceErrors":[{"code":"-1"}]}"#), Error::AuthSrp] {
            assert!(!device_code_can_replace_text(&e, true), "{e:?}");
        }
    }
}

/// `verify_2fa`'s error for a reply Apple refused: a wrong code (-21669, the same reason as for a
/// texted one) can be typed again, anything else passes on as it is.
fn device_code_error(e: Error) -> Error {
    match e {
        Error::AuthSrpWithMessage(-21669, _) => Error::IncorrectCode,
        e => e,
    }
}

#[cfg(test)]
mod device_code_error_tests {
    use super::*;

    // Starting over sends a new popup and makes the user type the password again, over a typo.
    #[test]
    fn a_wrong_code_can_be_typed_again() {
        assert!(matches!(device_code_error(Error::AuthSrpWithMessage(-21669, "Incorrect".into())), Error::IncorrectCode));
    }

    // A locked account or an outage is not the user's typing.
    #[test]
    fn any_other_reason_is_kept() {
        assert!(matches!(device_code_error(Error::AuthSrpWithMessage(-20209, "Locked".into())), Error::AuthSrpWithMessage(-20209, _)));
        assert!(matches!(device_code_error(Error::AuthSrp), Error::AuthSrp));
    }
}

/// The `securityCode` flags with which Apple takes no more codes for the text it sent.
const SECURITY_CODE_STOP_FLAGS: [&str; 3] = ["tooManyCodesValidated", "securityCodeLocked", "securityCodeCooldown"];

/// The stop flags Apple set in a reply. They are booleans, so naming them logs nothing typed or
/// account-bound.
fn security_code_stops(v: &serde_json::Value) -> Vec<&'static str> {
    SECURITY_CODE_STOP_FLAGS.into_iter().filter(|flag| security_code_flag(v, flag).unwrap_or(false)).collect()
}

/// One `securityCode` flag of a reply, `None` when Apple did not send it.
fn security_code_flag(v: &serde_json::Value, flag: &str) -> Option<bool> {
    v.get("securityCode")?.get(flag)?.as_bool()
}

/// `s` when it is a plain word (Apple's enums: `sms`, `voice`), else `None`. Only such words
/// reach a log, so a field that one day holds a number or an email logs nothing.
fn plain_word(s: &str) -> Option<&str> {
    (!s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_')).then_some(s)
}

/// What Apple's reply to a text says about it: an accepted `PUT /auth/verify/phone`, or the 201
/// from `GET /auth` when Apple texted on its own. Only named enums and booleans, never the reply:
/// it holds the masked numbers and recovery URLs with the account's email in them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmsSendReceipt {
    pub status: u16,
    /// The reply's `mode` (`sms`), `None` when absent or not a plain word.
    pub mode: Option<String>,
    /// `trustedPhoneNumber.pushMode`, how Apple says it delivers the code.
    pub push_mode: Option<String>,
    /// `securityCode.length`, the digits the code has.
    pub code_length: Option<u64>,
    /// `tooManyCodesSent` and each of `SECURITY_CODE_STOP_FLAGS`, by name; `None` when absent.
    pub flags: [(&'static str, Option<bool>); 4],
}

impl SmsSendReceipt {
    pub fn from_reply(status: u16, body: &str) -> Self {
        let v = serde_json::from_str::<serde_json::Value>(body).unwrap_or_default();
        let word = |v: Option<&serde_json::Value>| v.and_then(|m| m.as_str()).and_then(plain_word).map(str::to_string);
        let [a, b, c] = SECURITY_CODE_STOP_FLAGS;
        SmsSendReceipt {
            status,
            mode: word(v.get("mode")),
            push_mode: word(v.get("trustedPhoneNumber").and_then(|p| p.get("pushMode"))),
            code_length: v.get("securityCode").and_then(|s| s.get("length")).and_then(|l| l.as_u64()),
            flags: ["tooManyCodesSent", a, b, c].map(|flag| (flag, security_code_flag(&v, flag))),
        }
    }
}

/// The most a sign-in waits for the body of an accepted send, which only the receipt needs.
const RECEIPT_BODY_TIMEOUT: Duration = Duration::from_secs(5);

/// The receipt of an accepted send. A body that fails or takes longer than `within` leaves the
/// receipt's fields unknown.
async fn read_send_receipt(res: Response, within: Duration) -> SmsSendReceipt {
    let status = res.status().as_u16();
    let body = match tokio::time::timeout(within, res.text()).await {
        Ok(Ok(body)) => body,
        _ => String::new(),
    };
    SmsSendReceipt::from_reply(status, &body)
}

/// What a failed 2FA request may log about Apple's reply: the status, each `serviceErrors`
/// entry's code, title and message, and the stop flags that decide whether a wrong code can be
/// retyped. Never the reply itself: a rejected security code comes back
/// with the typed code and the account's trusted phone numbers in it.
fn apple_error_summary(status: u16, body: &str) -> String {
    fn field(error: &serde_json::Value, key: &str) -> String {
        match error.get(key) {
            // Apple's prose can span lines; a line break would split the log record, and the
            // second half would carry no session tag.
            Some(serde_json::Value::String(s)) => s.trim().replace(|c: char| c.is_control(), " "),
            Some(serde_json::Value::Number(n)) => n.to_string(),
            _ => String::new(),
        }
    }
    let reply = serde_json::from_str::<serde_json::Value>(body).ok();
    let errors: Vec<String> = reply.as_ref()
        .and_then(service_errors)
        .into_iter()
        .flatten()
        .map(|e| [field(e, "code"), field(e, "title"), field(e, "message")])
        // An entry with none of the three says nothing, so it counts as no Apple error.
        .filter(|parts| parts.iter().any(|part| !part.is_empty()))
        .map(|[code, title, message]| format!("{code} \"{title}\": {message}"))
        .collect();
    let summary = if errors.is_empty() {
        format!("HTTP {status}, no Apple error in a {}-byte reply", body.len())
    } else {
        format!("HTTP {status}, Apple error {}", errors.join("; "))
    };
    match reply.as_ref().map(security_code_stops) {
        Some(stops) if !stops.is_empty() => format!("{summary} [{}]", stops.join(", ")),
        _ => summary,
    }
}

#[cfg(test)]
mod sms_send_error_tests {
    use super::*;

    // Apple's reason (rate limit, number blocked, ...) tells the user what to do; ours cannot.
    // The bodies are the documented shape, not captured responses.
    #[test]
    fn shows_apples_own_reason() {
        let body = r#"{"serviceErrors":[{"code":"-28248","title":"Verification Failed","message":"Too many verification codes have been sent."}]}"#;
        assert_eq!(sms_send_error(423, body).to_string(), "Too many verification codes have been sent.");
        let snake = r#"{"service_errors":[{"code":"-1","title":"Not allowed"}]}"#;
        assert_eq!(sms_send_error(400, snake).to_string(), "Not allowed");
    }

    // The status alone does not say why Apple refused: production saw -28248 on a 500 for a number
    // it would not text, and a caller that only had the 500 reported an Apple outage.
    #[test]
    fn keeps_apples_code() {
        let code = |status, body: &str| match sms_send_error(status, body) {
            Error::SmsSendFailed { code, .. } => code,
            e => panic!("{e:?}"),
        };
        let refused = r#"{"serviceErrors":[{"code":"-28248","title":"Verification Failed","message":"Verification codes can’t be sent to this phone number at this time. Please try again later."}]}"#;
        assert_eq!(code(500, refused), Some(-28248));
        // The log prints a string and a number alike, so it cannot say which one Apple sends.
        assert_eq!(code(500, r#"{"serviceErrors":[{"code":-28248}]}"#), Some(-28248));
        // Kept without a message too: the text falls back, the reason must not.
        assert_eq!(code(500, r#"{"serviceErrors":[{"code":"-28248"}]}"#), Some(-28248));
        for body in ["<html>Bad Gateway</html>", "", r#"{"serviceErrors":[]}"#, r#"{"serviceErrors":[{"code":"oops"}]}"#] {
            assert_eq!(code(500, body), None, "{body}");
        }
    }

    // An HTML error page or an empty list still has to say which step failed, not leak the body.
    #[test]
    fn falls_back_to_naming_the_step() {
        for body in ["<html>Bad Gateway</html>", "", r#"{"serviceErrors":[]}"#, r#"{"serviceErrors":[{"message":" "}]}"#] {
            let e = sms_send_error(502, body);
            assert!(matches!(e, Error::SmsSendFailed { status: 502, .. }));
            assert_eq!(e.to_string(), "Apple would not send the verification code to your phone");
        }
    }
}

#[cfg(test)]
mod sms_send_receipt_tests {
    use super::*;

    /// Apple's reply to an accepted `PUT /auth/verify/phone`, in the shape its 2FA replies take,
    /// with made-up values. It holds what must never reach a log: the masked numbers and a
    /// recovery URL with the account's email in it.
    fn accepted_send() -> String {
        let phone = json!({"numberWithDialCode": "+44 ••••• ••••58", "obfuscatedNumber": "••••• ••••58",
                           "lastTwoDigits": "58", "pushMode": "sms", "id": 4});
        json!({
            "trustedPhoneNumbers": [phone], "phoneNumber": phone, "trustedPhoneNumber": phone,
            "securityCode": {"length": 6, "tooManyCodesSent": false, "tooManyCodesValidated": false,
                             "securityCodeLocked": false, "securityCodeCooldown": true},
            "mode": "sms", "type": "verification", "authenticationType": "hsa2",
            "recoveryUrl": "https://iforgot.apple.com/phone/add?prs_account_nm=jane.doe%40example.com",
        }).to_string()
    }

    // The bug this exists for: an accepted send's reply was dropped unread, so when a user said no
    // text came (three accepted sends) nothing showed whether Apple had held them back.
    #[test]
    fn keeps_apples_flags_from_an_accepted_send() {
        let r = SmsSendReceipt::from_reply(200, &accepted_send());
        assert_eq!(r.status, 200);
        assert_eq!(r.mode.as_deref(), Some("sms"));
        assert_eq!(r.push_mode.as_deref(), Some("sms"));
        assert_eq!(r.code_length, Some(6));
        assert_eq!(r.flags, [
            ("tooManyCodesSent", Some(false)), ("tooManyCodesValidated", Some(false)),
            ("securityCodeLocked", Some(false)), ("securityCodeCooldown", Some(true)),
        ]);
    }

    // Apple has already sent the text when its headers arrive. A body that stalls after them must
    // cost only the log's flags: waiting on it leaves the user with a code and no prompt for it.
    #[tokio::test]
    async fn a_stalled_reply_body_does_not_hold_up_the_code_prompt() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        // Holds the connection open, body unsent, until the test is done with it.
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let _ = conn.read(&mut [0; 1024]).unwrap();
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{").unwrap();
            let _ = wait.recv();
        });
        let res = Client::builder().no_proxy().build().unwrap().get(url).send().await.unwrap();
        let read = read_send_receipt(res, Duration::from_millis(100));
        let receipt = tokio::time::timeout(Duration::from_secs(5), read).await;
        drop(done);
        server.join().unwrap();
        assert_eq!(receipt.expect("waited on the stalled body"), SmsSendReceipt::from_reply(200, ""));
    }

    // A flag Apple left out is not one it set to false; logging false would claim a reply we
    // never saw.
    #[test]
    fn an_absent_flag_stays_unknown() {
        let r = SmsSendReceipt::from_reply(200, "<html>not json</html>");
        assert_eq!((r.mode, r.push_mode, r.code_length), (None, None, None));
        assert!(r.flags.iter().all(|(_, v)| v.is_none()));
    }

    // The receipt is what reaches the log, so it must hold nothing account-bound. A mode that is
    // not a plain word could be anything, so it is dropped rather than kept.
    #[test]
    fn holds_nothing_from_the_reply_beyond_the_named_fields() {
        let mut v: serde_json::Value = serde_json::from_str(&accepted_send()).unwrap();
        v["mode"] = json!("jane.doe@example.com");
        let shown = format!("{:?}", SmsSendReceipt::from_reply(200, &v.to_string()));
        assert!(!shown.contains("58") && !shown.contains("44") && !shown.contains('@') && !shown.contains("%40"), "{shown}");
    }

    // The dial code lets non-delivery be grouped by country; the rest of the number must not
    // come with it.
    #[test]
    fn a_phones_dial_code_is_the_prefix_only() {
        let phone = |n: &str| TrustedPhoneNumber {
            number_with_dial_code: n.to_string(), last_two_digits: "58".to_string(), push_mode: "sms".to_string(), id: 4,
        };
        assert_eq!(phone("+44 ••••• ••••58").dial_code(), Some("+44"));
        assert_eq!(phone("+1 (•••) •••-••12").dial_code(), Some("+1"));
        // An unmasked or unexpected shape gives no prefix, never a run of the number's digits.
        for n in ["+447700900458", "44 ••••• ••••58", "+ 1 ••12", ""] {
            assert_eq!(phone(n).dial_code(), None, "{n}");
        }
    }

    // pushMode says how Apple delivers the code (sms or voice); it is logged per phone, so only a
    // plain word passes.
    #[test]
    fn a_phones_push_mode_is_a_plain_word_or_nothing() {
        let phone = |m: &str| TrustedPhoneNumber {
            number_with_dial_code: String::new(), last_two_digits: String::new(), push_mode: m.to_string(), id: 1,
        };
        assert_eq!(phone("voice").push_mode_word(), Some("voice"));
        assert_eq!(phone("+386 40").push_mode_word(), None);
    }
}

/// What the login tells the 2FA prompt when it asks for a code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TfaPrompt<'a> {
    /// How many codes Apple has refused for this text or popup. Above 0 the ask is a retype:
    /// nothing new was sent, and the code the user already has is still the one to enter.
    pub refused: u32,
    /// The account's trusted phones (masked numbers and ids), empty when they could not be read.
    /// Any of them can be the answer to `TfaAnswer::TextPhone`.
    pub phones: &'a [TrustedPhoneNumber],
    /// The phone the code was texted to and why. `None` when no text was sent: the code to ask for
    /// is then the one in the sign-in popup on the account's Apple devices, which is a different
    /// code from a texted one.
    pub texted: Option<PhoneChoice>,
    /// What Apple's reply said about that text, `None` when no text was sent.
    pub receipt: Option<&'a SmsSendReceipt>,
    /// The id of Apple's default phone, whether or not it was listed.
    pub apple_default: Option<u32>,
    /// How many texts this sign-in has sent, counting the one awaited: 1 for the first, one more
    /// for each phone switch Apple sent. A change means a new text, with its own code.
    pub texts: u32,
    /// The phone the previous answer asked to text, and why it was not texted, on the ask right
    /// after a `TextPhone` that failed. The text awaited is the one before; its code still works.
    pub switch_refused: Option<SwitchRefused<'a>>,
}

/// A `TfaAnswer::TextPhone` that did not send a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchRefused<'a> {
    pub id: u32,
    /// Apple's reason (e.g. its send limit), or ours for a phone the account does not list.
    pub reason: &'a str,
}

impl<'a> TfaPrompt<'a> {
    /// The masked number of the phone the code was texted to (see `sms_sent_to`), `None` when that
    /// is not known.
    pub fn sent_to(&self) -> Option<&'a str> {
        sms_sent_to(self.phones, self.texted?.id)
    }
}

/// The 2FA prompt's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TfaAnswer {
    /// The code to post to Apple.
    Code(String),
    /// The code went to a phone the user does not have: text this one of `TfaPrompt::phones`
    /// instead, then ask again. If it is not listed, or Apple will not text it, the ask comes again
    /// for the text already sent, with `TfaPrompt::switch_refused` saying why.
    TextPhone(u32),
}

/// Whether Apple's refusal of an SMS code leaves the same text open to a retype. Apple answers a
/// wrong code with -21669 ("Incorrect Verification Code", "Try entering your verification code
/// again.") and a `securityCode` object whose flags say when it will take no more. With any of
/// those set, or any other refusal (a locked account, an outage page), the sign-in fails as before.
/// `tooManyCodesSent` is not one: it is about texts, and a retype sends none.
fn code_can_be_retyped(body: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else { return false };
    // Every reason must be the wrong code: another one beside it (a lock, say) is a refusal that
    // a retype would only run into again.
    let wrong_code = service_errors(&v).is_some_and(|errors| {
        !errors.is_empty() && errors.iter().all(|e| e.get("code").and_then(|c| c.as_str()) == Some("-21669"))
    });
    wrong_code && security_code_stops(&v).is_empty()
}

/// The error for a refused `POST /auth/verify/phone/securitycode`. Only -21669 is Apple's verdict
/// on the code itself, so only it becomes `IncorrectCode` (retypable) or `Bad2faCode` (final).
/// Any other reason Apple names (-38607, where Apple refuses the sign-in device for a developer
/// account; -20209, a locked account) passes on with its code, as `AuthSrpWithMessage` does for
/// the other auth steps: reporting it as a wrong code sent users to retype a code that was right.
fn security_code_error(body: &str) -> Error {
    if code_can_be_retyped(body) {
        return Error::IncorrectCode;
    }
    let reply = serde_json::from_str::<serde_json::Value>(body).ok();
    let other_reason = reply.as_ref().and_then(service_errors).into_iter().flatten().find_map(|e| {
        let code = e.get("code")?.as_str()?.trim();
        if code == "-21669" {
            return None;
        }
        // An empty or missing message falls back to the title, then to fixed text: the error's
        // text is shown to the user, and a blank one would read as " (-38607)".
        let text = ["message", "title"].iter()
            .find_map(|k| e.get(*k)?.as_str().map(str::trim).filter(|t| !t.is_empty()))
            .unwrap_or("Apple refused this sign-in");
        Some(Error::AuthSrpWithMessage(code.parse().ok()?, text.replace(|c: char| c.is_control(), " ")))
    });
    other_reason.unwrap_or(Error::Bad2faCode)
}

#[cfg(test)]
mod code_can_be_retyped_tests {
    use super::*;

    /// Apple's refusal of a wrong SMS code, in the shape it is logged in production, with made-up
    /// values; `flags` overrides the `securityCode` flags.
    fn refusal(error_code: &str, flags: serde_json::Value) -> String {
        let mut security_code = json!({
            "code": "000000", "tooManyCodesSent": false, "tooManyCodesValidated": false,
            "securityCodeLocked": false, "securityCodeCooldown": false
        });
        security_code.as_object_mut().unwrap().extend(flags.as_object().unwrap().clone());
        json!({
            "securityCode": security_code, "mode": "sms", "clientActionCancel": false,
            "serviceErrors": [{"code": error_code, "title": "Incorrect Verification Code",
                               "message": "Try entering your verification code again."}]
        }).to_string()
    }

    // The bug this exists for: a typo failed the whole sign-in, the next attempt texted a new
    // code, and the code the user already had stopped working, so some users went round that
    // loop until Apple stopped texting them.
    #[test]
    fn a_wrong_code_can_be_retyped() {
        assert!(code_can_be_retyped(&refusal("-21669", json!({}))));
    }

    // A text Apple has stopped accepting codes for will refuse the retype too; asking again only
    // spends the user's attempts against a lock.
    #[test]
    fn not_once_apple_says_stop() {
        for flag in ["tooManyCodesValidated", "securityCodeLocked", "securityCodeCooldown"] {
            assert!(!code_can_be_retyped(&refusal("-21669", json!({ flag: true }))), "{flag}");
        }
    }

    // Too many texts is a reason to retype rather than restart: a restart is what sends another.
    #[test]
    fn too_many_texts_sent_still_allows_a_retype() {
        assert!(code_can_be_retyped(&refusal("-21669", json!({"tooManyCodesSent": true}))));
    }

    // Any other refusal (a locked account, an outage page) is not Apple asking for the code again.
    #[test]
    fn other_refusals_end_the_sign_in() {
        assert!(!code_can_be_retyped(&refusal("-20209", json!({}))));
        for body in ["<html>Bad Gateway</html>", "", r#"{"serviceErrors":[]}"#] {
            assert!(!code_can_be_retyped(body), "{body}");
        }
    }

    // A wrong code listed beside another reason (a lock) is not a plain typo: retyping would
    // spend the user's attempts on a refusal that no code can get past.
    #[test]
    fn not_when_another_reason_comes_with_it() {
        let mut body: serde_json::Value = serde_json::from_str(&refusal("-21669", json!({}))).unwrap();
        body["serviceErrors"].as_array_mut().unwrap().push(json!({"code": "-20209", "title": "Locked"}));
        assert!(!code_can_be_retyped(&body.to_string()));
    }

    // Some Apple endpoints spell the list `service_errors`; a typo must be retypable either way.
    #[test]
    fn reads_the_snake_case_spelling() {
        let body = r#"{"service_errors":[{"code":"-21669"}],"securityCode":{"securityCodeLocked":false}}"#;
        assert!(code_can_be_retyped(body));
    }
}

#[cfg(test)]
mod security_code_error_tests {
    use super::*;

    // The refusal behind a customer's "Bad 2fa code" on every attempt: HTTP 500 with -38607,
    // which is Apple refusing the device, not the code. Reported as a wrong code, it sent them to
    // retype codes that were right, fourteen times. Shape as logged in production.
    #[test]
    fn a_refusal_that_is_not_about_the_code_keeps_apples_code() {
        let body = r#"{"securityCode":{"code":"000000","securityCodeLocked":false},"serviceErrors":[{"code":"-38607","title":"Verification Failed","message":"This device is already associated with other accounts in the Apple Developer Program."}]}"#;
        let e = security_code_error(body);
        assert!(matches!(e, Error::AuthSrpWithMessage(-38607, _)), "{e:?}");
        assert_eq!(e.to_string(), "This device is already associated with other accounts in the Apple Developer Program. (-38607)");
    }

    // A lock beside a wrong code is the lock: no code gets past it, so it is not `Bad2faCode`.
    #[test]
    fn the_other_reason_wins_over_a_wrong_code_beside_it() {
        let body = r#"{"serviceErrors":[{"code":"-21669","title":"Incorrect Verification Code"},{"code":"-20209","title":"Locked"}]}"#;
        assert!(matches!(security_code_error(body), Error::AuthSrpWithMessage(-20209, ref t) if t == "Locked"));
    }

    // The text reaches the user, so a blank message must not leave it reading " (-20209)".
    #[test]
    fn a_blank_message_falls_back_to_the_title_then_fixed_text() {
        let titled = r#"{"serviceErrors":[{"code":"-20209","message":" ","title":"Locked"}]}"#;
        assert_eq!(security_code_error(titled).to_string(), "Locked (-20209)");
        let bare = r#"{"serviceErrors":[{"code":"-20209"}]}"#;
        assert_eq!(security_code_error(bare).to_string(), "Apple refused this sign-in (-20209)");
    }

    // -21669 is the one verdict on the code: retypable while Apple takes more, final once it stops.
    #[test]
    fn a_wrong_code_is_still_a_wrong_code() {
        let open = r#"{"serviceErrors":[{"code":"-21669"}],"securityCode":{"securityCodeLocked":false}}"#;
        assert!(matches!(security_code_error(open), Error::IncorrectCode));
        let stopped = r#"{"serviceErrors":[{"code":"-21669"}],"securityCode":{"securityCodeLocked":true}}"#;
        assert!(matches!(security_code_error(stopped), Error::Bad2faCode));
    }

    // With no reason to pass on (an outage page, an empty list), nothing better than before is known.
    #[test]
    fn no_named_reason_stays_bad_2fa_code() {
        for body in ["<html>Bad Gateway</html>", "", r#"{"serviceErrors":[]}"#, r#"{"serviceErrors":[{"code":"oops"}]}"#] {
            assert!(matches!(security_code_error(body), Error::Bad2faCode), "{body}");
        }
    }
}

#[cfg(test)]
mod apple_error_summary_tests {
    use super::*;

    // The shape of a rejected POST /auth/verify/phone/securitycode, with made-up values: the
    // reply echoes the typed code and the trusted phones, and its prose can name the account.
    const REJECTED_CODE: &str = r#"{
      "securityCode" : { "code" : "482913", "tooManyCodesSent" : false, "securityCodeLocked" : false },
      "trustedPhoneNumbers" : [ { "numberWithDialCode" : "+1 (•••) •••-••47", "obfuscatedNumber" : "(•••) •••-••47", "lastTwoDigits" : "47", "id" : 1 } ],
      "phoneNumber" : { "numberWithDialCode" : "+1 (•••) •••-••47", "lastTwoDigits" : "47", "id" : 1 },
      "content" : { "enterCodeDescription" : "Enter the code sent for someone@example.com" },
      "serviceErrors" : [ { "code" : "-21669", "title" : "Incorrect Verification Code", "message" : "Incorrect verification code.", "suppressDismissal" : false } ]
    }"#;

    // The log line is what the stuck-connecting runbook reads to tell a mistyped code from an
    // Apple outage, so Apple's code and wording must survive; nothing typed or account-bound may.
    #[test]
    fn keeps_apples_error_and_drops_the_echoed_code_phone_and_account() {
        let line = apple_error_summary(400, REJECTED_CODE);
        assert_eq!(line, r#"HTTP 400, Apple error -21669 "Incorrect Verification Code": Incorrect verification code."#);
        for leaked in ["482913", "47", "someone@example.com", "•"] {
            assert!(!line.contains(leaked), "{leaked:?} reached the log line: {line}");
        }
    }

    // A reply with no serviceErrors (an HTML error page, a proxy's 5xx) is not ours to read and may
    // be anything; only its size says it was there.
    #[test]
    fn a_reply_without_apples_errors_is_never_echoed() {
        for body in [
            "<html>482913 someone@example.com</html>", "", r#"{"serviceErrors":[]}"#, r#"{"securityCode":{"code":"482913"}}"#,
            // An entry with no code, title or message is not an error we can name either.
            r#"{"serviceErrors":[{"suppressDismissal":false},"482913"]}"#,
        ] {
            let line = apple_error_summary(502, body);
            assert_eq!(line, format!("HTTP 502, no Apple error in a {}-byte reply", body.len()));
        }
    }

    // A wrong code that cannot be retyped logs the same -21669 as one that can; only the flag
    // says why the sign-in ended instead of asking again.
    #[test]
    fn names_the_flag_that_ended_the_retries() {
        let body = r#"{"securityCode":{"code":"482913","securityCodeLocked":true,"securityCodeCooldown":false},"serviceErrors":[{"code":"-21669","title":"Incorrect Verification Code","message":"Incorrect verification code."}]}"#;
        let line = apple_error_summary(400, body);
        assert_eq!(line, r#"HTTP 400, Apple error -21669 "Incorrect Verification Code": Incorrect verification code. [securityCodeLocked]"#);
    }

    // Two sign-ins interleave in one log, and only a record's first line carries its session tag:
    // a line break in Apple's wording would leave the rest of the reason belonging to nobody.
    #[test]
    fn apples_wording_stays_on_one_line() {
        let body = r#"{"serviceErrors":[{"code":"-28248","title":"Verification Failed","message":"Too many codes.\nTry again later."}]}"#;
        assert_eq!(apple_error_summary(423, body), r#"HTTP 423, Apple error -28248 "Verification Failed": Too many codes. Try again later."#);
    }
}

// impl Send2FAToDevices {
//     pub fn send_2fa_to_devices(&self) -> LoginResponse {
//         self.account.send_2fa_to_devices().unwrap()
//     }
// }

// impl Verify2FA {
//     pub fn verify_2fa(&self, tfa_code: &str) -> LoginResponse {
//         self.account.verify_2fa(&tfa_code).unwrap()
//     }
// }

async fn parse_response(res: Result<Response, reqwest::Error>) -> Result<plist::Dictionary, crate::Error> {
    let res = res?.text().await?;
    let res: plist::Dictionary = plist::from_bytes(res.as_bytes())?;
    let res: plist::Value = res.get("Response").unwrap().to_owned();
    match res {
        plist::Value::Dictionary(dict) => Ok(dict),
        _ => Err(crate::Error::Parse),
    }
}

impl<T: AnisetteProvider> AppleAccount<T> {

    pub fn new_with_anisette(client_info: LoginClientInfo, anisette:  ArcAnisetteClient<T>) -> Result<Self, crate::Error> {
        let client = ClientBuilder::new()
            .cookie_store(true)
            .add_root_certificate(Certificate::from_der(APPLE_ROOT)?)
            // .proxy(Proxy::https("https://192.168.99.71:8080").unwrap())
            // .danger_accept_invalid_certs(true)
            .http1_title_case_headers()
            .connection_verbose(true)
            .build()?;

        Ok(AppleAccount {
            client,
            anisette,
            client_info,
            spd: None,
            username: None,
            tokens: HashMap::new(),
            hashed_password: None,
        })
    }

    pub async fn login(
        appleid_closure: impl Fn() -> (String, Vec<u8>),
        tfa_closure: impl Fn(TfaPrompt<'_>) -> Option<TfaAnswer>,
        client_info: LoginClientInfo,
        anisette: ArcAnisetteClient<T>
    ) -> Result<AppleAccount<T>, Error> {
        AppleAccount::login_with_anisette(appleid_closure, tfa_closure, client_info, anisette).await
    }

    pub async fn get_anisette(&self) -> Result<AnisetteData, crate::Error> {
        let mut locked = self.anisette.lock().await;
        Ok(AnisetteData::new(&mut *locked, self.client_info.clone()).await?)
    }

    fn create_checksum(session_key: &Vec<u8>, dsid: &str, app_name: &str) -> Vec<u8> {
        Hmac::<Sha256>::new_from_slice(&session_key)
            .unwrap()
            .chain_update("apptokens".as_bytes())
            .chain_update(dsid.as_bytes())
            .chain_update(app_name.as_bytes())
            .finalize()
            .into_bytes()
            .to_vec()
    }

    /// # Arguments
    ///
    /// * `appleid_closure` - A closure that takes no arguments and returns a tuple of the Apple ID and password
    /// * `tfa_closure` - A closure that answers with the 2FA code, told the account's phones, which
    ///   one was texted and why, and how many codes Apple has already refused for that text (see
    ///   `TfaPrompt`). A wrong code that Apple will take another try for asks again, for the same
    ///   text. `TfaAnswer::TextPhone` texts another of the phones and asks again for that text.
    ///   `None` gives up: the login fails with `Bad2faCode` and sends Apple nothing. Apple's own
    ///   flags end the retypes eventually (see `code_can_be_retyped`), but a prompt that wants
    ///   fewer stops on `refused`, and one that wants fewer texts stops offering phones on `texts`
    /// * `anisette` - AnisetteData
    /// # Examples
    ///
    /// ```ignore
    /// use icloud_auth::{AppleAccount, TfaAnswer};
    /// use omnisette::AnisetteData;
    ///
    /// let anisette = AnisetteData::new();
    /// let account = AppleAccount::login(
    ///   || ("test@waffle.me", "password")
    ///   |_prompt| Some(TfaAnswer::Code("123123".to_string())),
    ///  anisette
    /// );
    /// ```
    /// Note: You would not provide the 2FA code like this, you would have to actually ask input for it.
    //TODO: add login_with_anisette and login, where login autodetcts anisette
    pub async fn login_with_anisette<F: Fn() -> (String, Vec<u8>), G: Fn(TfaPrompt<'_>) -> Option<TfaAnswer>>(
        appleid_closure: F,
        tfa_closure: G,
        client_info: LoginClientInfo,
        anisette: ArcAnisetteClient<T>
    ) -> Result<AppleAccount<T>, Error> {
        let mut _self = AppleAccount::new_with_anisette(client_info, anisette)?;
        let (username, password) = appleid_closure();

        let mut response = _self.login_email_pass(&username, &password).await?;
        // The account's trusted phones and Apple's default, kept for the code prompt.
        let mut trusted_phones: Vec<TrustedPhoneNumber> = Vec::new();
        let mut apple_default: Option<u32> = None;
        // Why the code now awaited went to its phone. The phone itself is the awaited
        // `VerifyBody`'s, so the prompt cannot name a phone the code is not checked against.
        let mut texted_reason = PhoneReason::LookupFailed;
        // Apple's reply to that text, replaced only when a new text is sent.
        let mut receipt: Option<SmsSendReceipt> = None;
        // Texts sent this sign-in, and codes Apple has refused for the one awaited; see `TfaPrompt`.
        let mut texts = 0;
        let mut refused = 0;
        // A `TextPhone` that sent nothing, reported on the next ask only.
        let mut switch_refused: Option<(u32, String)> = None;
        loop {
            match response {
                // LoginState::NeedsDevice2FA => response = _self.send_2fa_to_devices().await?,
                LoginState::Needs2FAVerification => {
                    let prompt = TfaPrompt {
                        refused, phones: &[], texted: None, receipt: None, apple_default: None, texts,
                        switch_refused: None,
                    };
                    response = match tfa_closure(prompt).ok_or(Error::Bad2faCode)? {
                        TfaAnswer::Code(code) => match _self.verify_2fa(code).await {
                            // Ask again for the same popup's code, as for a text below.
                            Err(Error::IncorrectCode) => {
                                refused += 1;
                                LoginState::Needs2FAVerification
                            }
                            verified => verified?,
                        },
                        // No text was sent on this path and the prompt was offered no phones, so
                        // there is nothing to switch from.
                        TfaAnswer::TextPhone(_) => return Err(Error::Bad2faCode),
                    }
                }
                pending @ (LoginState::NeedsSMS2FA | LoginState::NeedsDevice2FA) => {
                    // A new text, so nothing has been refused for it yet.
                    refused = 0;
                    switch_refused = None;
                    // The popup's code: the way on if Apple then refuses to text one.
                    let device_code = _self.send_2fa_to_devices().await?;
                    // Phone ids are per account, not a fixed 1: an account whose trusted number was
                    // replaced has only higher ids, and Apple rejects the send for every attempt.
                    let extras = _self.get_auth_extras().await;
                    // A failed lookup clears what an earlier round read: the code then goes to id 1
                    // blind, and naming or offering phones from before would be a guess.
                    (trusted_phones, apple_default) = match &extras {
                        Ok(e) => (e.trusted_phone_numbers.clone(), e.default_phone_id),
                        Err(_) => (Vec::new(), None),
                    };
                    response = match extras {
                        // A 201 from GET /auth means Apple already sent the code; a second send
                        // would invalidate the first code or trip Apple's send limit.
                        Ok(AuthenticationExtras { new_state: Some(state), sent_receipt, .. }) => {
                            texted_reason = PhoneReason::AppleSent;
                            receipt = sent_receipt;
                            texts += 1;
                            state
                        }
                        extras => {
                            let choice = sms_phone_id(extras.as_ref())?;
                            match _self.send_sms_2fa_to_devices(choice.id).await {
                                Ok((state, sent)) => {
                                    texted_reason = choice.reason;
                                    receipt = Some(sent);
                                    texts += 1;
                                    state
                                }
                                Err(e) if device_code_can_replace_text(&e, matches!(pending, LoginState::NeedsDevice2FA)) => {
                                    warn!("Apple will not text the code ({e}); asking for the code on the user's devices instead");
                                    device_code
                                }
                                Err(e) => return Err(e),
                            }
                        }
                    };
                }
                LoginState::NeedsSMS2FAVerification(body) => {
                    let prompt = TfaPrompt {
                        refused,
                        phones: &trusted_phones,
                        texted: Some(PhoneChoice { id: body.phone_number.id, reason: texted_reason }),
                        receipt: receipt.as_ref(),
                        apple_default,
                        texts,
                        switch_refused: switch_refused.as_ref().map(|(id, reason)| SwitchRefused { id: *id, reason }),
                    };
                    let answer = tfa_closure(prompt).ok_or(Error::Bad2faCode)?;
                    switch_refused = None;
                    response = match answer {
                        TfaAnswer::Code(code) => match _self.verify_sms_2fa(code, body.clone()).await {
                            // Ask again for the same text rather than fail: a fresh sign-in texts a
                            // new code, and the one the user already has stops working.
                            Err(Error::IncorrectCode) => {
                                refused += 1;
                                LoginState::NeedsSMS2FAVerification(body)
                            }
                            verified => verified?,
                        },
                        // Apple would refuse a send to a phone the account does not list, and the
                        // refusal would spend one of the account's texts.
                        TfaAnswer::TextPhone(id) if !trusted_phones.iter().any(|p| p.id == id) => {
                            switch_refused =
                                Some((id, "That phone is not one of this Apple ID's trusted phones.".to_string()));
                            LoginState::NeedsSMS2FAVerification(body)
                        }
                        // The code went to a phone the user does not have. A new text, so its own
                        // count of refusals.
                        TfaAnswer::TextPhone(id) => match _self.send_sms_2fa_to_devices(id).await {
                            Ok((state, sent)) => {
                                texted_reason = PhoneReason::UserSwitch;
                                receipt = Some(sent);
                                refused = 0;
                                texts += 1;
                                state
                            }
                            // Apple would not text that phone (its send limit, say). Nothing replaced
                            // the text already sent, so ask for its code again: failing the sign-in
                            // would make the user start over, which costs yet another text.
                            Err(e @ Error::SmsSendFailed { .. }) => {
                                switch_refused = Some((id, e.to_string()));
                                LoginState::NeedsSMS2FAVerification(body)
                            }
                            Err(e) => return Err(e),
                        },
                    }
                }
                LoginState::NeedsLogin => {
                    response = _self.login_email_pass(&username, &password).await?
                }
                LoginState::LoggedIn => return Ok(_self),
                LoginState::NeedsExtraStep(step) => {
                    if _self.get_pet().is_some() {
                        return Ok(_self)
                    } else {
                        return Err(Error::ExtraStep(step))
                    }
                }
            }
        }
    }

    pub fn get_pet(&self) -> Option<String> {
        self.tokens.get("com.apple.gs.idms.pet").map(|t| &t.token).cloned()
    }

    pub fn get_name(&self) -> (String, String) {
        (
            self.spd.as_ref().unwrap().get("fn").unwrap().as_string().unwrap().to_string(),
            self.spd.as_ref().unwrap().get("ln").unwrap().as_string().unwrap().to_string()
        )
    }

    pub async fn get_token(&mut self, token: &str) -> Option<String> {
        let has_valid_token = if !self.tokens.is_empty() {
            let data = self.tokens.get(token)?; // if it's not here, we don't have one
            
            data.expiration.elapsed().is_err()
        } else {
            false
        };
        if !has_valid_token {
            // we've elapsed, get new tokens...
            let username = self.username.clone()?;
            let hashed_password = self.hashed_password.clone()?;
            match self.login_email_pass(&username, &hashed_password).await {
                Ok(LoginState::LoggedIn) => {},
                _err => {
                    error!("Failed to refresh tokens, state {_err:?}");
                    return None
                }
            }
        }

        Some(self.tokens.get(token)?.token.to_string())
    }

    pub async fn generate_verification_token(&mut self, request: GenerateVerificationTokenRequest) -> Result<String, Error> {
        let valid_anisette = self.get_anisette().await?;

        let mut gsa_headers = HeaderMap::new();

        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.extend(valid_anisette.get_generate_headers().into_iter().map(|(a, b)| (HeaderName::from_str(&a).unwrap(), HeaderValue::from_str(&b).unwrap())));
        
        let token = self.get_token("com.apple.gs.idms.hb").await.ok_or(Error::HappyBirthdayError)?;
        gsa_headers.insert("X-Apple-HB-Token", HeaderValue::from_str(&base64::encode(format!("{}:{}", self.spd.as_ref().unwrap().get("adsid").expect("no adsid!!").as_string().unwrap(), token))).unwrap());
        gsa_headers.insert("X-Apple-I-UrlSwitch-Info", HeaderValue::from_str(&base64::encode(format!("{}:generateVerificationToken", self.spd.as_ref().unwrap().get("adsid").expect("no adsid!!").as_string().unwrap()))).unwrap());
        

        // println!("{:?}", gsa_headers.clone());
        // println!("{:?}", buffer);

        let res = self
            .client
            .post("https://gsa.apple.com/grandslam/ws/common/generateVerificationToken")
            .headers(gsa_headers.clone())
            .json(&json!({
                "apd": request
            }))
            .send().await?;

        if !res.status().is_success() {
            return Err(Error::AuthSrp)
        }

        let header = res.headers().get("X-Apple-I-GS-Token").expect("No GS Token!");

        let decoded = String::from_utf8(base64::decode(&header.as_bytes()).expect("Not base64!")).expect("Decoded not utf8!");

        Ok(decoded)
    }

    pub async fn circle(
        &mut self,
        message: &CircleSendMessage,
        is_twofa: bool,
    ) -> Result<CircleResponse, Error> {

        let valid_anisette = self.get_anisette().await?;

        let mut gsa_headers = HeaderMap::new();
        gsa_headers.insert(
            "Content-Type",
            HeaderValue::from_str("text/x-xml-plist").unwrap(),
        );

        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.extend(valid_anisette.get_circle_headers().into_iter().map(|(a, b)| (HeaderName::from_str(&a).unwrap(), HeaderValue::from_str(&b).unwrap())));
        
        if is_twofa {
            let spd = self.spd.as_ref().unwrap();
            let dsid = spd.get("adsid").unwrap().as_string().unwrap();
            let token = spd.get("GsIdmsToken").unwrap().as_string().unwrap();

            let identity_token = base64::encode(format!("{}:{}", dsid, token));
            gsa_headers.insert("X-Apple-Identity-Token", HeaderValue::from_str(&identity_token).unwrap());
        } else {
            let token = self.get_token("com.apple.gs.idms.hb").await.ok_or(Error::HappyBirthdayError)?;
            gsa_headers.insert("X-Apple-HB-Token", HeaderValue::from_str(&base64::encode(format!("{}:{}", self.spd.as_ref().unwrap().get("adsid").expect("no adsid!!").as_string().unwrap(), token))).unwrap());
        }
        
        let data = plist::to_value(&message)?;

        let packet = Dictionary::from_iter([
            ("Header", Value::Dictionary(Default::default())),
            ("Request", data)
        ]);

        // ptkn


        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &packet)?;
        let buffer = String::from_utf8(buffer).unwrap();

        // println!("{:?}", gsa_headers.clone());
        // println!("{:?}", buffer);

        let res = self
            .client
            .post(format!("{GSA_ENDPOINT}/circle"))
            .headers(gsa_headers.clone())
            .body(buffer)
            .send().await?;

        if !res.status().is_success() {
            return Err(Error::AuthSrp)
        }

        let response = res.bytes().await?;

        Ok(plist::from_bytes(&response)?)
    }

    pub async fn logout_all(&mut self, device_name: &str) -> Result<(), Error> {
        let mut services = vec!["icloud", "imessage", "facetime"];

        while services.len() > 0 {
            let service = services.remove(0);
            self.update_postdata(device_name, Some(service), &services).await?;
        }

        self.update_postdata(device_name, Some("all"), &services).await?;

        Ok(())
    }

    pub async fn update_postdata(
        &mut self,
        device_name: &str,
        logout: Option<&'static str>,
        services: &[&'static str],
    ) -> Result<LoginState, Error> {

        let valid_anisette = self.get_anisette().await?;

        let mut gsa_headers = HeaderMap::new();
        gsa_headers.insert(
            "Content-Type",
            HeaderValue::from_str("text/x-xml-plist").unwrap(),
        );

        let token = self.get_token("com.apple.gs.idms.hb").await.ok_or(Error::HappyBirthdayError)?;

        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.extend(valid_anisette.get_postdata_headers().into_iter().map(|(a, b)| (HeaderName::from_str(&a).unwrap(), HeaderValue::from_str(&b).unwrap())));
        gsa_headers.insert("X-Apple-I-UrlSwitch-Info", HeaderValue::from_str(&base64::encode(format!("{}:postdata", self.spd.as_ref().unwrap().get("adsid").expect("no adsid!!").as_string().unwrap()))).unwrap());
        gsa_headers.insert("X-Apple-HB-Token", HeaderValue::from_str(&base64::encode(format!("{}:{}", self.spd.as_ref().unwrap().get("adsid").expect("no adsid!!").as_string().unwrap(), token))).unwrap());

        let data = if let Some(logout) = logout {
            gsa_headers.remove("X-Apple-I-Service-Type");
            gsa_headers.remove("X-Apple-AK-DataRecoveryService-Status");
            gsa_headers.remove("X-Apple-I-CDP-Status");
            gsa_headers.remove("X-Apple-I-OT-Status");
            gsa_headers.insert("X-Apple-I-CDP-Status", HeaderValue::from_str("false").unwrap());
            gsa_headers.insert("X-Apple-I-OT-Status", HeaderValue::from_str("false").unwrap());
            Dictionary::from_iter([
                ("cdpStatus", Value::Boolean(false)),
                ("circleStatus", Value::Boolean(false)),
                ("dn", Value::String(device_name.to_string())),
                ("event", Value::String(format!("signout-{logout}"))),
                ("loc", Value::String("en_US".to_string())),
                ("otStatus", Value::Boolean(false)),
                ("prkgen", Value::Boolean(true)),
                ("rep", Value::Integer(1.into())),
                ("services", Value::Array(services.iter().map(|s| Value::String(s.to_string())).collect())),
                ("ut", Value::Integer(1.into())),
            ])
        } else {
            let mut data = Dictionary::from_iter([
                ("cdpStatus", Value::Boolean(true)),
                ("cfuids", Value::Array(vec![])),
                ("circleStatus", Value::Boolean(true)),
                ("denyICloudWebAccess", Value::Boolean(true)),
                ("dn", Value::String(device_name.to_string())),
                ("event", Value::String("liveness".to_string())),
                ("icloudMailEnabled", Value::Boolean(false)),
                ("icscStatus", Value::Boolean(true)),
                ("isLegacyContactAssignee", Value::Integer(1.into())),
                ("isRecoveryContactAssignee", Value::Integer(1.into())),
                ("loc", Value::String("en_US".to_string())),
                ("otStatus", Value::Boolean(true)),
                ("pkc", Value::String("1".to_string())),
                ("prkgen", Value::Boolean(true)),
                ("reason", Value::Integer(5.into())),
                ("rep", Value::Integer(1.into())),
                ("services", Value::Array(services.iter().map(|s| Value::String(s.to_string())).collect())),
                ("signinPartition", Value::Integer(1.into())),
                ("stingrayDisabledIndicator", Value::Boolean(false)),
                ("usrt", Value::Integer(4.into())),
                ("ut", Value::Integer(1.into())),
            ]);
    
            if let Some(ptkn) = &self.client_info.push_token {
                data.insert("ptkn".to_string(), Value::String(ptkn.clone()));
            }
            data
        };

        let packet = Dictionary::from_iter([
            ("Header", Value::Dictionary(Default::default())),
            ("Request", Value::Dictionary(data))
        ]);

        // ptkn


        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &packet)?;
        let buffer = String::from_utf8(buffer).unwrap();

        // println!("{:?}", gsa_headers.clone());
        // println!("{:?}", buffer);

        // note the S
        let res = self
            .client
            .post("https://gsas.apple.com/grandslam/GsService2/postdata")
            .headers(gsa_headers.clone())
            .body(buffer)
            .send().await?;

        if !res.status().is_success() {
            return Err(Error::AuthSrp)
        }

        Ok(LoginState::LoggedIn)
    }


    pub async fn teardown(
        &mut self,
        action: &str,
        cmd: u32,
        txnid: &str,
    ) -> Result<LoginState, Error> {

        let valid_anisette = self.get_anisette().await?;

        let mut gsa_headers = HeaderMap::new();
        gsa_headers.insert(
            "Content-Type",
            HeaderValue::from_str("text/x-xml-plist").unwrap(),
        );

        let token = self.get_token("com.apple.gs.idms.hb").await.ok_or(Error::HappyBirthdayError)?;

        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.extend(valid_anisette.get_takedown_headers().into_iter().map(|(a, b)| (HeaderName::from_str(&a).unwrap(), HeaderValue::from_str(&b).unwrap())));
        gsa_headers.insert("X-Apple-I-UrlSwitch-Info", HeaderValue::from_str(&base64::encode(format!("{}:teardown", self.spd.as_ref().unwrap().get("adsid").expect("no adsid!!").as_string().unwrap()))).unwrap());
        gsa_headers.insert("X-Apple-HB-Token", HeaderValue::from_str(&base64::encode(format!("{}:{}", self.spd.as_ref().unwrap().get("adsid").expect("no adsid!!").as_string().unwrap(), token))).unwrap());

        let mut data = Dictionary::from_iter([
            ("action", Value::String(action.to_string())),
            ("cmd", Value::Integer(cmd.into())),
            ("prkgen", Value::Boolean(false)),
            ("txnid", Value::String(txnid.to_string())),
        ]);

        let packet = Dictionary::from_iter([
            ("Header", Value::Dictionary(Default::default())),
            ("Request", Value::Dictionary(data))
        ]);

        // ptkn


        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &packet)?;
        let buffer = String::from_utf8(buffer).unwrap();

        // println!("{:?}", gsa_headers.clone());
        // println!("{:?}", buffer);

        let res = self
            .client
            .post("https://gsas.apple.com/grandslam/GsService2/teardown")
            .headers(gsa_headers.clone())
            .body(buffer)
            .send().await?;

        if !res.status().is_success() {
            return Err(Error::AuthSrp)
        }

        Ok(LoginState::LoggedIn)
    }

    pub async fn login_email_pass(
        &mut self,
        username: &str,
        hashed_password: &[u8],
    ) -> Result<LoginState, Error> {
        let srp_client = SrpClient::<Sha256>::new(&G_2048);
        let a: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
        let a_pub = srp_client.compute_public_ephemeral(&a);

        self.username = Some(username.to_string());

        let valid_anisette = self.get_anisette().await?;

        let mut gsa_headers = HeaderMap::new();
        gsa_headers.insert(
            "Content-Type",
            HeaderValue::from_str("text/x-xml-plist").unwrap(),
        );
        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.extend(valid_anisette.get_gsservice_headers().into_iter().map(|(a, b)| (HeaderName::from_str(&a).unwrap(), HeaderValue::from_str(&b).unwrap())));

        let request_id = Uuid::new_v4().to_string().to_uppercase();

        let header = RequestHeader {
            version: "1.0.1".to_string(),
        };
        let body = InitRequestBody {
            a_pub: plist::Value::Data(a_pub),
            cpd: valid_anisette.get_cpd_data(&request_id),
            operation: "init".to_string(),
            ps: vec!["s2k".to_string(), "s2k_fo".to_string()],
            username: username.to_string(),
        };

        let packet = InitRequest {
            header: header.clone(),
            request: body,
        };

        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &packet)?;
        let buffer = String::from_utf8(buffer).unwrap();

        // println!("{:?}", gsa_headers.clone());
        // println!("{:?}", buffer);

        let res = self
            .client
            .post(GSA_ENDPOINT)
            .headers(gsa_headers.clone())
            .body(buffer)
            .send().await;

        let res = parse_response(res).await?;
        let err_check = Self::check_error("init", &res);
        if err_check.is_err() {
            return Err(err_check.err().unwrap());
        }
        // println!("{:?}", res);
        let salt = res.get("s").unwrap().as_data().unwrap();
        let b_pub = res.get("B").unwrap().as_data().unwrap(); // got this
        let iters = res.get("i").unwrap().as_signed_integer().unwrap();
        let c = res.get("c").unwrap().as_string().unwrap();

        self.hashed_password = Some(hashed_password.to_vec());

        // Check which SRP protocol the server selected
        let selected_protocol = res.get("sp").and_then(|v| v.as_string()).unwrap_or("s2k");

        let password_for_srp: Vec<u8> = if selected_protocol == "s2k_fo" {
            // s2k_fo: hex-encode the already-SHA256'd password bytes.
            // hashed_password is already SHA256(raw_password), so just hex-encode it.
            hashed_password.iter().map(|b| format!("{:02x}", b)).collect::<String>().into_bytes()
        } else {
            // s2k: use the SHA256-hashed password bytes directly
            hashed_password.to_vec()
        };
        
        let mut password_buf = [0u8; 32];
        pbkdf2::pbkdf2::<hmac::Hmac<Sha256>>(
            &password_for_srp,
            salt,
            iters as u32,
            &mut password_buf,
        );

        let verifier: SrpClientVerifier<Sha256> = srp_client
            .process_reply(&a, &username.as_bytes(), &password_buf, salt, b_pub, true)
            .unwrap();

        let m = verifier.proof();

        let body = ChallengeRequestBody {
            m: plist::Value::Data(m.to_vec()),
            c: c.to_string(),
            cpd: valid_anisette.get_cpd_data(&request_id),
            operation: "complete".to_string(),
            username: username.to_string(),
        };

        let packet = ChallengeRequest {
            header,
            request: body,
        };

        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &packet)?;
        let buffer = String::from_utf8(buffer).unwrap();

        let res = self
            .client
            .post(GSA_ENDPOINT)
            .headers(gsa_headers.clone())
            .body(buffer)
            .send().await;

        let res = parse_response(res).await?;
        let err_check = Self::check_error("complete", &res);
        if err_check.is_err() {
            return Err(err_check.err().unwrap());
        }
        // println!("{:?}", res);
        let m2 = res.get("M2").unwrap().as_data().unwrap();
        verifier.verify_server(&m2).unwrap();

        let spd = res.get("spd").unwrap().as_data().unwrap();
        let decrypted_spd = Self::decrypt_cbc(&verifier, spd);
        let decoded_spd: plist::Dictionary = plist::from_bytes(&decrypted_spd).unwrap();

        let status = res.get("Status").unwrap().as_dictionary().unwrap();

        if let Some(Value::Dictionary(dict)) = decoded_spd.get("t") {
            let keys: HashMap<String, FetchedToken> = dict.iter().filter_map(|(service, value)| {
                Some((service.clone(), FetchedToken {
                    token: value.as_dictionary()?.get("token")?.as_string()?.to_string(),
                    expiration: if let Some(expiry) = value.as_dictionary()?.get("expiry") {
                        SystemTime::UNIX_EPOCH + Duration::from_millis(expiry.as_unsigned_integer()?)
                    } else {
                        SystemTime::now() + Duration::from_secs(value.as_dictionary()?.get("duration")?.as_unsigned_integer()?)
                    },
                }))
            }).collect();
            self.tokens = keys;
        }
        debug!("spd {:?}", decoded_spd);

        self.username = Some(decoded_spd.get("acname").expect("No account name?").as_string().unwrap().to_string());
        self.spd = Some(decoded_spd);

        if let Some(plist::Value::String(s)) = status.get("au") {
            return match s.as_str() {
                "trustedDeviceSecondaryAuth" => Ok(LoginState::NeedsDevice2FA),
                "secondaryAuth" => Ok(LoginState::NeedsSMS2FA),
                _unk => Ok(LoginState::NeedsExtraStep(_unk.to_string()))
            }
        }

        Ok(LoginState::LoggedIn)
    }

    fn create_session_key(usr: &SrpClientVerifier<Sha256>, name: &str) -> Vec<u8> {
        Hmac::<Sha256>::new_from_slice(&usr.key())
            .unwrap()
            .chain_update(name.as_bytes())
            .finalize()
            .into_bytes()
            .to_vec()
    }

    fn decrypt_cbc(usr: &SrpClientVerifier<Sha256>, data: &[u8]) -> Vec<u8> {
        let extra_data_key = Self::create_session_key(usr, "extra data key:");
        let extra_data_iv = Self::create_session_key(usr, "extra data iv:");
        let extra_data_iv = &extra_data_iv[..16];

        cbc::Decryptor::<aes::Aes256>::new_from_slices(&extra_data_key, extra_data_iv)
            .unwrap()
            .decrypt_padded_vec_mut::<Pkcs7>(&data)
            .unwrap()
    }

    pub async fn send_2fa_to_devices(&self) -> Result<LoginState, crate::Error> {
        let headers = self.build_2fa_headers(false);

        let res = self
            .client
            .get("https://gsa.apple.com/auth/verify/trusteddevice")
            .headers(headers.await?)
            .send().await?;

        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            error!("send_2fa_to_devices failed: {}", apple_error_summary(status.as_u16(), &body));
            return Err(Error::AuthSrp);
        }

        return Ok(LoginState::Needs2FAVerification);
    }

    /// Texts the code to `phone_id`, with what Apple's acceptance said about the text.
    pub async fn send_sms_2fa_to_devices(&self, phone_id: u32) -> Result<(LoginState, SmsSendReceipt), crate::Error> {
        let headers = self.build_2fa_headers(true);


        let body = VerifyBody {
            phone_number: PhoneNumber {
                id: phone_id
            },
            mode: "sms".to_string(),
            security_code: None
        };

        let res = self
            .client
            .put("https://gsa.apple.com/auth/verify/phone")
            .headers(headers.await?)
            .header("Accept", "application/json")
            .json(&body)
            .send().await?;

        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            error!("send_sms_2fa_to_devices(phone_id={}) failed: {}", phone_id, apple_error_summary(status.as_u16(), &body));
            return Err(sms_send_error(status.as_u16(), &body));
        }
        let receipt = read_send_receipt(res, RECEIPT_BODY_TIMEOUT).await;

        return Ok((LoginState::NeedsSMS2FAVerification(body), receipt));
    }

    pub async fn get_auth_extras(&self) -> Result<AuthenticationExtras, Error> {
        let headers = self.build_2fa_headers(true);

        let req = self.client
            .get("https://gsa.apple.com/auth")
            .headers(headers.await?)
            .header("Accept", "application/json")
            .send().await?;
        let status = req.status().as_u16();
        if status == 403 {
            let body = req.bytes().await?;
            warn!("Got auth response {}", apple_error_summary(status, &String::from_utf8_lossy(&body)));
            return Err(Error::FailedGetting2FAConfig);
        }
        let resp = req.bytes().await?;
        // Not the reply: it lists the account's trusted phone numbers, and a refusal other than
        // the 403 above arrives here too.
        info!("Got gsa auth extras: HTTP {}, {} bytes", status, resp.len());
        let mut new_state: AuthenticationExtras = serde_json::from_slice(&resp)?;
        if new_state.trusted_phone_numbers.is_empty() {
            return Err(Error::HardwareKeyError);
        }
        if status == 201 {
            // Apple has texted its own choice of phone. Its reply does not say which, so this is the
            // same pick as a send of our own would make, Apple's default first.
            let phone = default_phone(&new_state).expect("trusted phones checked non-empty above");
            new_state.sent_receipt = Some(SmsSendReceipt::from_reply(status, &String::from_utf8_lossy(&resp)));
            new_state.new_state = Some(LoginState::NeedsSMS2FAVerification(VerifyBody {
                phone_number: PhoneNumber {
                    id: phone.id
                },
                mode: "sms".to_string(),
                security_code: None
            }));
        }

        Ok(new_state)
    }

    pub async fn request_update_account(&self) -> Result<String, Error> {
        let mut map = HashMap::new();
        let adsid = self.spd.as_ref().unwrap()["adsid"].as_string().unwrap().to_string();
        let base_headers = self.anisette.lock().await.get_headers().await?.clone();
        map.extend(base_headers);

        map.extend([
            ("Authorization", format!("Basic {}", base64::encode(format!("{}:{}", self.username.as_ref().unwrap().trim(), self.get_pet().expect("No pet?"))))),
            ("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)".to_string()),
            ("X-Apple-ADSID", adsid.clone()),
            ("X-Apple-GS-Token", base64::encode(format!("{}:{}", adsid, self.tokens["com.apple.gs.icloud.family.auth"].token))),
            ("X-Apple-I-Current-Application", "com.apple.systempreferences.AppleIDSettings".to_string()),
            ("X-Apple-I-Current-Application-Version", "1".to_string()),
            ("X-MMe-Client-Info", self.client_info.update_account_bundle_id.clone()),
            ("X-MMe-Country", "US".to_string()),
            ("X-MMe-Language", "en,en-US".to_string()),
            ("x-apple-i-device-type", "1".to_string()),
        ].into_iter().map(|(a, b)| (a.to_string(), b)));

        let header_map = HeaderMap::from_iter(map.into_iter().map(|(a, b)| (HeaderName::from_str(&a).unwrap(), b.parse().unwrap())));

        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &Dictionary::new())?;

        let text = self.client.post("https://setup.icloud.com/setup/update_account_ui")
            .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
            .header("Accept-Encoding", "gzip, deflate, br")
            .header("Accept-Language", "en-US,en")
            .header("Content-Type", "text/plist")
            .header("Origin", "null")
            .header("Sec-Fetch-Dest", "document")
            .header("Sec-Fetch-Mode", "navigate")
            .header("Sec-Fetch-Site", "cross-site")
            .headers(header_map)
            .body(buffer)
            .send().await?
            .text().await?;

        Ok(text)
    }

    pub async fn verify_2fa(&mut self, code: String) -> Result<LoginState, Error> {
        let headers = self.build_2fa_headers(false);
        // println!("Recieved code: {}", code);
        let res = self
            .client
            .get("https://gsa.apple.com/grandslam/GsService2/validate")
            .headers(headers.await?)
            .header(
                HeaderName::from_str("security-code").unwrap(),
                // The code is whatever the user typed. A character no header can carry is a wrong
                // code, not a reason to panic.
                HeaderValue::from_str(&code).map_err(|_| Error::IncorrectCode)?,
            )
            .send().await?;

        let headers = res.headers().clone();

        let res: plist::Dictionary =
            plist::from_bytes(res.text().await?.as_bytes())?;

        Self::check_error("validate", &res).map_err(device_code_error)?;

        // this endpoint is stupid
        // in the SMS 2fa endpoint, all tokens have format ID:TOKEN:DURATION:EXP (MS SINCE EPOCH)

        // here, well, the PE token has no duration OR expiration (ID:TOKEN)
        // the HB token has format ID:TOKEN:EXP
        // and the GS tokens (I have checked, god knows there's one that has a different format to mess with me) have format ID:TOKEN:DURATION
        // conclusion

        // so what to do? Don't trust apple at all. For PET, assume 300s if no duration. For everything else, guess whether the token is epoch time or duration
        // by seeing if the number is greater than 40 years in milliseconds. No token should reasonably have a duration longer than that (besides otherwise its in secs)

        self.tokens = headers.get_all("X-Apple-GS-Token").iter().chain(headers.get_all("X-Apple-HB-Token").iter()).map(|header| {
            let decoded = String::from_utf8(base64::decode(&header.as_bytes()).expect("Not base64!")).expect("Decoded not utf8!");
            let parts = decoded.split(":").collect::<Vec<&str>>();
            let exp = parts.get(2).map(|i| i.parse().expect("Bad expiration format?")).unwrap_or(31536000);

            let time = if exp > 40 * 365 * 24 * 60 * 60 * 1000 {
                // ms since epoch
                SystemTime::UNIX_EPOCH + Duration::from_millis(exp)
            } else {
                SystemTime::now() + Duration::from_secs(exp)
            };

            (parts[0].to_string(), FetchedToken {
                token: parts[1].to_string(),
                expiration: time,
            })
        }).collect();

        if let Some(pet) = headers.get("X-Apple-PE-Token") {
            self.parse_pet_header(pet.to_str().unwrap());
            return Ok(LoginState::LoggedIn);
        }

        Ok(LoginState::NeedsLogin)
    }

    pub async fn verify_sms_2fa(&mut self, code: String, mut body: VerifyBody) -> Result<LoginState, Error> {
        let headers = self.build_2fa_headers(true).await?;
        // println!("Recieved code: {}", code);

        body.security_code = Some(VerifyCode { code });

        let res = self
            .client
            .post("https://gsa.apple.com/auth/verify/phone/securitycode")
            .headers(headers)
            .header("accept", "application/json")
            .json(&body)
            .send().await?;

        if res.status() != 200 {
            let status = res.status().as_u16();
            let body = res.text().await?;
            error!("Security code failed: {}", apple_error_summary(status, &body));
            return Err(security_code_error(&body));
        }

        self.tokens = res.headers().get_all("X-Apple-GS-Token").iter().chain(res.headers().get_all("X-Apple-HB-Token").iter()).map(|header| {
            let decoded = String::from_utf8(base64::decode(&header.as_bytes()).expect("Not base64!")).expect("Decoded not utf8!");
            let parts = decoded.split(":").collect::<Vec<&str>>();

            // default one year; this won't bite me in the back at all...
            let exp = parts.get(3).or(parts.get(2)).map(|i| i.parse().expect("Bad expiration format?")).unwrap_or(31536000);
            let time = if exp > 40 * 365 * 24 * 60 * 60 * 1000 {
                // ms since epoch
                SystemTime::UNIX_EPOCH + Duration::from_millis(exp)
            } else {
                SystemTime::now() + Duration::from_secs(exp)
            };
            
            (parts[0].to_string(), FetchedToken {
                token: parts[1].to_string(),
                expiration: time,
            })
        }).collect();

        if let Some(pet) = res.headers().get("X-Apple-PE-Token") {
            self.parse_pet_header(pet.to_str().unwrap());
            return Ok(LoginState::LoggedIn);
        }

        Ok(LoginState::NeedsLogin)
    }

    fn parse_pet_header(&mut self, data: &str) {
        let decoded = String::from_utf8(base64::decode(data).unwrap()).unwrap();
        self.tokens.insert("com.apple.gs.idms.pet".to_string(), FetchedToken { token: decoded.split(":").nth(1).unwrap().to_string(), expiration: SystemTime::now() + Duration::from_secs(decoded.split(":").nth(2).map(|a| a.parse::<u64>().expect("Bad pet format")).unwrap_or(300)) });
    }

    /// `step` names the request in the log line; the error returned is the same
    /// for every step.
    fn check_error(step: &str, res: &plist::Dictionary) -> Result<(), Error> {
        let status = match res.get("Status") {
            Some(plist::Value::Dictionary(d)) => d,
            _ => res,
        };

        if status.get("ec").unwrap().as_signed_integer().unwrap() != 0 {
            // The error keeps only ec and em. Whatever else Apple sent is the only
            // evidence of why it refused (as with -80045), so log the response
            // whole. It holds no usable secret: session tokens arrive in `spd`,
            // encrypted with the SRP session key, which is never logged.
            warn!("GSA {} failed; Apple's full response: {:?}", step, res);
            return Err(Error::AuthSrpWithMessage(
                status.get("ec").unwrap().as_signed_integer().unwrap(),
                status.get("em").unwrap().as_string().unwrap().to_owned(),
            ));
        }

        Ok(())
    }

    // pub async 

    pub async fn build_2fa_headers(&self, sms: bool) -> Result<HeaderMap, crate::Error> {
        let spd = self.spd.as_ref().unwrap();
        let dsid = spd.get("adsid").unwrap().as_string().unwrap();
        let token = spd.get("GsIdmsToken").unwrap().as_string().unwrap();

        let identity_token = base64::encode(format!("{}:{}", dsid, token));

        let valid_anisette = self.get_anisette().await?;

        let mut headers = HeaderMap::new();
        valid_anisette
            .get_extra_headers()
            .iter()
            .for_each(|(k, v)| {
                headers.append(
                    HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    HeaderValue::from_str(v).unwrap(),
                );
            });

        if !sms {
            headers.insert(
                "Content-Type",
                HeaderValue::from_str("text/x-xml-plist").unwrap(),
            );
            headers.insert("Accept", HeaderValue::from_str("text/x-xml-plist").unwrap());
        }
        // headers.insert("User-Agent", HeaderValue::from_str("Xcode").unwrap());
        headers.append(
            "X-Apple-Identity-Token",
            HeaderValue::from_str(&identity_token).unwrap(),
        );


        Ok(headers)
    }
}
