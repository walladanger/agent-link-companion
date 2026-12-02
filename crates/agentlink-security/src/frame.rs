//! JSON text frame parser.
//!
//! One message per frame. Binary frames are ignored. Errors never echo the
//! payload, so an auth token in a broken frame cannot land in a log via `Display`.

use crate::protocol_shim::HubFrame;
use crate::secret_string::SecretString;
use serde_json::Value;

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_NODES: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("frame is empty")]
    Empty,
    #[error("frame is larger than the limit")]
    TooLarge,
    #[error("frame is not utf-8 text")]
    NotUtf8,
    #[error("frame is not one json object")]
    InvalidJson,
    #[error("frame json is too deep")]
    TooDeep,
    #[error("frame has too many json values")]
    TooWide,
    #[error("frame type is missing or unknown")]
    UnknownType,
    #[error("frame is missing a required field")]
    MissingField,
    #[error("frame field has the wrong shape")]
    BadField,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ParsedFrame {
    IgnoredBinary,
    Frame(HubFrame),
}

pub fn parse_frame(bytes: &[u8], binary: bool) -> Result<ParsedFrame, FrameError> {
    if binary {
        return Ok(ParsedFrame::IgnoredBinary);
    }
    if bytes.is_empty() {
        return Err(FrameError::Empty);
    }
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| FrameError::NotUtf8)?;
    if text.trim().is_empty() {
        return Err(FrameError::Empty);
    }
    let value: Value = serde_json::from_str(text).map_err(|_| FrameError::InvalidJson)?;
    check_shape(&value, 0)?;
    let object = value.as_object().ok_or(FrameError::InvalidJson)?;
    let kind = object
        .get("t")
        .and_then(|v| v.as_str())
        .ok_or(FrameError::UnknownType)?;
    let frame = match kind {
        "acp" => HubFrame::Acp {
            seq: optional_seq(object.get("seq"))?,
            msg: object.get("msg").cloned().ok_or(FrameError::MissingField)?,
        },
        "state" => HubFrame::State {
            seq: required_seq(object.get("seq"))?,
            state: bounded_state(
                object
                    .get("state")
                    .and_then(|v| v.as_str())
                    .ok_or(FrameError::MissingField)?,
            )?,
        },
        "pty" => HubFrame::Pty {
            seq: required_seq(object.get("seq"))?,
            data: {
                let data = object
                    .get("data")
                    .and_then(|v| v.as_str())
                    .ok_or(FrameError::MissingField)?;
                if !data.is_empty() && !data.bytes().all(base64_byte) {
                    return Err(FrameError::BadField);
                }
                data.to_string()
            },
        },
        "exit" => HubFrame::Exit {
            seq: required_seq(object.get("seq"))?,
            code: object
                .get("code")
                .and_then(|v| v.as_i64())
                .and_then(|n| i32::try_from(n).ok())
                .ok_or(FrameError::MissingField)?,
        },
        "ack" => HubFrame::Ack {
            seq: required_seq(object.get("seq"))?,
        },
        "auth" => {
            let token = object
                .get("token")
                .and_then(|v| v.as_str())
                .ok_or(FrameError::MissingField)?;
            if token.is_empty()
                || token.len() > 512
                || token.bytes().any(|b| b.is_ascii_whitespace())
            {
                return Err(FrameError::BadField);
            }
            HubFrame::Auth {
                token: SecretString::new(token.to_string()),
            }
        }
        "ping" => HubFrame::Ping,
        _ => return Err(FrameError::UnknownType),
    };
    Ok(ParsedFrame::Frame(frame))
}

fn check_shape(value: &Value, depth: usize) -> Result<(), FrameError> {
    if depth > MAX_DEPTH {
        return Err(FrameError::TooDeep);
    }
    match value {
        Value::Array(items) => {
            if items.len() > MAX_NODES {
                return Err(FrameError::TooWide);
            }
            for item in items {
                check_shape(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            if map.len() > MAX_NODES {
                return Err(FrameError::TooWide);
            }
            for item in map.values() {
                check_shape(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn optional_seq(value: Option<&Value>) -> Result<Option<u64>, FrameError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(other) => required_seq(Some(other)).map(Some),
    }
}

fn required_seq(value: Option<&Value>) -> Result<u64, FrameError> {
    let number = value
        .and_then(|v| v.as_u64())
        .ok_or(FrameError::MissingField)?;
    Ok(number)
}

fn bounded_state(state: &str) -> Result<String, FrameError> {
    if state.is_empty()
        || state.len() > 64
        || !state
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(FrameError::BadField);
    }
    Ok(state.to_string())
}

fn base64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'=')
}

/// Entry point used by the fuzz tests and the cargo-fuzz target.
/// Returns true when the parser panicked, which is always a failure.
pub fn frame_parser_panics(bytes: &[u8], binary: bool) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = parse_frame(bytes, binary);
    }))
    .is_err()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_spec_frames() {
        let cases = [
            (
                r#"{"t":"acp","seq":1042,"msg":{"jsonrpc":"2.0","method":"session/update","params":{}}}"#,
                true,
            ),
            (
                r#"{"t":"state","seq":1043,"state":"awaiting_permission"}"#,
                true,
            ),
            (r#"{"t":"pty","seq":1044,"data":"aGVsbG8="}"#, true),
            (r#"{"t":"exit","seq":1045,"code":0}"#, true),
            (r#"{"t":"ack","seq":1045}"#, true),
            (r#"{"t":"ping"}"#, true),
            (
                r#"{"t":"acp","msg":{"jsonrpc":"2.0","id":7,"method":"session/prompt","params":{}}}"#,
                true,
            ),
        ];
        for (json, _) in cases {
            let parsed = parse_frame(json.as_bytes(), false).unwrap();
            assert!(matches!(parsed, ParsedFrame::Frame(_)), "{json}");
        }
    }

    #[test]
    fn binary_frames_are_ignored() {
        let parsed = parse_frame(&[0, 1, 2, 255], true).unwrap();
        assert_eq!(parsed, ParsedFrame::IgnoredBinary);
    }

    #[test]
    fn auth_errors_and_debug_hide_the_token() {
        let token = "alk_test_SECRET123";
        let json = format!(r#"{{"t":"auth","token":"{token}"}}"#);
        let parsed = parse_frame(json.as_bytes(), false).unwrap();
        let ParsedFrame::Frame(frame) = parsed else {
            panic!("expected a frame");
        };
        let rendered = format!("{frame:?}");
        assert!(!rendered.contains("SECRET123"));
        assert!(rendered.contains("[redacted]"));
        let broken = format!(r#"{{"t":"auth","token":"{token}""#);
        let err = parse_frame(broken.as_bytes(), false).unwrap_err();
        assert!(!err.to_string().contains("SECRET123"));
        assert!(!format!("{err:?}").contains("SECRET123"));
    }

    #[test]
    fn rejects_limits_and_unknown_types() {
        assert_eq!(parse_frame(b"", false).unwrap_err(), FrameError::Empty);
        assert_eq!(
            parse_frame(&vec![b'a'; MAX_FRAME_BYTES + 1], false).unwrap_err(),
            FrameError::TooLarge
        );
        assert_eq!(
            parse_frame(br#"{"t":"nope"}"#, false).unwrap_err(),
            FrameError::UnknownType
        );
        assert_eq!(
            parse_frame(br#"{"t":"ping"} trailing"#, false).unwrap_err(),
            FrameError::InvalidJson
        );
        assert_eq!(
            parse_frame(&[0xff, 0xfe], false).unwrap_err(),
            FrameError::NotUtf8
        );
        assert_eq!(
            parse_frame(br#"{"t":"state","seq":1,"state":"Not A State"}"#, false).unwrap_err(),
            FrameError::BadField
        );
    }

    #[test]
    fn random_bytes_do_not_panic() {
        let mut state = 0x1234_5678_9abc_def0u64;
        for n in 0..1500 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let len = (state % 240) as usize;
            let mut buf = vec![0u8; len];
            for byte in &mut buf {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = (state >> 33) as u8;
            }
            assert!(
                !frame_parser_panics(&buf, n % 17 == 0),
                "parser panicked on random input"
            );
        }
        let nested = format!("{}{}", "[".repeat(80), "]".repeat(80));
        assert!(!frame_parser_panics(nested.as_bytes(), false));
    }
}
