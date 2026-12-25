use std::fmt;
use std::fmt::Write as _;

use crate::error::Error;

/// Percent-encode `raw` as a single RFC 3986 URL path segment.
///
/// Every byte outside the unreserved set (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`)
/// is encoded as uppercase `%XX`, preventing `/`, `?`, `#`, or `%` in caller
/// inputs from altering path routing.
pub fn encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Validated daemon API path built from static routes and percent-encoded segments.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ApiPath(String);

impl ApiPath {
    /// Start an [`ApiPath`] from a static route prefix (e.g. `"/health"` or `"/groups"`).
    pub fn new(base: &'static str) -> Self {
        Self(base.to_string())
    }

    /// Append one percent-encoded path segment to this path.
    pub fn segment(mut self, raw: &str) -> Self {
        if !self.0.ends_with('/') {
            self.0.push('/');
        }
        self.0.push_str(&encode_path_segment(raw));
        self
    }

    /// Return the path as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Validate that the path is well-formed and contains no empty or dot segments.
    pub fn validate(&self) -> Result<(), Error> {
        let s = self.0.as_str();
        if !s.starts_with('/') {
            return Err(Error::InvalidInput(format!(
                "API path must start with '/': {s:?}"
            )));
        }
        if s.chars()
            .any(|c| matches!(c, '?' | '#') || c.is_whitespace() || c.is_control())
        {
            return Err(Error::InvalidInput(format!(
                "API path contains forbidden characters: {s:?}"
            )));
        }
        if s != "/" {
            for seg in s[1..].split('/') {
                if seg.is_empty()
                    || seg == "."
                    || seg == ".."
                    || seg.eq_ignore_ascii_case("%2e")
                    || seg.eq_ignore_ascii_case("%2e%2e")
                    || seg.eq_ignore_ascii_case(".%2e")
                    || seg.eq_ignore_ascii_case("%2e.")
                {
                    return Err(Error::InvalidInput(format!(
                        "API path contains empty or dot segment: {s:?}"
                    )));
                }
            }
        }
        Ok(())
    }
}

impl fmt::Display for ApiPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ApiPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<&'static str> for ApiPath {
    fn from(value: &'static str) -> Self {
        Self::new(value)
    }
}
