use crate::error::Error;
use crate::path::ApiPath;

/// Query string attached to a daemon API request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Query<'a> {
    /// No query string.
    #[default]
    None,
    /// Key-value pairs URL-encoded via `reqwest`.
    Pairs(&'a [(&'a str, &'a str)]),
    /// Pre-encoded query string appended as-is without re-encoding.
    ///
    /// Rejects CR, LF, whitespace, control characters, and `'#'` with
    /// [`Error::InvalidInput`].
    Verbatim(&'a str),
}

impl<'a> Query<'a> {
    /// Validate query inputs before sending.
    pub fn validate(&self) -> Result<(), Error> {
        if let Self::Verbatim(raw) = self {
            if raw
                .chars()
                .any(|c| matches!(c, '\r' | '\n' | '#') || c.is_whitespace() || c.is_control())
            {
                return Err(Error::InvalidInput(
                    "verbatim query cannot contain CR, LF, whitespace, control characters, or '#'"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn build_request(
        &self,
        http: &reqwest::Client,
        method: reqwest::Method,
        base_url: &str,
        path: &ApiPath,
    ) -> Result<reqwest::RequestBuilder, Error> {
        path.validate()?;
        self.validate()?;
        let base = format!("{base_url}{}", path.as_str());
        match self {
            Self::None => Ok(http.request(method, base)),
            Self::Pairs(pairs) => Ok(http.request(method, base).query(pairs)),
            Self::Verbatim(raw) => {
                let trimmed = raw.strip_prefix('?').unwrap_or(raw);
                if trimmed.is_empty() {
                    Ok(http.request(method, base))
                } else {
                    Ok(http.request(method, format!("{base}?{trimmed}")))
                }
            }
        }
    }
}
