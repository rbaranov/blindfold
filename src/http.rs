//! HTTPS requests with `{{bf://section/name}}` placeholders in the query, headers and body.

use crate::Res;
use crate::policy::Target;
use std::io::Read;
use std::time::Duration;

pub const BODY_LIMIT: u64 = 64 * 1024;

pub struct HttpResp {
    pub status: u16,
    pub content_type: String,
    pub location: Option<String>,
    pub body: String,
    pub truncated: bool,
}

/// References named by placeholders in the text, in order, without repeats.
pub fn refs_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{bf://") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else { break };
        let r = after[..end].trim().trim_start_matches("bf://").to_string();
        if !out.contains(&r) {
            out.push(r);
        }
        rest = &after[end + 2..];
    }
    out
}

#[derive(Clone, Copy)]
pub enum Encode {
    Raw,
    Percent,
    Json,
}

pub fn substitute(text: &str, enc: Encode, value_of: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{bf://") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else { break };
        out.push_str(&rest[..start]);
        let name = after[..end].trim().trim_start_matches("bf://");
        match value_of(name) {
            Some(v) => out.push_str(&match enc {
                Encode::Raw => v,
                Encode::Percent => percent(&v),
                Encode::Json => {
                    let j = serde_json::to_string(&v).unwrap_or_default();
                    j[1..j.len().saturating_sub(1)].to_string()
                }
            }),
            None => out.push_str(&rest[start..start + 2 + end + 2]),
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

pub fn percent(v: &str) -> String {
    v.bytes()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~') {
                (c as char).to_string()
            } else {
                format!("%{c:02X}")
            }
        })
        .collect()
}

/// Where the request goes. Placeholders are allowed only after `?`, so the host and path the
/// owner approved cannot depend on a stored value. Plain http is accepted for this machine only.
pub fn target_of(method: &str, url_with_placeholders: &str) -> Res<Target> {
    let before_query = url_with_placeholders.split('?').next().unwrap_or("");
    if before_query.contains("{{") {
        return Err(
            "a placeholder in the address is allowed only in the parameters after «?»".into(),
        );
    }
    let u =
        url::Url::parse(before_query).map_err(|e| format!("the address does not parse: {e}"))?;
    let host = u
        .host_str()
        .ok_or("the address has no host")?
        .to_ascii_lowercase();
    let local = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
    match u.scheme() {
        "https" => {}
        "http" if local => {}
        _ => return Err("a secret travels only over https; http is allowed for localhost".into()),
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("a login and password in the address are not supported".into());
    }
    let host = match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host,
    };
    Ok(Target::Http {
        host,
        method: method.to_ascii_uppercase(),
        path: u.path().to_string(),
    })
}

pub fn body_encoding(headers: &[(String, String)]) -> Encode {
    let ct = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .unwrap_or_default();
    if ct.contains("json") {
        Encode::Json
    } else if ct.contains("x-www-form-urlencoded") {
        Encode::Percent
    } else {
        Encode::Raw
    }
}

/// Redirects are not followed: the value must not travel to a host the owner did not approve.
pub fn send(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
    timeout: Duration,
) -> Res<HttpResp> {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(timeout)
        .build();
    let mut req = agent.request(&method.to_ascii_uppercase(), url);
    for (k, v) in headers {
        req = req.set(k, v);
    }
    let resp = match body {
        Some(b) => req.send_string(b),
        None => req.call(),
    };
    let resp = match resp {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(ureq::Error::Transport(t)) => return Err(format!("the request failed: {}", t.kind())),
    };
    let status = resp.status();
    let content_type = resp.content_type().to_string();
    let location = resp.header("location").map(str::to_string);
    let mut buf = Vec::new();
    resp.into_reader()
        .take(BODY_LIMIT + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("the response was not read to the end: {e}"))?;
    let truncated = buf.len() as u64 > BODY_LIMIT;
    buf.truncate(BODY_LIMIT as usize);
    Ok(HttpResp {
        status,
        content_type,
        location,
        body: String::from_utf8_lossy(&buf).to_string(),
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders() {
        assert_eq!(
            refs_in("Bearer {{bf://hubspot/token}} and {{bf://a/b}} {{bf://a/b}}"),
            vec!["hubspot/token", "a/b"]
        );
        let f = |n: &str| (n == "a/b").then(|| "v \"1\"&x".to_string());
        assert_eq!(
            substitute("k={{bf://a/b}}", Encode::Percent, &f),
            "k=v%20%221%22%26x"
        );
        assert_eq!(
            substitute("{\"k\":\"{{bf://a/b}}\"}", Encode::Json, &f),
            "{\"k\":\"v \\\"1\\\"&x\"}"
        );
        assert_eq!(
            substitute("{{bf://no/such}}", Encode::Raw, &f),
            "{{bf://no/such}}"
        );
    }

    #[test]
    fn targets() {
        match target_of(
            "post",
            "https://API.hubapi.com/crm/v3/objects/quotes?x={{bf://a/b}}",
        )
        .unwrap()
        {
            Target::Http { host, method, path } => {
                assert_eq!(
                    (host.as_str(), method.as_str(), path.as_str()),
                    ("api.hubapi.com", "POST", "/crm/v3/objects/quotes")
                )
            }
            _ => panic!(),
        }
        assert!(target_of("GET", "https://{{bf://a/b}}.evil.io/").is_err());
        assert!(target_of("GET", "https://ok.io/{{bf://a/b}}").is_err());
        assert!(target_of("GET", "http://example.com/").is_err());
        assert!(target_of("GET", "http://127.0.0.1:8080/x").is_ok());
        assert!(target_of("GET", "https://user:pw@example.com/").is_err());
    }
}
