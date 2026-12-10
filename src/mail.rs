//! Reads recent messages from one sender in the owner's mailbox and takes a sign-in code or a
//! confirmation link out of them. The message itself, its subject and the code never leave this
//! module as text for the model: the broker puts the code into a page field or opens the link.

use crate::Res;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

/// How to reach a mailbox. Stored as the value of a `mailbox` item, always hidden.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Mailbox {
    /// Protocol; only `imap` exists. A provider's own API would be another value here.
    #[serde(rename = "type", default = "imap")]
    pub kind: String,
    pub host: String,
    #[serde(default = "port_993")]
    pub port: u16,
    pub user: String,
    pub password: String,
    #[serde(default = "inbox")]
    pub folder: String,
    /// Plain connections are accepted only in test mode and only to this computer.
    #[serde(default = "yes")]
    pub tls: bool,
}

fn imap() -> String {
    "imap".into()
}
fn port_993() -> u16 {
    993
}
fn inbox() -> String {
    "INBOX".into()
}
fn yes() -> bool {
    true
}

impl Mailbox {
    pub fn parse(value: &str) -> Res<Mailbox> {
        let m: Mailbox = serde_json::from_str(value)
            .map_err(|_| "the mailbox record does not parse; the owner saves it again in the Blindfold window: Records → Mailbox")?;
        m.check()?;
        Ok(m)
    }

    pub fn check(&self) -> Res<()> {
        if self.kind != "imap" {
            return Err(format!(
                "access method «{}» to a mailbox is not supported",
                self.kind
            ));
        }
        let host_ok = !self.host.is_empty()
            && self
                .host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
        if !host_ok {
            return Err(format!(
                "server address «{host}» does not fit",
                host = self.host
            ));
        }
        for (what, v) in [("name", &self.user), ("password", &self.password)] {
            if v.is_empty() || !v.chars().all(|c| (' '..='~').contains(&c)) {
                return Err(format!(
                    "the mailbox {what}: only Latin letters, digits and signs are allowed; for Gmail it is an app password"
                ));
            }
        }
        if self.folder.is_empty()
            || self
                .folder
                .chars()
                .any(|c| c.is_control() || c == '"' || c == '\\')
        {
            return Err("the mailbox folder name does not fit".into());
        }
        Ok(())
    }

    pub fn to_value(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// One message, reduced to what a code or a link can be found in.
pub struct Message {
    pub from_domain: String,
    /// When the mail server received it, seconds since the epoch.
    pub received: i64,
    subject: String,
    text: String,
    links: Vec<String>,
}

// ---------- IMAP, just enough of it ----------

trait Wire: Read + Write {}
impl<T: Read + Write> Wire for T {}

struct Imap {
    io: BufReader<Box<dyn Wire>>,
    tag: u32,
}

struct Untagged {
    line: String,
    literal: Option<Vec<u8>>,
}

const MAX_MESSAGE: usize = 1_048_576;
const MAX_LINE: usize = 65_536;

fn net(e: std::io::Error) -> String {
    format!("the mail server does not answer: {kind}", kind = e.kind())
}

impl Imap {
    fn connect(m: &Mailbox, allow_plain: bool) -> Res<Imap> {
        let local = m.host == "127.0.0.1" || m.host == "localhost";
        let plain_allowed = allow_plain && local;
        if !m.tls && !plain_allowed {
            return Err("a mailbox is read only over a secure connection".into());
        }
        let addr = format!("{}:{}", m.host, m.port);
        let sock = std::net::ToSocketAddrs::to_socket_addrs(&addr)
            .map_err(net)?
            .next()
            .ok_or("the mail server's address was not found")?;
        let tcp = TcpStream::connect_timeout(&sock, Duration::from_secs(15)).map_err(net)?;
        tcp.set_read_timeout(Some(Duration::from_secs(20))).ok();
        tcp.set_write_timeout(Some(Duration::from_secs(20))).ok();
        let wire: Box<dyn Wire> = if m.tls {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let name = rustls::pki_types::ServerName::try_from(m.host.clone())
                .map_err(|_| "the mail server's name does not fit a certificate check")?;
            let conn =
                rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
            Box::new(rustls::StreamOwned::new(conn, tcp))
        } else {
            Box::new(tcp)
        };
        let mut imap = Imap {
            io: BufReader::new(wire),
            tag: 0,
        };
        let hello = imap.line()?;
        if !hello.starts_with("* OK") {
            return Err("the mail server did not greet as IMAP".into());
        }
        Ok(imap)
    }

    fn line(&mut self) -> Res<String> {
        let mut buf = Vec::new();
        let n = (&mut self.io)
            .take(MAX_LINE as u64)
            .read_until(b'\n', &mut buf)
            .map_err(net)?;
        if n == 0 {
            return Err("the mail server closed the connection".into());
        }
        Ok(String::from_utf8_lossy(&buf).trim_end().to_string())
    }

    /// Sends one command and reads everything up to its tagged answer. `what` names the step in
    /// errors; the command text is never echoed, it may carry the password.
    fn command(&mut self, what: &str, text: &str) -> Res<Vec<Untagged>> {
        self.tag += 1;
        let tag = format!("b{}", self.tag);
        let w = self.io.get_mut();
        w.write_all(format!("{tag} {text}\r\n").as_bytes())
            .and_then(|_| w.flush())
            .map_err(net)?;
        let mut out = Vec::new();
        loop {
            let line = self.line()?;
            if let Some(rest) = line.strip_prefix(&format!("{tag} ")) {
                return if rest.starts_with("OK") {
                    Ok(out)
                } else {
                    Err(format!("the mail server refused at step «{what}»"))
                };
            }
            // A line that ends with {N} is followed by N raw bytes and then the rest of the line,
            // which may carry more items (a server is free to send the date after the body) and
            // may itself end with another {N}.
            let mut line = line;
            let mut literal: Option<Vec<u8>> = None;
            while let Some(i) = line.rfind('{').filter(|_| line.ends_with('}')) {
                let n: usize = line[i + 1..line.len() - 1]
                    .parse()
                    .map_err(|_| "the mail server's answer does not parse")?;
                if n > MAX_MESSAGE * 2 {
                    return Err("the message is too large".into());
                }
                let mut bytes = vec![0u8; n];
                self.io.read_exact(&mut bytes).map_err(net)?;
                // The largest literal is the message; a smaller one would be a quoted string.
                if literal.as_ref().is_none_or(|l| l.len() < bytes.len()) {
                    literal = Some(bytes);
                }
                let rest = self.line()?;
                line = format!("{} {rest}", &line[..i]);
            }
            out.push(Untagged { line, literal });
        }
    }
}

fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn civil(days: i64) -> (i64, usize, i64) {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as usize, d)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// `2-Dec-2026`, the form IMAP's SINCE takes.
fn imap_date(ts: i64) -> String {
    let (y, m, d) = civil(ts.div_euclid(86400));
    format!("{d}-{}-{y}", MONTHS[m - 1])
}

/// `02-Dec-2026 19:33:20 +0000`: the form a server reports a message's arrival in.
pub fn format_internaldate(ts: i64) -> String {
    let (y, m, d) = civil(ts.div_euclid(86400));
    let s = ts.rem_euclid(86400);
    format!(
        "{d:02}-{}-{y} {:02}:{:02}:{:02} +0000",
        MONTHS[m - 1],
        s / 3600,
        (s % 3600) / 60,
        s % 60
    )
}

/// `02-Dec-2026 21:01:55 +0500` to seconds since the epoch.
fn parse_internaldate(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, rest) = s.split_once(' ')?;
    let (time, zone) = rest.trim().split_once(' ')?;
    let mut dp = date.split('-');
    let d: i64 = dp.next()?.trim().parse().ok()?;
    let mon = dp.next()?;
    let m = MONTHS.iter().position(|x| x.eq_ignore_ascii_case(mon))? as i64 + 1;
    let y: i64 = dp.next()?.parse().ok()?;
    let mut tp = time.split(':');
    let (hh, mm, ss): (i64, i64, i64) = (
        tp.next()?.parse().ok()?,
        tp.next()?.parse().ok()?,
        tp.next()?.parse().ok()?,
    );
    let zone = zone.trim();
    let sign = if zone.starts_with('-') { -1 } else { 1 };
    let digits = zone.trim_start_matches(['+', '-']);
    if digits.len() != 4 {
        return None;
    }
    let off =
        sign * (digits[..2].parse::<i64>().ok()? * 3600 + digits[2..].parse::<i64>().ok()? * 60);
    Some(days_from_civil(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss - off)
}

fn between<'a>(text: &'a str, start: &str, end: char) -> Option<&'a str> {
    let i = text.find(start)? + start.len();
    let j = text[i..].find(end)?;
    Some(&text[i..i + j])
}

/// A sender fits when its domain is the named one or a subdomain of it.
pub fn sender_fits(from: &str, domain: &str) -> bool {
    domain == from || domain.ends_with(&format!(".{from}"))
}

/// Messages from `from` that the server received at or after `since`, newest first.
pub fn recent(m: &Mailbox, from: &str, since: i64, allow_plain: bool) -> Res<Vec<Message>> {
    m.check()?;
    let mut imap = Imap::connect(m, allow_plain)?;
    imap.command(
        "sign-in",
        &format!("LOGIN {} {}", quoted(&m.user), quoted(&m.password)),
    )
    .map_err(|e| {
        if e.contains("refused") {
            "the mail server did not accept the mailbox name and password".to_string()
        } else {
            e
        }
    })?;
    imap.command("folder", &format!("EXAMINE {}", quoted(&m.folder)))?;
    // SINCE compares dates without time, in the server's own zone: ask a day wider, filter below.
    let found = imap.command(
        "search",
        &format!(
            "UID SEARCH SINCE {} FROM {}",
            imap_date(since - 86400),
            quoted(from)
        ),
    )?;
    let mut uids: Vec<u64> = found
        .iter()
        .filter_map(|u| u.line.strip_prefix("* SEARCH"))
        .flat_map(|rest| rest.split_whitespace().filter_map(|x| x.parse().ok()))
        .collect();
    uids.sort_unstable();
    let mut out = Vec::new();
    for uid in uids.iter().rev().take(8) {
        let got = imap.command(
            "message",
            &format!("UID FETCH {uid} (INTERNALDATE BODY.PEEK[]<0.{MAX_MESSAGE}>)"),
        )?;
        for u in got {
            let (Some(bytes), Some(date)) = (
                u.literal.as_ref(),
                between(&u.line, "INTERNALDATE \"", '"').and_then(parse_internaldate),
            ) else {
                continue;
            };
            if date < since {
                continue;
            }
            if let Some(msg) = read_message(bytes, date)
                && sender_fits(from, &msg.from_domain)
            {
                out.push(msg);
            }
        }
    }
    let _ = imap.command("sign-out", "LOGOUT");
    out.sort_by_key(|m| -m.received);
    Ok(out)
}

/// Signs in and counts the messages in the folder: the owner's check that the mailbox item works.
pub fn probe(m: &Mailbox, allow_plain: bool) -> Res<u64> {
    m.check()?;
    let mut imap = Imap::connect(m, allow_plain)?;
    imap.command(
        "sign-in",
        &format!("LOGIN {} {}", quoted(&m.user), quoted(&m.password)),
    )
    .map_err(|_| "the mail server did not accept the mailbox name and password".to_string())?;
    let seen = imap.command("folder", &format!("EXAMINE {}", quoted(&m.folder)))?;
    let count = seen
        .iter()
        .find_map(|u| {
            u.line
                .strip_prefix("* ")
                .and_then(|r| r.strip_suffix(" EXISTS"))
                .and_then(|n| n.trim().parse().ok())
        })
        .unwrap_or(0);
    let _ = imap.command("sign-out", "LOGOUT");
    Ok(count)
}

// ---------- the message ----------

fn read_message(bytes: &[u8], received: i64) -> Option<Message> {
    let parsed = mail_parser::MessageParser::default().parse(bytes)?;
    let from_domain = parsed
        .from()
        .and_then(|a| a.first())
        .and_then(|a| a.address())
        .and_then(|a| a.rsplit_once('@'))
        .map(|(_, d)| d.trim().trim_end_matches('>').to_ascii_lowercase())?;
    let text = parsed
        .body_text(0)
        .map(|t| t.to_string())
        .unwrap_or_default();
    let html = parsed
        .body_html(0)
        .map(|t| t.to_string())
        .unwrap_or_default();
    let mut links = links_in(&html);
    for l in links_in(&text) {
        if !links.contains(&l) {
            links.push(l);
        }
    }
    Some(Message {
        from_domain,
        received,
        subject: parsed.subject().unwrap_or("").to_string(),
        text,
        links,
    })
}

fn links_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("https://") {
        let tail = &rest[i..];
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
            .unwrap_or(tail.len());
        let url = tail[..end]
            .trim_end_matches(['.', ',', ';'])
            .replace("&amp;", "&");
        if url.len() > "https://".len() && !out.contains(&url) {
            out.push(url);
        }
        rest = &tail[end.max(8)..];
    }
    out
}

const CODE_WORDS: [&str; 12] = [
    "code",
    "\u{43a}\u{43e}\u{434}",
    "verification",
    "\u{43f}\u{43e}\u{434}\u{442}\u{432}\u{435}\u{440}\u{436}\u{434}",
    "one-time",
    "otp",
    "passcode",
    "pin",
    "\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}",
    "password",
    "confirm",
    "sign in",
];

/// Digit runs of 4 to 8 that stand alone; `123-456` and `123 456` count as one code of six.
fn code_candidates(text: &str) -> Vec<(usize, String)> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].1.is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        let mut digits = String::new();
        while i < chars.len() && chars[i].1.is_ascii_digit() {
            digits.push(chars[i].1);
            i += 1;
        }
        // Two groups of three joined by one dash or space.
        if digits.len() == 3
            && i + 3 < chars.len() + 1
            && i < chars.len()
            && matches!(chars[i].1, '-' | ' ')
            && chars[i + 1..]
                .iter()
                .take(3)
                .filter(|c| c.1.is_ascii_digit())
                .count()
                == 3
            && chars.get(i + 4).is_none_or(|c| !c.1.is_ascii_digit())
        {
            digits.extend(chars[i + 1..i + 4].iter().map(|c| c.1));
            i += 4;
        }
        let before = start.checked_sub(1).map(|j| chars[j].1);
        let after = chars.get(i).map(|c| c.1);
        let glued = |c: Option<char>| {
            c.is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '/' | '=' | '@' | '#'))
        };
        let money = before.is_some_and(|c| matches!(c, '$' | '€' | '₸' | '₽' | '.' | ','))
            || (after.is_some_and(|c| matches!(c, '.' | ','))
                && chars.get(i + 1).is_some_and(|c| c.1.is_ascii_digit()));
        if (4..=8).contains(&digits.len()) && !glued(before) && !glued(after) && !money {
            out.push((chars[start].0, digits));
        }
    }
    out
}

fn score(text: &str, at: usize, code: &str, in_subject: bool) -> i32 {
    let mut s = 0;
    if code.len() == 6 {
        s += 3;
    }
    if in_subject {
        s += 1;
    }
    let start = text[..at]
        .char_indices()
        .rev()
        .nth(90)
        .map(|(i, _)| i)
        .unwrap_or(0);
    let window = text[start..at].to_lowercase();
    if CODE_WORDS.iter().any(|w| window.contains(w)) {
        s += 2;
    }
    let a = text[..at].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let b = text[a..].find('\n').map(|j| a + j).unwrap_or(text.len());
    let line = &text[a..b];
    let bare: String = line.chars().filter(|c| c.is_ascii_digit()).collect();
    if line.trim().len() <= code.len() + 2 && bare == code {
        s += 2;
    }
    if code.len() == 4 && (code.starts_with("19") || code.starts_with("20")) {
        s -= 3;
    }
    s
}

/// The sign-in code in a message, or an error that says nothing about the message.
pub fn extract_code(msg: &Message, length: Option<usize>) -> Res<String> {
    let mut best: Option<(i32, String)> = None;
    for (text, in_subject) in [(&msg.subject, true), (&msg.text, false)] {
        for (at, code) in code_candidates(text) {
            if length.is_some_and(|l| l != code.len()) {
                continue;
            }
            let s = score(text, at, &code, in_subject);
            if best.as_ref().is_none_or(|(b, _)| s > *b) {
                best = Some((s, code));
            }
        }
    }
    best.map(|(_, c)| c).ok_or_else(|| {
        format!(
            "no code was found in the fresh message from {}; if it is a message with a link, call with kind=\"link\"",
            msg.from_domain
        )
    })
}

const LINK_WORDS: [&str; 12] = [
    "verify", "confirm", "magic", "token", "activate", "login", "signin", "sign-in", "auth",
    "callback", "invite", "validate",
];

/// The confirmation link: an https address on exactly `host`, the site the owner's grant names.
pub fn extract_link(msg: &Message, host: &str, contains: Option<&str>) -> Res<String> {
    let mut fits: Vec<&String> = msg
        .links
        .iter()
        .filter(|l| {
            url::Url::parse(l)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
                .is_some_and(|h| h == host)
                && contains.is_none_or(|c| l.contains(c))
        })
        .collect();
    fits.sort_by_key(|l| {
        let lower = l.to_lowercase();
        let wordy = LINK_WORDS.iter().any(|w| lower.contains(w));
        (!wordy, std::cmp::Reverse(l.len()))
    });
    fits.first().map(|l| (*l).clone()).ok_or_else(|| {
        format!(
            "the fresh message from {} has no link to {host}",
            msg.from_domain
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(subject: &str, body: &str) -> Message {
        let raw = format!(
            "From: Service <no-reply@mail.example.com>\r\nTo: owner@example.org\r\nSubject: {subject}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
        );
        read_message(raw.as_bytes(), 1_796_240_000).unwrap()
    }

    #[test]
    fn codes_are_found_among_other_numbers() {
        let m = msg(
            "Your verification code",
            "Hi,\n\nEnter this code to continue:\n\n482913\n\nIt expires in 10 minutes. © 2026 Example Inc, 354 Oyster Point Blvd, CA 94080. Order #7712345, total $1,234.00",
        );
        assert_eq!(extract_code(&m, None).unwrap(), "482913");
        let m = msg("731-204 is your Example code", "Do not share it.");
        assert_eq!(extract_code(&m, None).unwrap(), "731204");
        let m = msg(
            "Acme",
            "\u{412}\u{430}\u{448} \u{43a}\u{43e}\u{434}: 0519. 15 min, 2026.",
        );
        assert_eq!(extract_code(&m, None).unwrap(), "0519");
        let m = msg(
            "Security",
            "Use 99310412 as your one-time passcode. Reference 4471.",
        );
        assert_eq!(extract_code(&m, Some(8)).unwrap(), "99310412");
        let m = msg("Welcome", "Thanks for joining us in 2026.");
        assert!(extract_code(&m, Some(6)).is_err());
        assert_eq!(m.from_domain, "mail.example.com");
    }

    #[test]
    fn the_error_about_a_message_says_nothing_of_its_content() {
        let m = msg("Secret subject 11", "nothing useful, token abcdef");
        let e = extract_code(&m, Some(6)).unwrap_err();
        assert!(!e.contains("Secret") && !e.contains("abcdef"), "{e}");
    }

    #[test]
    fn links_are_taken_only_from_the_named_site() {
        let raw = "From: Polar <hello@polar.sh>\r\nSubject: Sign in\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body><a href=\"https://polar.sh/help\">Help</a> <a href=\"https://polar.sh/login/magic-link/authenticate?token=tok_9f8e7d&amp;next=%2F\">Sign in</a> <a href=\"https://evil.example/login?token=x\">Sign in</a> <img src=\"https://cdn.polar.sh/logo.png\"></body></html>\r\n";
        let m = read_message(raw.as_bytes(), 1).unwrap();
        assert_eq!(
            extract_link(&m, "polar.sh", None).unwrap(),
            "https://polar.sh/login/magic-link/authenticate?token=tok_9f8e7d&next=%2F"
        );
        assert!(extract_link(&m, "stripe.com", None).is_err());
        assert!(
            extract_link(&m, "sh", None).is_err()
                && extract_link(&m, "cdn.polar.sh", Some("magic")).is_err(),
            "the host is compared whole"
        );
        assert_eq!(
            extract_link(&m, "polar.sh", Some("/help")).unwrap(),
            "https://polar.sh/help"
        );
    }

    #[test]
    fn dates_and_senders() {
        assert_eq!(
            parse_internaldate("02-Dec-2026 19:33:20 +0000"),
            Some(1_796_240_000)
        );
        assert_eq!(
            parse_internaldate(" 3-Dec-2026 00:33:20 +0500"),
            Some(1_796_240_000)
        );
        assert_eq!(imap_date(1_796_240_000), "2-Dec-2026");
        assert_eq!(
            parse_internaldate(&format_internaldate(1_796_240_000)),
            Some(1_796_240_000)
        );
        assert!(sender_fits("stripe.com", "stripe.com"));
        assert!(sender_fits("stripe.com", "e.stripe.com"));
        assert!(!sender_fits("stripe.com", "notstripe.com"));
        assert!(!sender_fits("stripe.com", "stripe.com.evil.example"));
    }

    /// Needs the network: `cargo test -- --ignored greets`. No sign-in is attempted.
    #[test]
    #[ignore]
    fn greets_a_real_server_over_tls() {
        let m = Mailbox {
            kind: "imap".into(),
            host: "imap.gmail.com".into(),
            port: 993,
            user: "nobody".into(),
            password: "nothing".into(),
            folder: "INBOX".into(),
            tls: true,
        };
        assert!(Imap::connect(&m, false).is_ok());
    }

    #[test]
    fn a_mailbox_item_is_checked() {
        let ok = Mailbox {
            kind: "imap".into(),
            host: "imap.gmail.com".into(),
            port: 993,
            user: "owner@example.org".into(),
            password: "abcd efgh ijkl mnop".into(),
            folder: "INBOX".into(),
            tls: true,
        };
        assert_eq!(Mailbox::parse(&ok.to_value()).unwrap(), ok);
        assert!(
            Mailbox::parse(
                "{\"host\":\"imap.x.org\",\"user\":\"u\",\"password\":\"p\u{e4}ssword\"}"
            )
            .is_err()
        );
        assert!(Mailbox::parse("not json").is_err());
        // Plain text goes nowhere but this computer, and only in test mode.
        let plain = Mailbox {
            tls: false,
            host: "mail.example.org".into(),
            ..ok.clone()
        };
        assert!(Imap::connect(&plain, true).is_err());
        let local = Mailbox {
            tls: false,
            host: "127.0.0.1".into(),
            port: 1,
            ..ok
        };
        assert!(
            Imap::connect(&local, false)
                .err()
                .is_some_and(|e| e.contains("secure connection"))
        );
    }
}
