//! Time-based one-time codes (RFC 6238, SHA-1, 6 digits, 30 seconds) and generated passwords.

use crate::Res;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

/// Accepts a base32 seed or an `otpauth://` link with a `secret` parameter.
pub fn seed_from(value: &str) -> Res<Vec<u8>> {
    let v = value.trim();
    let b32 = if v.starts_with("otpauth://") {
        let u = url::Url::parse(v).map_err(|e| format!("the otpauth link does not parse: {e}"))?;
        u.query_pairs()
            .find(|(k, _)| k == "secret")
            .map(|(_, s)| s.to_string())
            .ok_or("the otpauth link has no secret parameter")?
    } else {
        v.to_string()
    };
    base32_decode(&b32)
}

pub fn totp(seed: &[u8], unix_time: i64) -> Res<String> {
    let counter = (unix_time / 30) as u64;
    let mut mac = Hmac::<Sha1>::new_from_slice(seed)
        .map_err(|_| "the one-time code key does not fit".to_string())?;
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 0x0f) as usize;
    let bin = ((h[o] as u32 & 0x7f) << 24)
        | ((h[o + 1] as u32) << 16)
        | ((h[o + 2] as u32) << 8)
        | h[o + 3] as u32;
    Ok(format!("{:06}", bin % 1_000_000))
}

fn base32_decode(s: &str) -> Res<Vec<u8>> {
    let mut bits = 0u32;
    let mut acc = 0u32;
    let mut out = Vec::new();
    for c in s.chars().filter(|c| !matches!(c, ' ' | '-' | '=')) {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return Err("the one-time code key is not in base32".into()),
        };
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if out.is_empty() {
        return Err("the one-time code key is empty".into());
    }
    Ok(out)
}

/// A password with at least one lowercase letter, uppercase letter, digit and symbol.
pub fn password(len: usize) -> Res<String> {
    const SETS: [&[u8]; 4] = [
        b"abcdefghijkmnopqrstuvwxyz",
        b"ABCDEFGHJKLMNPQRSTUVWXYZ",
        b"23456789",
        b"!@#%^*-_=+",
    ];
    let len = len.clamp(12, 128);
    let all: Vec<u8> = SETS.concat();
    loop {
        let mut raw = vec![0u8; len * 2];
        crate::random(&mut raw)?;
        // Rejection sampling keeps the choice uniform.
        let limit = 256 - (256 % all.len());
        let chars: Vec<u8> = raw
            .iter()
            .filter(|&&b| (b as usize) < limit)
            .map(|&b| all[b as usize % all.len()])
            .take(len)
            .collect();
        if chars.len() == len && SETS.iter().all(|set| chars.iter().any(|c| set.contains(c))) {
            return Ok(String::from_utf8(chars).unwrap());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238, appendix B, SHA-1, seed "12345678901234567890", last six digits.
        let seed = b"12345678901234567890";
        assert_eq!(totp(seed, 59).unwrap(), "287082");
        assert_eq!(totp(seed, 1111111109).unwrap(), "081804");
        assert_eq!(totp(seed, 2000000000).unwrap(), "279037");
    }

    #[test]
    fn seeds() {
        assert_eq!(
            seed_from("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(),
            b"12345678901234567890"
        );
        assert_eq!(
            seed_from("otpauth://totp/Dodo:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Dodo")
                .unwrap(),
            b"12345678901234567890"
        );
        assert!(seed_from("not base32 !").is_err());
    }

    #[test]
    fn passwords() {
        let p = password(24).unwrap();
        assert_eq!(p.len(), 24);
        assert_ne!(p, password(24).unwrap());
    }
}
