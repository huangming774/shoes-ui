use anyhow::{anyhow, bail, Result};
use rand::RngCore;
use ring::{digest, hmac};

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const RECOVERY_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TotpVerifyOutcome {
    NotEnabled,
    ValidTotp,
    ValidRecovery { remaining: usize },
    Invalid,
}

/// Generates a 160-bit (20-byte) random secret encoded as unpadded RFC 4648 Base32 (32 chars).
pub fn generate_totp_secret() -> String {
    let mut raw = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    encode_base32(&raw)
}

pub fn encode_base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

pub fn decode_base32(input: &str) -> Result<Vec<u8>> {
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    let mut out = Vec::with_capacity(input.len() * 5 / 8);

    for ch in input.chars() {
        if ch.is_ascii_whitespace() || ch == '-' || ch == '=' {
            continue;
        }
        let val: u32 = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u8 - b'A') as u32,
            '2'..='7' => (ch as u8 - b'2' + 26) as u32,
            _ => bail!("Invalid Base32 character '{ch}' in TOTP secret"),
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        bail!("TOTP secret is empty");
    }
    Ok(out)
}

/// Computes a 6-digit RFC 4226 / RFC 6238 HOTP/TOTP value using HMAC-SHA1 for the given 30s time step.
pub fn compute_totp_at_step(secret_bytes: &[u8], step: u64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret_bytes);
    let msg = step.to_be_bytes();
    let tag = hmac::sign(&key, &msg);
    let mac = tag.as_ref();
    let offset = (mac[19] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        mac[offset] & 0x7f,
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]);
    binary % 1_000_000
}

pub fn format_totp_code(val: u32) -> String {
    format!("{:06}", val % 1_000_000)
}

/// Verifies a 6-digit TOTP code within `±1` 30-second step around `unix_secs`.
/// Enforces replay protection when `last_used_step` is provided (`matched_step > last_used_step`).
/// Returns `Ok(Some(matched_step))` on valid code, `Ok(None)` on mismatch.
pub fn verify_totp_code_with_window(
    secret_b32: &str,
    candidate_raw: &str,
    unix_secs: i64,
    last_used_step: Option<i64>,
) -> Result<Option<i64>> {
    let digits: String = candidate_raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect();
    if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let secret_bytes = decode_base32(secret_b32)?;
    let center_step = unix_secs.div_euclid(30);

    for delta in [0i64, -1, 1] {
        let step = center_step.saturating_add(delta);
        if step < 0 {
            continue;
        }
        if last_used_step.is_some_and(|used| step <= used) {
            continue;
        }
        let expected = format_totp_code(compute_totp_at_step(&secret_bytes, step as u64));
        let diff = expected
            .as_bytes()
            .iter()
            .zip(digits.as_bytes().iter())
            .fold(0u8, |acc, (&a, &b)| acc | (a ^ b));
        if diff == 0 {
            return Ok(Some(step));
        }
    }
    Ok(None)
}

pub fn build_otpauth_uri(issuer: &str, account: &str, secret_b32: &str) -> String {
    use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
    let iss = utf8_percent_encode(issuer.trim(), NON_ALPHANUMERIC).to_string();
    let acc = utf8_percent_encode(account.trim(), NON_ALPHANUMERIC).to_string();
    let sec: String = secret_b32
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    format!(
        "otpauth://totp/{iss}:{acc}?secret={sec}&issuer={iss}&algorithm=SHA1&digits=6&period=30"
    )
}

/// Generates 8 single-use recovery codes (`XXXX-XXXX`) and their salted SHA-256 hex hashes.
pub fn generate_recovery_codes() -> (Vec<String>, Vec<String>) {
    let mut plain = Vec::with_capacity(8);
    let mut hashes = Vec::with_capacity(8);
    let mut rng_buf = [0u8; 8];
    for _ in 0..8 {
        rand::rngs::OsRng.fill_bytes(&mut rng_buf);
        let mut chars = [0u8; 8];
        for (i, &b) in rng_buf.iter().enumerate() {
            chars[i] = RECOVERY_ALPHABET[(b & 0x1f) as usize];
        }
        let p1 = std::str::from_utf8(&chars[0..4]).unwrap_or("AAAA");
        let p2 = std::str::from_utf8(&chars[4..8]).unwrap_or("BBBB");
        let display = format!("{p1}-{p2}");
        let norm = format!("{p1}{p2}");
        hashes.push(hash_recovery_code(&norm));
        plain.push(display);
    }
    (plain, hashes)
}

pub fn normalize_recovery_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub fn hash_recovery_code(normalized: &str) -> String {
    let payload = format!("shoes-panel-2fa-recovery-v1:{normalized}");
    hex::encode(digest::digest(&digest::SHA256, payload.as_bytes()).as_ref())
}

/// Checks `candidate` against `stored_hashes` in constant time across all entries.
/// If matched, returns `Some(remaining_hashes)` with the consumed code removed.
pub fn consume_recovery_code(candidate: &str, stored_hashes: &[String]) -> Option<Vec<String>> {
    let norm = normalize_recovery_code(candidate);
    if norm.len() != 8 || !norm.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let cand_hash = hash_recovery_code(&norm);
    let mut matched_idx: Option<usize> = None;

    for (idx, stored) in stored_hashes.iter().enumerate() {
        if stored.len() != cand_hash.len() {
            continue;
        }
        let diff = stored
            .as_bytes()
            .iter()
            .zip(cand_hash.as_bytes().iter())
            .fold(0u8, |acc, (&a, &b)| acc | (a ^ b));
        if diff == 0 {
            matched_idx = Some(idx);
        }
    }

    let idx = matched_idx?;
    let mut remaining = Vec::with_capacity(stored_hashes.len().saturating_sub(1));
    for (i, h) in stored_hashes.iter().enumerate() {
        if i != idx {
            remaining.push(h.clone());
        }
    }
    Some(remaining)
}

pub fn validate_totp_secret_nonempty(secret: &str) -> Result<()> {
    let bytes = decode_base32(secret)?;
    if bytes.len() < 10 {
        return Err(anyhow!("TOTP secret is too short"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_test_vector_and_replay_guard() -> Result<()> {
        // RFC 6238 Appendix B SHA1 test secret: ASCII "12345678901234567890"
        let rfc_secret_b32 = encode_base32(b"12345678901234567890");
        assert_eq!(rfc_secret_b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(decode_base32(&rfc_secret_b32)?, b"12345678901234567890");

        // At t = 59s (step = 1), RFC 6238 SHA1 8-digit is 94287082 -> 6-digit mod 10^6 is 287082
        let code_59 = format_totp_code(compute_totp_at_step(b"12345678901234567890", 1));
        assert_eq!(code_59, "287082");

        // Window verification (+1/-1 step tolerance) + replay guard
        let matched = verify_totp_code_with_window(&rfc_secret_b32, "287 082", 60, None)?;
        assert_eq!(matched, Some(1));
        // Replaying the same or older step is rejected
        let replay = verify_totp_code_with_window(&rfc_secret_b32, "287082", 60, Some(1))?;
        assert_eq!(replay, None);

        // Recovery codes generate 8 unique entries and consume cleanly once
        let (plain, hashes) = generate_recovery_codes();
        assert_eq!(plain.len(), 8);
        assert_eq!(hashes.len(), 8);
        let after_first = consume_recovery_code(&plain[3].to_lowercase(), &hashes)
            .expect("first recovery use must succeed");
        assert_eq!(after_first.len(), 7);
        assert!(consume_recovery_code(&plain[3], &after_first).is_none());
        Ok(())
    }
}
