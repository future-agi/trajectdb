//! Deterministic, zero-regex, high-speed PII & secret scanner/redactor for ingest pipelines.
//! Detects API keys (OpenAI/Anthropic/AWS/GitHub/Google/JWT), emails, SSNs, and Luhn-valid credit cards.

#[derive(Debug, Default, Clone)]
pub struct RedactionReport {
    pub emails: usize,
    pub api_keys: usize,
    pub ssns: usize,
    pub credit_cards: usize,
}

impl RedactionReport {
    pub fn total(&self) -> usize {
        self.emails + self.api_keys + self.ssns + self.credit_cards
    }
}

pub fn redact_pii(input: &str) -> (String, RedactionReport) {
    let mut report = RedactionReport::default();
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        // 1. Secret / API key prefixes
        if let Some(end) = match_api_key(bytes, i) {
            out.push_str("[REDACTED_API_KEY]");
            report.api_keys += 1;
            i = end;
            continue;
        }

        // 2. SSN: XXX-XX-XXXX with non-digit boundaries
        if is_ssn_at(bytes, i) {
            out.push_str("[REDACTED_SSN]");
            report.ssns += 1;
            i += 11;
            continue;
        }

        // 3. Luhn-validated credit card number (13..19 digits with optional - or space)
        if let Some(end) = match_credit_card(bytes, i) {
            out.push_str("[REDACTED_CARD]");
            report.credit_cards += 1;
            i = end;
            continue;
        }

        // 4. Email address
        if let Some(end) = match_email(bytes, i) {
            out.push_str("[REDACTED_EMAIL]");
            report.emails += 1;
            i = end;
            continue;
        }

        // Safe UTF-8 char advance
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, report)
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn match_api_key(bytes: &[u8], i: usize) -> Option<usize> {
    let rest = &bytes[i..];
    let prefixes: &[(&[u8], usize)] = &[
        (b"sk-ant-", 24),
        (b"sk-proj-", 24),
        (b"sk-", 24),
        (b"ghp_", 24),
        (b"gho_", 24),
        (b"AKIA", 20),
        (b"AIza", 30),
        (b"eyJhbGci", 32), // JWT header base64
    ];
    if i > 0 && is_token_char(bytes[i - 1]) {
        return None;
    }
    for &(prefix, min_len) in prefixes {
        if rest.starts_with(prefix) {
            let mut end = i + prefix.len();
            while end < bytes.len() && is_token_char(bytes[end]) {
                end += 1;
            }
            if end - i >= min_len {
                return Some(end);
            }
        }
    }
    None
}

fn is_ssn_at(bytes: &[u8], i: usize) -> bool {
    if i + 11 > bytes.len() {
        return false;
    }
    if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
        return false;
    }
    if i + 11 < bytes.len() && bytes[i + 11].is_ascii_alphanumeric() {
        return false;
    }
    let s = &bytes[i..i + 11];
    s[0].is_ascii_digit()
        && s[1].is_ascii_digit()
        && s[2].is_ascii_digit()
        && s[3] == b'-'
        && s[4].is_ascii_digit()
        && s[5].is_ascii_digit()
        && s[6] == b'-'
        && s[7].is_ascii_digit()
        && s[8].is_ascii_digit()
        && s[9].is_ascii_digit()
        && s[10].is_ascii_digit()
}

fn match_credit_card(bytes: &[u8], i: usize) -> Option<usize> {
    if !bytes[i].is_ascii_digit() {
        return None;
    }
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'-') {
        return None;
    }
    let mut digits = [0u8; 20];
    let mut dcount = 0usize;
    let mut j = i;
    while j < bytes.len() && dcount < 20 {
        let b = bytes[j];
        if b.is_ascii_digit() {
            digits[dcount] = b - b'0';
            dcount += 1;
            j += 1;
        } else if (b == b'-' || b == b' ') && j + 1 < bytes.len() && bytes[j + 1].is_ascii_digit() {
            j += 1;
        } else {
            break;
        }
    }
    if !(13..=19).contains(&dcount) {
        return None;
    }
    if j < bytes.len() && bytes[j].is_ascii_alphanumeric() {
        return None;
    }
    // Luhn check
    let mut sum = 0u32;
    let mut double = false;
    for k in (0..dcount).rev() {
        let mut d = digits[k] as u32;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    if sum.is_multiple_of(10) {
        Some(j)
    } else {
        None
    }
}

fn is_email_local(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn match_email(bytes: &[u8], i: usize) -> Option<usize> {
    if !bytes[i].is_ascii_alphanumeric() {
        return None;
    }
    if i > 0 && (is_email_local(bytes[i - 1]) || bytes[i - 1] == b'@') {
        return None;
    }
    let mut j = i;
    while j < bytes.len() && is_email_local(bytes[j]) && j - i < 64 {
        j += 1;
    }
    if j == i || j >= bytes.len() || bytes[j] != b'@' {
        return None;
    }
    j += 1;
    let domain_start = j;
    while j < bytes.len() && is_email_domain(bytes[j]) && j - domain_start < 128 {
        j += 1;
    }
    // Trim trailing sentence punctuation dots BEFORE checking TLD!
    while j > domain_start && bytes[j - 1] == b'.' {
        j -= 1;
    }
    let last_dot = bytes[domain_start..j]
        .iter()
        .rposition(|&b| b == b'.')
        .map(|rel| domain_start + rel)?;
    if last_dot <= domain_start || j - last_dot < 3 {
        return None;
    }
    Some(j)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pii_redaction() {
        let s = "Contact alice.smith@example.com with key sk-proj-1234567890abcdefghijklmnop and SSN 123-45-6789";
        let (clean, rep) = redact_pii(s);
        assert_eq!(rep.emails, 1);
        assert_eq!(rep.api_keys, 1);
        assert_eq!(rep.ssns, 1);
        assert!(clean.contains("[REDACTED_EMAIL]"));
        assert!(clean.contains("[REDACTED_API_KEY]"));
        assert!(clean.contains("[REDACTED_SSN]"));
        assert!(!clean.contains("alice.smith"));
        assert!(!clean.contains("sk-proj-"));
    }
}
