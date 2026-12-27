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

#[derive(Clone, Copy, PartialEq, Eq)]
enum CardRedactionMode {
    /// Match both ungrouped 13-19 digit Luhn runs and separator-grouped card numbers.
    All,
    /// Match only separator-grouped Luhn-valid card numbers with at least three digit groups
    /// (`separator_count >= 2`) and every non-final digit group of 3..=6 digits (such as
    /// `4111-1111-1111-1111`, `3782-822463-10005`, or `6011-0009-9013-9424`), preserving
    /// single-token ungrouped numeric IDs, two-part `<timestamp>-<seq>` / `<YYYYMMDD>-<seq>` IDs,
    /// and date-prefixed IDs (`2026-12-22-...`).
    GroupedOnly,
}

pub fn redact_pii(input: &str) -> (String, RedactionReport) {
    redact(input, false, CardRedactionMode::All)
}

/// Share complete-address boundaries with span redaction. In SQL previews,
/// also mask a mailbox when the domain is a partial LIKE pattern or uses
/// escaped separators.
pub(crate) fn redact_sql_preview(input: &str) -> String {
    redact(input, true, CardRedactionMode::All).0
}

fn redact(
    input: &str,
    sql_preview: bool,
    card_mode: CardRedactionMode,
) -> (String, RedactionReport) {
    let mut report = RedactionReport::default();
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let json_escape_boundaries = !crate::cluster::apply_level::legacy_chat_input_active();
    // Scan forward to each @ only once so repeated underscores in large SQL or
    // span payloads do not repeatedly rescan the local part.
    let mut next_at = 0usize;

    while i < len {
        // 1. Secret / API key prefixes
        if let Some(end) = match_api_key(bytes, i, json_escape_boundaries) {
            out.push_str("[REDACTED_API_KEY]");
            report.api_keys += 1;
            i = end;
            continue;
        }

        // 2. SSN: XXX-XX-XXXX with non-digit boundaries
        if is_ssn_at(bytes, i, json_escape_boundaries) {
            out.push_str("[REDACTED_SSN]");
            report.ssns += 1;
            i += 11;
            continue;
        }

        // 3. Luhn-validated credit card number (13..19 digits with optional - or space)
        if let Some(end) = match_credit_card(bytes, i, card_mode, json_escape_boundaries) {
            out.push_str("[REDACTED_CARD]");
            report.credit_cards += 1;
            i = end;
            continue;
        }

        // 4. Email address
        if i >= next_at {
            next_at = bytes[i + 1..]
                .iter()
                .position(|&b| b == b'@')
                .map_or(len, |offset| i + 1 + offset);
        }
        if next_at < len
            && (json_escape_boundaries || next_at - i <= 64)
            && let Some(end) =
                match_email(bytes, i, next_at, sql_preview, json_escape_boundaries)
        {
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

fn redact_string(text: &mut String) -> u64 {
    if text.is_empty() {
        return 0;
    }
    let (clean, report) = redact_pii(text);
    let count = report.total() as u64;
    if count > 0 {
        *text = clean;
    }
    count
}

/// Redact emails, API keys, and SSNs from structural identifier columns without
/// collapsing single-token ungrouped 13-19 digit Luhn-valid numeric IDs (snowflakes,
/// nanosecond IDs, prefixed call/session IDs) or date-prefixed IDs to `[REDACTED_CARD]`.
/// A value containing whitespace is treated as free text and receives full card detection;
/// a single-token value still redacts separator-grouped card numbers such as
/// `4111-1111-1111-1111` or `3782-822463-10005`.
fn redact_identifier_string(text: &mut String) -> u64 {
    if text.is_empty() {
        return 0;
    }
    let card_mode = if text.chars().any(char::is_whitespace) {
        CardRedactionMode::All
    } else {
        CardRedactionMode::GroupedOnly
    };
    let (clean, report) = redact(text, false, card_mode);
    let count = report.total() as u64;
    if count > 0 {
        *text = clean;
    }
    count
}

fn is_structural_id_attr(key: &str) -> bool {
    if crate::model::span::OTLP_USER_ID_KEYS.contains(&key) {
        return true;
    }
    matches!(
        key,
        "user_id"
            | "traceloop.association.properties.user_id"
            | "session.id"
            | "session_id"
            | "fi.session.id"
            | "langfuse.session.id"
            | "mcp.session.id"
            | "mcp.session_id"
            | "gen_ai.conversation.id"
            | "conversation_id"
            | "voice.conversation_id"
            | "voice.session_id"
            | "livekit.room.sid"
            | "livekit.room.name"
            | "rtc.room_id"
            | "call.id"
            | "botx.session_id"
            | "traceloop.association.properties.session_id"
            | "generation_id"
            | "trajectdb.generation_id"
            | "rl.generation_id"
            | "botx.policy.version"
            | "robot.policy.version"
            | "policy.generation_id"
            | "rollout_group_id"
            | "trajectdb.rollout_group_id"
            | "rl.group_id"
            | "botx.episode_id"
            | "lerobot.episode_id"
            | "robot.episode_id"
            | "eval.task_id"
            | "embodiment_id"
            | "trajectdb.embodiment_id"
            | "botx.embodiment_id"
            | "botx.robot_id"
            | "robot.embodiment_id"
            | "robot.id"
            | "robot.serial"
            | "lerobot.robot_type"
            | "device.id"
            | "device.serial"
            | "experiment_id"
            | "trajectdb.experiment_id"
            | "eval.experiment_id"
            | "dataset_item_id"
            | "trajectdb.dataset_item_id"
            | "eval.dataset_item_id"
            | "gen_ai.agent.name"
            | "agent.name"
            | "voice.agent.name"
            | "botx.agent_name"
            | "robot.agent_name"
            | "service.name"
            | "agent_name"
            | "gen_ai.agent.version"
            | "voice.agent.version"
            | "botx.firmware.version"
            | "service.version"
            | "agent_version"
            | "gen_ai.request.model"
            | "gen_ai.response.model"
            | "llm.model_name"
            | "voice.model"
            | "voice.asr.model"
            | "voice.tts.model"
            | "botx.policy.model"
            | "robot.policy.model"
            | "model"
            | "gen_ai.system"
            | "gen_ai.provider.name"
            | "llm.provider"
            | "voice.provider"
            | "voice.asr.provider"
            | "voice.tts.provider"
            | "botx.vendor"
            | "provider"
    )
}

/// Recursively redact string values without changing keys or non-string types.
pub fn redact_json_value_pii(v: &mut crate::codec::json::JsonValue) -> u64 {
    use crate::codec::json::JsonValue;
    match v {
        JsonValue::String(s) => redact_string(s),
        JsonValue::Array(arr) => arr.iter_mut().map(redact_json_value_pii).sum(),
        JsonValue::Object(map) => map.values_mut().map(redact_json_value_pii).sum(),
        JsonValue::Null
        | JsonValue::Bool(_)
        | JsonValue::Int(_)
        | JsonValue::UInt(_)
        | JsonValue::Float(_) => 0,
    }
}

// Redact each source field before concatenating. Adjacent emails from two
// parts otherwise look like one long address followed by a domain suffix.
// Keep explicit content independent from unrelated parts.
fn redact_parts(message: &mut crate::model::span::ChatMessage) -> u64 {
    use crate::codec::json::JsonValue;
    let Some(parts) = &mut message.parts else { return 0 };
    let project = |parts: &[JsonValue]| {
        let mut text = String::new();
        for part in parts {
            let field = match part.get("type").and_then(JsonValue::as_str) {
                Some("text") => part.get("content").filter(|v| v.as_str().is_some()),
                Some("tool_call_response") => part.get("response").or_else(|| part.get("content")),
                _ => None,
            };
            match field {
                Some(JsonValue::Null) | None => {}
                Some(JsonValue::String(s)) => text.push_str(s),
                Some(v) => text.push_str(&v.to_canonical_string()),
            }
        }
        text
    };
    let from_parts = project(parts) == message.content;
    let count = std::sync::Arc::make_mut(parts)
        .iter_mut()
        .map(|part| {
            if let JsonValue::Object(map) = part
                && matches!(
                    map.get("type").and_then(JsonValue::as_str),
                    Some("tool_call" | "tool_call_response")
                )
            {
                let mut part_total = 0u64;
                for (k, v) in map.iter_mut() {
                    if k == "id"
                        && let JsonValue::String(s) = v
                    {
                        part_total += redact_identifier_string(s);
                    } else {
                        part_total += redact_json_value_pii(v);
                    }
                }
                part_total
            } else {
                redact_json_value_pii(part)
            }
        })
        .sum();
    if from_parts && count > 0 {
        message.content = project(parts);
    }
    count
}

/// Applied before ordinary and deduplicating span writes. OTLP and native
/// decoders can keep both a promoted field and the source attribute, so
/// filter both representations independently. Keep structural trace/span
/// identifiers, server routing metadata, and numeric structural IDs intact.
pub fn redact_span_pii(sp: &mut crate::model::span::Span) -> u64 {
    let mut total = 0;
    // Structural ID/metadata columns: still redact emails, API keys, SSNs, and
    // separator-grouped card numbers, while keeping single-token ungrouped numeric
    // snowflake/nanosecond IDs and date-prefixed IDs intact. A value containing
    // whitespace is treated as free text and receives full card detection.
    for id_field in [
        &mut sp.user_id,
        &mut sp.session_id,
        &mut sp.conversation_id,
        &mut sp.agent_name,
        &mut sp.agent_version,
        &mut sp.generation_id,
        &mut sp.rollout_group_id,
        &mut sp.embodiment_id,
        &mut sp.model,
        &mut sp.provider,
        &mut sp.experiment_id,
        &mut sp.dataset_item_id,
    ] {
        total += redact_identifier_string(id_field);
    }

    for field in [
        &mut sp.name,
        &mut sp.operation_name,
        &mut sp.status_message,
        &mut sp.finish_reason,
        &mut sp.tool_name,
        &mut sp.mcp_method,
        &mut sp.mcp_resource_uri,
        &mut sp.output_text,
        &mut sp.tool_args,
        &mut sp.tool_result,
    ] {
        total += redact_string(field);
    }

    for message in &mut sp.input_messages {
        total += redact_string(&mut message.role);
        total += redact_parts(message);
        total += redact_string(&mut message.content);
        if let Some(name) = &mut message.name {
            total += redact_string(name);
        }
        if let Some(tool_call_id) = &mut message.tool_call_id {
            total += redact_identifier_string(tool_call_id);
        }
        for call in &mut message.tool_calls {
            total += redact_identifier_string(&mut call.id);
            total += redact_string(&mut call.name);
            total += redact_string(&mut call.arguments);
        }
    }

    for tag in &mut sp.tags {
        total += redact_string(tag);
    }
    for (k, v) in &mut sp.attributes {
        if crate::model::ids::is_internal_raw_id_attr(k)
            || k == crate::model::ids::ATTR_RLS_TENANT_SCOPE
        {
            continue;
        }
        // Preserve pure ASCII-digit LWW version strings (e.g. 19-digit unix nanos that
        // happen to pass Luhn) so version ordering never collapses to 0, while still
        // redacting any non-digit PII smuggled into `_version` / `_peerdb_version`.
        if (k == "_version" || k == "_peerdb_version")
            && let crate::codec::json::JsonValue::String(s) = v
            && !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
        {
            continue;
        }
        if is_structural_id_attr(k)
            && let crate::codec::json::JsonValue::String(s) = v
        {
            total += redact_identifier_string(s);
            continue;
        }
        total += redact_json_value_pii(v);
    }
    for event in &mut sp.events {
        total += redact_string(&mut event.name);
        total += event
            .attributes
            .values_mut()
            .map(redact_json_value_pii)
            .sum::<u64>();
    }
    total
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// Returns `true` when `bytes[idx]` is the final byte of a JSON control escape (`\n`, `\r`,
/// `\t`, `\b`, `\f`) or a `\uXXXX` Unicode escape directly preceded by `\`. Matches both
/// single-encoded JSON (`\n`, `\u201c`) and JSON-in-JSON (`\\n`, `\\u201c`) so serialized
/// JSON strings preserve valid escapes and recognize token boundaries.
#[inline]
fn is_json_escape_boundary(bytes: &[u8], idx: usize) -> bool {
    (idx > 0
        && bytes[idx - 1] == b'\\'
        && matches!(bytes[idx], b'n' | b'r' | b't' | b'b' | b'f'))
        || (idx >= 5
            && bytes[idx - 5] == b'\\'
            && bytes[idx - 4] == b'u'
            && bytes[idx - 3..=idx].iter().all(u8::is_ascii_hexdigit))
}

/// Returns `true` when `bytes[idx]` is the escape letter of a JSON control escape (`\n`, `\r`,
/// `\t`, `\b`, `\f`) or any byte of the `uXXXX` body of a `\uXXXX` Unicode escape, so email
/// matching never starts inside an escape sequence and corrupts serialized JSON.
#[inline]
fn is_inside_json_escape(bytes: &[u8], idx: usize) -> bool {
    if idx > 0
        && bytes[idx - 1] == b'\\'
        && matches!(bytes[idx], b'n' | b'r' | b't' | b'b' | b'f')
    {
        return true;
    }
    for offset in 0..=4 {
        if idx > offset {
            let u_pos = idx - offset;
            if u_pos + 4 < bytes.len()
                && bytes[u_pos - 1] == b'\\'
                && bytes[u_pos] == b'u'
                && bytes[u_pos + 1..=u_pos + 4].iter().all(u8::is_ascii_hexdigit)
            {
                return true;
            }
        }
    }
    false
}

fn match_api_key(bytes: &[u8], i: usize, json_escape_boundaries: bool) -> Option<usize> {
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
    if i > 0
        && is_token_char(bytes[i - 1])
        && bytes[i - 1] != b'_'
        && !(json_escape_boundaries && is_json_escape_boundary(bytes, i - 1))
    {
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

fn is_ssn_at(bytes: &[u8], i: usize, json_escape_boundaries: bool) -> bool {
    if i + 11 > bytes.len() {
        return false;
    }
    if i > 0
        && bytes[i - 1].is_ascii_alphanumeric()
        && !(json_escape_boundaries && is_json_escape_boundary(bytes, i - 1))
    {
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

fn match_credit_card(
    bytes: &[u8],
    i: usize,
    card_mode: CardRedactionMode,
    json_escape_boundaries: bool,
) -> Option<usize> {
    if !bytes[i].is_ascii_digit() {
        return None;
    }
    if i > 0
        && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'-')
        && !(json_escape_boundaries && is_json_escape_boundary(bytes, i - 1))
    {
        return None;
    }
    let mut digits = [0u8; 20];
    let mut dcount = 0usize;
    let mut j = i;
    let mut separator_count = 0usize;
    let mut group_len = 0usize;
    let mut non_final_groups_valid = true;
    while j < bytes.len() && dcount < 20 {
        let b = bytes[j];
        if b.is_ascii_digit() {
            digits[dcount] = b - b'0';
            dcount += 1;
            group_len += 1;
            j += 1;
        } else if (b == b'-' || b == b' ') && j + 1 < bytes.len() && bytes[j + 1].is_ascii_digit() {
            separator_count += 1;
            if !(3..=6).contains(&group_len) {
                non_final_groups_valid = false;
            }
            group_len = 0;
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
    if card_mode == CardRedactionMode::GroupedOnly
        && (separator_count < 2 || !non_final_groups_valid)
    {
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

/// Decode one `\uXXXX` code unit behind one or more backslashes.
fn decode_u_unit(bytes: &[u8], start: usize) -> Option<(u16, usize)> {
    let u = start + bytes[start..].iter().take_while(|&&b| b == b'\\').count();
    if u == start || bytes.get(u) != Some(&b'u') {
        return None;
    }
    let hex = bytes
        .get(u + 1..u + 5)
        .filter(|h| h.iter().all(u8::is_ascii_hexdigit))?;
    Some((
        u16::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?,
        u + 5,
    ))
}

/// Decode one `\uXXXX` escape, or two that form a surrogate pair, each behind one or more backslashes.
fn decode_u_escape(bytes: &[u8], start: usize) -> Option<(char, usize)> {
    let (first, end) = decode_u_unit(bytes, start)?;
    if let Some(ch) = char::from_u32(u32::from(first)) {
        return Some((ch, end));
    }
    let (second, end) = decode_u_unit(bytes, end)?;
    Some((char::decode_utf16([first, second]).next()?.ok()?, end))
}

/// Invisible format, replacement, or lone-surrogate `\uXXXX` code units accepted only when
/// continuing an email local part directly before `@`.
fn is_email_trailing_at_escape_code(code: u16) -> bool {
    matches!(
        code,
        0x00AD | 0x200B..=0x200D | 0x2060 | 0xFEFF | 0xFFFD | 0xD800..=0xDFFF
    )
}

/// Marks inside a name that `char::is_alphanumeric` leaves out.
fn is_name_mark(ch: char) -> bool {
    let c = u32::from(ch);
    matches!(
        c,
        0x0300..=0x036F
            | 0x0DCA
            | 0x0E47..=0x0E4E
            | 0x0EBA
            | 0x0EC8..=0x0ECE
            | 0x1037
            | 0x1039
            | 0x103A
            | 0x17C9..=0x17D3
            | 0x17DD
            | 0x3099
            | 0x309A
            | 0xE0100..=0xE01EF
    ) || ((0x0900..=0x0D7F).contains(&c) && matches!(c & 0x7F, 0x3C | 0x4D)) // Indic nukta, virama
}

/// Blocks of scripts written without spaces between words.
fn is_unspaced_script(ch: char) -> bool {
    matches!(
        u32::from(ch),
        0x0E00..=0x0EFF
            | 0x1000..=0x109F
            | 0x1100..=0x11FF
            | 0x1780..=0x17FF
            | 0x3000..=0x9FFF
            | 0xA960..=0xA97F
            | 0xAC00..=0xD7FF
            | 0xF900..=0xFAFF
            | 0xFF00..=0xFFEF
            | 0x20000..=0x3FFFF
    )
}

fn match_email_local_unicode_escape(
    bytes: &[u8],
    start: usize,
    ascii_name: bool,
) -> Option<usize> {
    let (ch, end) = decode_u_escape(bytes, start)?;
    let local = ch.is_alphanumeric() || matches!(ch, '+' | '-' | '_' | '.') || is_name_mark(ch);
    (local && !(ascii_name && is_unspaced_script(ch))).then_some(end)
}

fn is_email_domain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

// Accept an escaped separator in a LIKE/regular-expression preview,
// including a backslash escaped again by the SQL string literal.
fn escaped_separator(bytes: &[u8], start: usize, allowed: &[u8]) -> Option<usize> {
    if bytes.get(start) != Some(&b'\\') {
        return None;
    }
    let separator = if bytes.get(start + 1) == Some(&b'\\') {
        start + 2
    } else {
        start + 1
    };
    bytes
        .get(separator)
        .filter(|c| allowed.contains(c))
        .map(|_| separator + 1)
}

fn match_email(
    bytes: &[u8],
    i: usize,
    at: usize,
    sql_preview: bool,
    json_escape_boundaries: bool,
) -> Option<usize> {
    let ascii_name =
        bytes[at - 1].is_ascii_alphanumeric() && !is_json_escape_boundary(bytes, at - 1);
    let starts_with_escaped_local = json_escape_boundaries
        && bytes[i] == b'\\'
        && (i == 0 || bytes[i - 1] != b'\\')
        && match_email_local_unicode_escape(bytes, i, ascii_name).is_some();
    if !starts_with_escaped_local
        && (!bytes[i].is_ascii_alphanumeric()
            || (i > 0
                && bytes[i - 1].is_ascii_alphanumeric()
                && !(json_escape_boundaries && is_json_escape_boundary(bytes, i - 1)))
            || (json_escape_boundaries && is_inside_json_escape(bytes, i)))
    {
        return None;
    }
    // Scan from the earliest viable start. Punctuation inside a complete
    // address still participates, while Markdown or LIKE delimiters stay out.
    // Count the 64-character local-part window in characters so escaped Unicode
    // letters (`\uXXXX`, `\\uXXXX`) count as one character each.
    let mut j = i;
    let mut local_chars = 0usize;
    while j < at {
        if local_chars >= 64 {
            return None;
        }
        if is_email_local(bytes[j]) {
            j += 1;
            local_chars += 1;
        } else if json_escape_boundaries
            && let Some(end) = match_email_local_unicode_escape(bytes, j, ascii_name)
            && end <= at
        {
            j = end;
            local_chars += 1;
        } else if json_escape_boundaries
            && j > i
            && let Some((code, end)) = decode_u_unit(bytes, j)
            && end == at
            && is_email_trailing_at_escape_code(code)
        {
            j = end;
            local_chars += 1;
        } else if sql_preview && let Some(end) = escaped_separator(bytes, j, b"._%+-") {
            j = end;
            local_chars += 1;
        } else {
            return None;
        }
    }
    let domain_start = at + 1;
    j = domain_start;
    while j < bytes.len() && j - domain_start < 128 {
        if is_email_domain(bytes[j]) {
            j += 1;
        } else if sql_preview && let Some(end) = escaped_separator(bytes, j, b".") {
            j = end;
        } else {
            break;
        }
    }
    let partial = sql_preview && matches!(bytes.get(j), Some(b'%' | b'_'));
    if !partial {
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
    }
    // A recognized token in the domain can extend beyond the matched
    // address (for instance, through an underscore). Mask its whole suffix.
    Some(match_api_key(bytes, domain_start, json_escape_boundaries).map_or(j, |end| end.max(j)))
}

/// Prefix of a keyed identifier pseudonym (see [`pseudonymize_identifier`]).
pub const PSEUDONYM_PREFIX: &str = "pid1:";

/// Deterministic keyed pseudonym of an identity value: [`PSEUDONYM_PREFIX`] followed by the
/// unpadded lowercase RFC 4648 base32 encoding of HMAC-SHA256(`key`, `value`). Under one key,
/// equal values give equal pseudonyms and different values give different ones, so erasure and
/// row-level security can still tell users apart, unlike a constant marker. A value that already
/// has the exact pseudonym form (the prefix and 52 base32 characters) is returned unchanged, so
/// applying the function twice changes nothing. Any other value, including one that only starts
/// with the prefix, is pseudonymized.
///
/// Span redaction does not call this function yet. Using it requires one cluster-wide key kept
/// under the key ring and re-wrapped, not re-derived, on key rotation, so that every replica and
/// every later leader computes the same pseudonym. `DELETE USER`, row-level security policies and
/// `user_id` predicates must also map their literals through it.
pub fn pseudonymize_identifier(key: &[u8; 32], value: &str) -> String {
    if is_identifier_pseudonym(value) {
        return value.to_string();
    }
    let mac = crate::crypto::blake3::hmac_sha256(key, value.as_bytes());
    let mut out = String::with_capacity(PSEUDONYM_PREFIX.len() + 52);
    out.push_str(PSEUDONYM_PREFIX);
    push_base32_lower(&mut out, &mac);
    out
}

/// `true` when `value` has the exact form [`pseudonymize_identifier`] produces: the prefix
/// followed by 52 characters of the lowercase base32 alphabet.
pub fn is_identifier_pseudonym(value: &str) -> bool {
    value.strip_prefix(PSEUDONYM_PREFIX).is_some_and(|body| {
        body.len() == 52
            && body
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    })
}

/// Append the unpadded lowercase RFC 4648 base32 encoding of `bytes` to `out`.
fn push_base32_lower(out: &mut String, bytes: &[u8]) {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        buffer = ((buffer << 8) | u32::from(b)) & 0xffff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 0x1f) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc4648_vectors() {
        for (input, expected) in [
            ("", ""),
            ("f", "my"),
            ("fo", "mzxq"),
            ("foo", "mzxw6"),
            ("foob", "mzxw6yq"),
            ("fooba", "mzxw6ytb"),
            ("foobar", "mzxw6ytboi"),
        ] {
            let mut out = String::new();
            push_base32_lower(&mut out, input.as_bytes());
            assert_eq!(out, expected, "base32 of {input:?}");
        }
    }

    #[test]
    fn identifier_pseudonyms_are_keyed_distinct_and_idempotent() {
        let key = [7u8; 32];
        let alice = pseudonymize_identifier(&key, "alice@example.com");
        let bob = pseudonymize_identifier(&key, "bob@example.com");
        assert_ne!(alice, bob, "two users must never share a pseudonym");
        assert_eq!(alice, pseudonymize_identifier(&key, "alice@example.com"));
        assert_eq!(pseudonymize_identifier(&key, &alice), alice, "already pseudonymized");
        assert_ne!(alice, pseudonymize_identifier(&[8u8; 32], "alice@example.com"));
        assert!(is_identifier_pseudonym(&alice));
        assert_eq!(alice.len(), PSEUDONYM_PREFIX.len() + 52);
        assert!(!alice.contains("alice"));
        // A value that only starts with the prefix is not a pseudonym and is not kept verbatim.
        let spoofed = "pid1:alice@example.com";
        assert!(!is_identifier_pseudonym(spoofed));
        let mapped = pseudonymize_identifier(&key, spoofed);
        assert_ne!(mapped, spoofed);
        assert!(is_identifier_pseudonym(&mapped));
        assert!(!is_identifier_pseudonym(&format!("{alice}x")));
        // The output is not itself PII: redaction leaves it unchanged.
        assert_eq!(redact_pii(&alice).1.total(), 0);
    }

    #[test]
    fn structured_values_are_filtered_once_and_keep_their_shape() {
        use crate::codec::json::JsonValue;
        use crate::model::span::{ChatMessage, Span, ToolCall};

        let value = "sample@fixture.invalid";
        let mut span = Span {
            session_id: value.into(),
            conversation_id: value.into(),
            agent_name: value.into(),
            agent_version: value.into(),
            generation_id: value.into(),
            rollout_group_id: value.into(),
            embodiment_id: value.into(),
            provider: value.into(),
            model: value.into(),
            mcp_method: value.into(),
            experiment_id: value.into(),
            dataset_item_id: value.into(),
            ..Span::default()
        };
        let mut message = ChatMessage::new(value, "ordinary text");
        message.name = Some(value.into());
        message.tool_call_id = Some(value.into());
        message.tool_calls.push(ToolCall {
            id: value.into(),
            name: value.into(),
            arguments: value.into(),
        });
        span.input_messages.push(message);
        span.attributes.insert(
            "nested".into(),
            JsonValue::Array(vec![
                JsonValue::Int(42),
                JsonValue::Bool(false),
                JsonValue::Null,
                JsonValue::String(value.into()),
            ]),
        );
        assert_eq!(redact_span_pii(&mut span), 19);
        assert_eq!(redact_span_pii(&mut span), 0);
        assert!(!span.to_json().to_canonical_string().contains(value));
        assert_eq!(span.input_messages[0].content, "ordinary text");
        assert_eq!(
            span.attributes["nested"].to_canonical_string(),
            r#"[42,false,null,"[REDACTED_EMAIL]"]"#
        );
    }

    #[test]
    fn span_and_sql_email_boundaries_agree() {
        for prefix in ["%", "_", "%%", "%_", "-", "--", ".", "+", "@"] {
            let raw = format!("{prefix}alice.smith@example.com%");
            let expected = format!("{prefix}[REDACTED_EMAIL]%");
            assert_eq!(redact_sql_preview(&raw), expected);
            assert_eq!(redact_pii(&raw).0, expected);
        }
        for delimiter in ["_", "__"] {
            let raw = format!("Contact {delimiter}alice.smith@example.com{delimiter} today");
            let expected = format!("Contact {delimiter}[REDACTED_EMAIL]{delimiter} today");
            assert_eq!(redact_pii(&raw).0, expected);
            assert_eq!(redact_sql_preview(&raw), expected);
        }
        // Percent and underscore are also valid inside a complete address.
        assert_eq!(redact_sql_preview("a%b_c@example.com"), "[REDACTED_EMAIL]");
        assert_eq!(redact_sql_preview("1765555200000000002"), "[REDACTED_CARD]");
        assert_eq!(
            redact_sql_preview("1765555200000000000"),
            "1765555200000000000"
        );
    }

    #[test]
    fn partial_and_escaped_sql_addresses_are_masked() {
        for input in [
            "alice.smith@%",
            "%alice.smith@example%",
            "%alice.smith@example.c%",
            r"%alice\_smith@example.com%",
            r"match(msg, 'alice\\.smith@example\\.com')",
        ] {
            let masked = redact_sql_preview(input);
            assert!(!masked.contains("alice"), "{input} => {masked}");
            assert!(masked.contains("[REDACTED_EMAIL]"));
            assert_eq!(redact_sql_preview(&masked), masked);
        }
        assert_eq!(redact_pii("incomplete@").0, "incomplete@");
        assert_eq!(
            redact_sql_preview("identifier_only_42"),
            "identifier_only_42"
        );
    }

    #[test]
    fn mask_overlapping_synthetic_token_through_its_trailing_suffix() {
        let token = format!("sk-proj-{}", "q".repeat(30));
        for raw in [format!("_{token}"), format!("%_{token}")] {
            let masked = redact_sql_preview(&raw);
            assert!(masked.contains("[REDACTED_API_KEY]"));
            assert_eq!(redact_pii(&raw).0, masked);
        }
        let overlap = format!("%alice@{token}.io_tail");
        assert_eq!(redact_pii(&overlap).0, "%[REDACTED_EMAIL]");
        assert_eq!(redact_sql_preview(&overlap), "%[REDACTED_EMAIL]");
    }

    #[test]
    fn numeric_lww_version_strings_are_preserved_while_smuggled_pii_is_redacted() {
        use crate::codec::json::JsonValue;
        use crate::model::span::Span;

        let mut span = Span::default();
        // 19-digit unix nano timestamp that passes Luhn
        span.attributes.insert(
            "_version".into(),
            JsonValue::String("1765555200000000002".into()),
        );
        span.attributes.insert(
            "_peerdb_version".into(),
            JsonValue::String("1765555200000000002".into()),
        );
        assert_eq!(redact_span_pii(&mut span), 0);
        assert_eq!(span.attributes["_version"].as_str(), Some("1765555200000000002"));
        assert_eq!(
            span.attributes["_peerdb_version"].as_str(),
            Some("1765555200000000002")
        );

        span.attributes.insert(
            "_version".into(),
            JsonValue::String("alice.smith@example.com".into()),
        );
        assert_eq!(redact_span_pii(&mut span), 1);
        assert_eq!(span.attributes["_version"].as_str(), Some("[REDACTED_EMAIL]"));
    }

    #[test]
    fn structural_id_columns_preserve_numeric_luhn_ids_while_redacting_other_pii() {
        use crate::codec::json::JsonValue;
        use crate::model::span::{ChatMessage, Span, ToolCall};

        let luhn_id = "1765555200000000002";
        let prefixed_id = "sess_1765555200000000002";
        let mut span = Span {
            user_id: luhn_id.into(),
            session_id: luhn_id.into(),
            conversation_id: prefixed_id.into(),
            generation_id: luhn_id.into(),
            rollout_group_id: luhn_id.into(),
            embodiment_id: luhn_id.into(),
            experiment_id: luhn_id.into(),
            dataset_item_id: luhn_id.into(),
            model: format!("ft_{luhn_id}"),
            provider: format!("prv_{luhn_id}"),
            agent_name: format!("agent_{luhn_id}"),
            agent_version: luhn_id.into(),
            output_text: format!("card {luhn_id}"),
            ..Span::default()
        };
        let mut message = ChatMessage::new("assistant", "ok");
        message.tool_call_id = Some(luhn_id.into());
        message.tool_calls.push(ToolCall {
            id: format!("call_{luhn_id}"),
            name: "lookup".into(),
            arguments: "{}".into(),
        });
        span.input_messages.push(message);
        for alias in [
            "enduser.id",
            "user.id",
            "fi.user.id",
            "langfuse.user.id",
            "trajectdb.user_id",
            "traceloop.association.properties.user_id",
            "session.id",
            "fi.session.id",
            "langfuse.session.id",
            "mcp.session.id",
            "call.id",
            "livekit.room.sid",
            "voice.session_id",
            "traceloop.association.properties.session_id",
            "rl.group_id",
            "eval.task_id",
            "device.id",
            "trajectdb.experiment_id",
            "eval.dataset_item_id",
        ] {
            span.attributes
                .insert(alias.into(), JsonValue::String(luhn_id.into()));
        }
        span.attributes.insert(
            "gen_ai.conversation.id".into(),
            JsonValue::String(prefixed_id.into()),
        );

        // Only the free-text output_text card-like run is redacted; all structural IDs stay intact.
        assert_eq!(redact_span_pii(&mut span), 1);
        assert_eq!(span.output_text, "card [REDACTED_CARD]");
        assert_eq!(span.user_id, luhn_id);
        assert_eq!(span.session_id, luhn_id);
        assert_eq!(span.conversation_id, prefixed_id);
        assert_eq!(span.generation_id, luhn_id);
        assert_eq!(span.rollout_group_id, luhn_id);
        assert_eq!(span.embodiment_id, luhn_id);
        assert_eq!(span.experiment_id, luhn_id);
        assert_eq!(span.dataset_item_id, luhn_id);
        assert_eq!(span.model, format!("ft_{luhn_id}"));
        assert_eq!(span.provider, format!("prv_{luhn_id}"));
        assert_eq!(span.agent_name, format!("agent_{luhn_id}"));
        assert_eq!(span.agent_version, luhn_id);
        assert_eq!(
            span.input_messages[0].tool_call_id.as_deref(),
            Some(luhn_id)
        );
        assert_eq!(span.input_messages[0].tool_calls[0].id, format!("call_{luhn_id}"));
        for alias in [
            "enduser.id",
            "user.id",
            "fi.user.id",
            "langfuse.user.id",
            "trajectdb.user_id",
            "traceloop.association.properties.user_id",
            "session.id",
            "fi.session.id",
            "langfuse.session.id",
            "mcp.session.id",
            "call.id",
            "livekit.room.sid",
            "voice.session_id",
            "traceloop.association.properties.session_id",
            "rl.group_id",
            "eval.task_id",
            "device.id",
            "trajectdb.experiment_id",
            "eval.dataset_item_id",
        ] {
            assert_eq!(
                span.attributes[alias].as_str(),
                Some(luhn_id),
                "alias attribute {alias} must preserve numeric IDs"
            );
        }
        assert_eq!(
            span.attributes["gen_ai.conversation.id"].as_str(),
            Some(prefixed_id)
        );

        // Non-card PII (email/SSN/API key) inside ID columns is still redacted.
        span.user_id = "bob@example.com".into();
        span.session_id = "alice@example.com".into();
        span.input_messages[0].tool_call_id = Some("123-45-6789".into());
        assert_eq!(redact_span_pii(&mut span), 3);
        assert_eq!(span.user_id, "[REDACTED_EMAIL]");
        assert_eq!(span.session_id, "[REDACTED_EMAIL]");
        assert_eq!(
            span.input_messages[0].tool_call_id.as_deref(),
            Some("[REDACTED_SSN]")
        );
    }

    #[test]
    fn identifier_fields_card_redact_free_text_and_grouped_cards() {
        use crate::codec::json::JsonValue;
        use crate::model::span::{ChatMessage, Span, ToolCall};
        use std::collections::BTreeMap;
        use std::sync::Arc;

        // Identifier values that contain whitespace (including Unicode NBSP) or separator-grouped
        // Luhn-valid cards get card detection across columns, tool-call IDs, and attributes.
        let mut span = Span {
            conversation_id: "dispute 4111 1111 1111 1111".into(),
            session_id: "4111 1111 1111 1111".into(),
            user_id: "4111-1111-1111-1111".into(),
            agent_name: "3782-822463-10005".into(),
            experiment_id: "card:4111-1111-1111-1111".into(),
            dataset_item_id: "dispute\u{00a0}4111111111111111".into(),
            output_text: "card 4111111111111111".into(),
            ..Span::default()
        };
        let mut msg = ChatMessage::new("assistant", "ok");
        msg.tool_call_id = Some("4111-1111-1111-1111".into());
        msg.tool_calls.push(ToolCall {
            id: "call_3782-822463-10005".into(),
            name: "lookup".into(),
            arguments: "{}".into(),
        });
        let mut part_obj = BTreeMap::new();
        part_obj.insert("type".into(), JsonValue::String("tool_call".into()));
        part_obj.insert("id".into(), JsonValue::String("4111-1111-1111-1111".into()));
        msg.parts = Some(Arc::from(vec![JsonValue::Object(part_obj)]));
        span.input_messages.push(msg);

        span.attributes.insert(
            "session.id".into(),
            JsonValue::String("4111 1111 1111 1111".into()),
        );
        span.attributes.insert(
            "livekit.room.name".into(),
            JsonValue::String("dispute 4111 1111 1111 1111".into()),
        );
        span.attributes.insert(
            "service.name".into(),
            JsonValue::String("4111-1111-1111-1111".into()),
        );
        span.attributes.insert(
            "device.serial".into(),
            JsonValue::String("3782-822463-10005".into()),
        );
        assert_eq!(redact_span_pii(&mut span), 14);
        assert_eq!(span.conversation_id, "dispute [REDACTED_CARD]");
        assert_eq!(span.session_id, "[REDACTED_CARD]");
        assert_eq!(span.user_id, "[REDACTED_CARD]");
        assert_eq!(span.agent_name, "[REDACTED_CARD]");
        assert_eq!(span.experiment_id, "card:[REDACTED_CARD]");
        assert_eq!(span.dataset_item_id, "dispute\u{00a0}[REDACTED_CARD]");
        assert_eq!(
            span.input_messages[0].tool_call_id.as_deref(),
            Some("[REDACTED_CARD]")
        );
        assert_eq!(span.input_messages[0].tool_calls[0].id, "call_[REDACTED_CARD]");
        assert_eq!(
            span.input_messages[0].parts.as_ref().unwrap()[0]
                .get("id")
                .and_then(JsonValue::as_str),
            Some("[REDACTED_CARD]")
        );
        assert_eq!(
            span.attributes["session.id"].as_str(),
            Some("[REDACTED_CARD]")
        );
        assert_eq!(
            span.attributes["livekit.room.name"].as_str(),
            Some("dispute [REDACTED_CARD]")
        );
        assert_eq!(
            span.attributes["service.name"].as_str(),
            Some("[REDACTED_CARD]")
        );
        assert_eq!(
            span.attributes["device.serial"].as_str(),
            Some("[REDACTED_CARD]")
        );
        // Positive control: free-text columns always get card detection.
        assert_eq!(span.output_text, "card [REDACTED_CARD]");

        // Negative controls: single-token ungrouped numeric IDs, two-part timestamp/date-sequence
        // IDs (Redis stream / Unix-ms / Unix-sec / YYYYMMDD-seq), date-prefixed IDs (even when
        // Luhn-valid in free text), 20-digit dash sequences, and Luhn-invalid grouped digits stay
        // as received in identifier fields.
        for luhn_id in [
            "2026-12-22-1234568",
            "1765555200000-4",
            "1765555200-0004",
            "20261222-123451",
        ] {
            assert_eq!(
                redact_pii(luhn_id).0,
                "[REDACTED_CARD]",
                "positive control: {luhn_id} is Luhn-valid in free text"
            );
        }
        let mut other = Span {
            session_id: "1765555200000000002".into(),
            user_id: "1765555200000-4".into(),
            conversation_id: "2026-12-22-1234568".into(),
            generation_id: "1765555200-0004".into(),
            embodiment_id: "20261222-123451".into(),
            agent_version: "4111111111111111".into(),
            experiment_id: "4111-1111-1111-1111-9999".into(),
            dataset_item_id: "4111-1111-1111-1112".into(),
            rollout_group_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            ..Span::default()
        };
        let mut other_msg = ChatMessage::new("assistant", "ok");
        other_msg.tool_call_id = Some("1765555200000-4".into());
        other_msg.tool_calls.push(ToolCall {
            id: "1765555200-0004".into(),
            name: "lookup".into(),
            arguments: "{}".into(),
        });
        other.input_messages.push(other_msg);
        other.attributes.insert(
            "session.id".into(),
            JsonValue::String("20261222-123451".into()),
        );
        assert_eq!(redact_span_pii(&mut other), 0);
        assert_eq!(other.session_id, "1765555200000000002");
        assert_eq!(other.user_id, "1765555200000-4");
        assert_eq!(other.conversation_id, "2026-12-22-1234568");
        assert_eq!(other.generation_id, "1765555200-0004");
        assert_eq!(other.embodiment_id, "20261222-123451");
        assert_eq!(other.agent_version, "4111111111111111");
        assert_eq!(other.experiment_id, "4111-1111-1111-1111-9999");
        assert_eq!(other.dataset_item_id, "4111-1111-1111-1112");
        assert_eq!(other.rollout_group_id, "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(
            other.input_messages[0].tool_call_id.as_deref(),
            Some("1765555200000-4")
        );
        assert_eq!(other.input_messages[0].tool_calls[0].id, "1765555200-0004");
        assert_eq!(
            other.attributes["session.id"].as_str(),
            Some("20261222-123451")
        );
    }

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

    #[test]
    fn json_escape_boundaries_redact_secrets_and_gate_on_apply_level() {
        use crate::cluster::apply_level::{
            ApplyLevelScope, LEVEL_OPENAI_CHAT_INPUT, with_legacy_chat_input,
        };
        use crate::codec::json;

        let api_key = "sk-proj-1234567890abcdefghijklmnop";
        let card = "4111-1111-1111-1111";
        let ssn = "123-45-6789";
        let email = "alice.smith@example.com";

        // Every JSON control escape (\n, \r, \t, \b, \f) counts as a word boundary for all
        // four detectors, and email matching never eats the escape letter (keeping valid JSON).
        for esc in [r"\n", r"\r", r"\t", r"\b", r"\f"] {
            let raw_json = format!(
                r#"{{"text":"hdr{esc}{api_key}{esc}{card}{esc}{ssn}{esc}{email}{esc}n_user@example.com{esc}@example.com"}}"#
            );
            let (clean, rep) = redact_pii(&raw_json);
            assert_eq!(rep.api_keys, 1, "esc={esc} clean={clean}");
            assert_eq!(rep.credit_cards, 1, "esc={esc} clean={clean}");
            assert_eq!(rep.ssns, 1, "esc={esc} clean={clean}");
            assert_eq!(rep.emails, 2, "esc={esc} clean={clean}");
            for secret in [api_key, card, ssn, email, "n_user@example.com"] {
                assert!(!clean.contains(secret), "esc={esc} retained {secret} in {clean}");
            }
            let expected = format!(
                r#"{{"text":"hdr{esc}[REDACTED_API_KEY]{esc}[REDACTED_CARD]{esc}[REDACTED_SSN]{esc}[REDACTED_EMAIL]{esc}[REDACTED_EMAIL]{esc}@example.com"}}"#
            );
            assert_eq!(clean, expected, "esc={esc}");
            assert!(
                json::parse(&clean).is_ok(),
                "esc={esc} produced invalid JSON: {clean}"
            );
        }

        // Nested JSON-inside-JSON (e.g. tool call arguments serialized inside a JSON string).
        let nested_json = format!(
            r#"{{"arguments":"{{\"note\":\"line\\n{api_key}\\t{card}\\n{ssn}\\t{email}\"}}"}}"#
        );
        let (clean_nested, rep_nested) = redact_pii(&nested_json);
        assert_eq!(rep_nested.api_keys, 1);
        assert_eq!(rep_nested.credit_cards, 1);
        assert_eq!(rep_nested.ssns, 1);
        assert_eq!(rep_nested.emails, 1);
        for secret in [api_key, card, ssn, email] {
            assert!(!clean_nested.contains(secret), "nested retained {secret}: {clean_nested}");
        }
        let parsed_outer = json::parse(&clean_nested).expect("outer JSON must remain valid");
        let inner_str = parsed_outer
            .get("arguments")
            .and_then(json::JsonValue::as_str)
            .expect("arguments string");
        assert!(
            json::parse(inner_str).is_ok(),
            "inner JSON must remain valid: {inner_str}"
        );

        // Plain unescaped letters still block mid-word false positives.
        let non_boundary = format!(
            "n{api_key} n{card} n{ssn} r{api_key} t{card} b{ssn}"
        );
        let (clean_nb, rep_nb) = redact_pii(&non_boundary);
        assert_eq!(rep_nb.total(), 0, "mid-word letters must not trigger: {clean_nb}");
        assert_eq!(clean_nb, non_boundary);

        // Multi-Raft levels 1 and 2 (and explicit legacy override) keep exact v1.13.2 output;
        // level 3 enables JSON-escape boundaries.
        let sample = format!(r#"{{"text":"a\n{api_key}\t{card}\n{ssn}\t{email}"}}"#);
        let check_legacy = |label: &str| {
            let (out, rep) = redact_pii(&sample);
            assert_eq!(rep.api_keys, 0, "{label}: api_key must stay v1.13.2");
            assert_eq!(rep.credit_cards, 0, "{label}: card must stay v1.13.2");
            assert_eq!(rep.ssns, 0, "{label}: ssn must stay v1.13.2");
            assert_eq!(rep.emails, 1, "{label}: email eats t in v1.13.2");
            assert!(out.contains(api_key), "{label}: {out}");
            assert!(out.contains(card), "{label}: {out}");
            assert!(out.contains(ssn), "{label}: {out}");
            assert!(out.contains(r"\[REDACTED_EMAIL]"), "{label}: {out}");
        };
        with_legacy_chat_input(true, || check_legacy("override"));
        for level in [1u32, 2u32] {
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 70 + u64::from(level), || {
                let _lvl = ApplyLevelScope::enter(level);
                check_legacy(&format!("level_{level}"));
            });
        }
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 73, || {
            let _lvl = ApplyLevelScope::enter(LEVEL_OPENAI_CHAT_INPUT);
            let (out, rep) = redact_pii(&sample);
            assert_eq!(rep.api_keys, 1);
            assert_eq!(rep.credit_cards, 1);
            assert_eq!(rep.ssns, 1);
            assert_eq!(rep.emails, 1);
            assert!(json::parse(&out).is_ok(), "level 3 output must be valid JSON: {out}");
        });
    }

    #[test]
    fn json_unicode_escape_boundaries_redact_secrets_and_preserve_valid_json() {
        use crate::cluster::apply_level::{
            ApplyLevelScope, LEVEL_OPENAI_CHAT_INPUT, with_legacy_chat_input,
        };
        use crate::codec::json;

        let api_key = "sk-proj-9876543210abcdefghijklmnop";
        let card = "4111-1111-1111-1111";
        let ssn = "123-45-6789";
        let email = "bob.jones@example.com";
        let padding = "x".repeat(2200);

        for esc in [r"\u201c", r"\uff1a", r"\u001b"] {
            let raw_json = format!(
                r#"{{"text":"{padding} {esc}{api_key} {esc}{card} {esc}{ssn} {esc}{email} {esc}@example.com"}}"#
            );
            assert!(raw_json.len() > 2048);
            let (clean, rep) = redact_pii(&raw_json);
            assert_eq!(rep.api_keys, 1, "esc={esc} clean={clean}");
            assert_eq!(rep.credit_cards, 1, "esc={esc} clean={clean}");
            assert_eq!(rep.ssns, 1, "esc={esc} clean={clean}");
            assert_eq!(rep.emails, 1, "esc={esc} clean={clean}");
            for secret in [api_key, card, ssn, email] {
                assert!(!clean.contains(secret), "esc={esc} retained {secret} in {clean}");
            }
            let expected = format!(
                r#"{{"text":"{padding} {esc}[REDACTED_API_KEY] {esc}[REDACTED_CARD] {esc}[REDACTED_SSN] {esc}[REDACTED_EMAIL] {esc}@example.com"}}"#
            );
            assert_eq!(clean, expected, "esc={esc}");
            assert!(
                json::parse(&clean).is_ok(),
                "esc={esc} produced invalid JSON: {clean}"
            );
        }

        // Email matching must never start mid-escape on `uXXXX` for non-local Unicode escapes
        // (including hex-letter codes like `\u25cf` or `\u201c`), while an escaped letter such as
        // `\uabcd` is matched as a whole local-part escape without leaving a stray backslash.
        let non_local_escapes = r#"{"text":"\u25cf@example.com \u201c@example.com \uff1a@example.com \u001b@example.com"}"#;
        let (clean_nl, rep_nl) = redact_pii(non_local_escapes);
        assert_eq!(rep_nl.total(), 0, "must not eat non-local uXXXX into email: {clean_nl}");
        assert_eq!(clean_nl, non_local_escapes);
        assert!(json::parse(&clean_nl).is_ok());

        let letter_escape = r#"{"text":"\uabcd@example.com"}"#;
        let (clean_le, rep_le) = redact_pii(letter_escape);
        assert_eq!(rep_le.emails, 1, "escaped letter email must redact cleanly: {clean_le}");
        assert_eq!(clean_le, r#"{"text":"[REDACTED_EMAIL]"}"#);
        assert!(json::parse(&clean_le).is_ok());

        // Legacy levels 1 and 2 (and explicit override) keep exact v1.13.2 output.
        let sample = format!(r#"{{"text":"\u201c{api_key} \uff1a{card} \u001b{ssn} \u201c{email}"}}"#);
        let check_legacy = |label: &str| {
            let (out, rep) = redact_pii(&sample);
            assert_eq!(rep.api_keys, 0, "{label}: api_key must stay v1.13.2");
            assert_eq!(rep.credit_cards, 0, "{label}: card must stay v1.13.2");
            assert_eq!(rep.ssns, 0, "{label}: ssn must stay v1.13.2");
            assert!(out.contains(api_key), "{label}: {out}");
            assert!(out.contains(r"\[REDACTED_EMAIL]"), "{label}: {out}");
        };
        with_legacy_chat_input(true, || check_legacy("override"));
        for level in [1u32, 2u32] {
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 80 + u64::from(level), || {
                let _lvl = ApplyLevelScope::enter(level);
                check_legacy(&format!("level_{level}"));
            });
        }
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 83, || {
            let _lvl = ApplyLevelScope::enter(LEVEL_OPENAI_CHAT_INPUT);
            let (out, rep) = redact_pii(&sample);
            assert_eq!(rep.api_keys, 1);
            assert_eq!(rep.credit_cards, 1);
            assert_eq!(rep.ssns, 1);
            assert_eq!(rep.emails, 1);
            assert!(json::parse(&out).is_ok(), "level 3 output must be valid JSON: {out}");
        });
    }

    #[test]
    fn redact_pii_escaped_unicode_email_local_part_and_char_window() {
        use crate::cluster::apply_level::with_legacy_chat_input;

        // Single-backslash escaped accented letter inside email local part.
        let single = r#"{"msg":"contact andr\u00e9@firma.com now"}"#;
        let (out1, rep1) = redact_pii(single);
        assert_eq!(rep1.emails, 1, "single backslash unicode email: {out1}");
        assert_eq!(out1, r#"{"msg":"contact [REDACTED_EMAIL] now"}"#);
        assert!(crate::codec::json::parse(&out1).is_ok());

        // Double-backslash escaped accented letter (JSON-in-JSON).
        let double = r#"{"msg":"contact andr\\u00e9@firma.com now"}"#;
        let (out2, rep2) = redact_pii(double);
        assert_eq!(rep2.emails, 1, "double backslash unicode email: {out2}");
        assert_eq!(out2, r#"{"msg":"contact [REDACTED_EMAIL] now"}"#);

        // Cyrillic address starting with `\uXXXX` and exceeding 64 bytes (13 chars = 78 bytes <= 64 chars).
        let cyrillic = r#"{"msg":"\u0430\u043b\u0435\u043a\u0441\u0430\u043d\u0434\u0440\u043e\u0432\u0438\u0447@firma.com"}"#;
        let (out3, rep3) = redact_pii(cyrillic);
        assert_eq!(rep3.emails, 1, "cyrillic escaped email: {out3}");
        assert_eq!(out3, r#"{"msg":"[REDACTED_EMAIL]"}"#);
        assert!(crate::codec::json::parse(&out3).is_ok());

        // Double-backslash Cyrillic address starting with `\\uXXXX` preceded by non-local `\u201c`.
        let cyrillic_double = r#"{"msg":"\u201c\\u0438\\u0432\\u0430\\u043d@firma.com"}"#;
        let (out4, rep4) = redact_pii(cyrillic_double);
        assert_eq!(rep4.emails, 1, "double-backslash cyrillic after quote escape: {out4}");
        assert_eq!(out4, r#"{"msg":"\u201c[REDACTED_EMAIL]"}"#);
        assert!(crate::codec::json::parse(&out4).is_ok());

        // Exact 64-character window in escaped Unicode letters: 64 matches, 65 does not.
        let local_64 = r"\u0430".repeat(64);
        let addr_64 = format!("{local_64}@firma.com");
        assert!(addr_64.len() > 64 * 6);
        let (out64, rep64) = redact_pii(&addr_64);
        assert_eq!(rep64.emails, 1);
        assert_eq!(out64, "[REDACTED_EMAIL]");

        // 65 escaped letters before `@firma.com`: the leading letter stays, the address is masked.
        for bs in ["\\", "\\\\"] {
            let esc_a = format!("{bs}u0430");
            let addr_65 = format!("{}@firma.com", esc_a.repeat(65));
            let (out65, rep65) = redact_pii(&addr_65);
            assert_eq!(rep65.emails, 1, "bs={bs}: {out65}");
            assert_eq!(out65, format!("{esc_a}[REDACTED_EMAIL]"), "bs={bs}: {out65}");
            assert!(!out65.contains("@firma.com"), "bs={bs}: {out65}");

            // 65 escaped letters followed by `alice@firma.com`: leading letters stay, address is masked.
            let long_then_alice = format!("{}alice@firma.com", esc_a.repeat(65));
            let (out_la, rep_la) = redact_pii(&long_then_alice);
            assert_eq!(rep_la.emails, 1, "bs={bs}: {out_la}");
            assert!(out_la.starts_with(&esc_a.repeat(6)), "leading letters stay: {out_la}");
            assert!(!out_la.contains("alice") && !out_la.contains("@firma.com"), "nothing of address left: {out_la}");
            assert!(out_la.ends_with("[REDACTED_EMAIL]"));

            // Surrogate-pair emoji directly in front of ASCII address (`\ud83d\udce7alice@example.com`).
            let emoji_ascii = format!(r#"{{"msg":"{bs}ud83d{bs}udce7alice@example.com"}}"#);
            let (out_ea, rep_ea) = redact_pii(&emoji_ascii);
            assert_eq!(rep_ea.emails, 1, "emoji+ascii bs={bs}: {out_ea}");
            assert_eq!(out_ea, format!(r#"{{"msg":"{bs}ud83d{bs}udce7[REDACTED_EMAIL]"}}"#));
            assert!(!out_ea.contains("alice") && !out_ea.contains("example.com"));

            // Dotted local part (`alice.smith@example.com`) directly behind emoji.
            let emoji_dot = format!(r#"{{"msg":"{bs}ud83d{bs}udce7alice.smith@example.com"}}"#);
            let (out_ed, rep_ed) = redact_pii(&emoji_dot);
            assert_eq!(rep_ed.emails, 1, "emoji+dotted bs={bs}: {out_ed}");
            assert_eq!(out_ed, format!(r#"{{"msg":"{bs}ud83d{bs}udce7[REDACTED_EMAIL]"}}"#));
            assert!(!out_ed.contains("alice") && !out_ed.contains("smith") && !out_ed.contains("example.com"));

            // Surrogate-pair emoji directly in front of escaped Cyrillic address.
            let emoji_cyr = format!(r#"{{"msg":"{bs}ud83d{bs}udce7{bs}u0430@firma.com"}}"#);
            let (out_ec, rep_ec) = redact_pii(&emoji_cyr);
            assert_eq!(rep_ec.emails, 1, "emoji+cyr bs={bs}: {out_ec}");
            assert_eq!(out_ec, format!(r#"{{"msg":"{bs}ud83d{bs}udce7[REDACTED_EMAIL]"}}"#));
            assert!(!out_ec.contains("u0430") && !out_ec.contains("firma.com"));

            // Two addresses joined by an escaped CJK letter (`a@firma.com\u548cb@firma.com`).
            let joined = format!(r#"{{"msg":"a@firma.com{bs}u548cb@firma.com"}}"#);
            let (out_j, rep_j) = redact_pii(&joined);
            assert_eq!(rep_j.emails, 2, "joined bs={bs}: {out_j}");
            assert_eq!(
                out_j,
                format!(r#"{{"msg":"[REDACTED_EMAIL]{bs}u548c[REDACTED_EMAIL]"}}"#)
            );
            assert!(!out_j.contains("firma.com"));

            // API key directly followed by an escaped-preceded address (both escaped letter & emoji).
            let key = "sk-proj-1234567890abcdefghijklmnop";
            let key_esc_addr = format!(r#"{{"msg":"{key}{bs}u0430@firma.com"}}"#);
            let (out_ka, rep_ka) = redact_pii(&key_esc_addr);
            assert_eq!(rep_ka.api_keys, 1, "key+esc bs={bs}: {out_ka}");
            assert_eq!(rep_ka.emails, 1, "key+esc bs={bs}: {out_ka}");
            assert_eq!(out_ka, r#"{"msg":"[REDACTED_API_KEY][REDACTED_EMAIL]"}"#);

            let key_emoji_addr = format!(r#"{{"msg":"{key}{bs}ud83d{bs}udce7alice@example.com"}}"#);
            let (out_ke, rep_ke) = redact_pii(&key_emoji_addr);
            assert_eq!(rep_ke.api_keys, 1, "key+emoji bs={bs}: {out_ke}");
            assert_eq!(rep_ke.emails, 1, "key+emoji bs={bs}: {out_ke}");
            assert_eq!(out_ke, format!(r#"{{"msg":"[REDACTED_API_KEY]{bs}ud83d{bs}udce7[REDACTED_EMAIL]"}}"#));

            // Idempotency: masking a second time changes nothing across all shapes.
            for sample in [
                &emoji_ascii,
                &emoji_dot,
                &emoji_cyr,
                &joined,
                &addr_65,
                &long_then_alice,
                &key_esc_addr,
                &key_emoji_addr,
            ] {
                let (pass1, _) = redact_pii(sample);
                let (pass2, rep2) = redact_pii(&pass1);
                assert_eq!(pass2, pass1, "second pass must be a no-op for {sample}");
                assert_eq!(rep2.total(), 0, "second pass must record 0 redactions for {sample}");
            }
        }

        // Escaped `+ - _ .` characters count as one local character too.
        let punct = r#"user\u002btag\u002ename\u005f1\u002d2@firma.com"#;
        let (out_p, rep_p) = redact_pii(punct);
        assert_eq!(rep_p.emails, 1, "escaped +-_. email: {out_p}");
        assert_eq!(out_p, "[REDACTED_EMAIL]");

        // Below level 3 (legacy mode): keeps v1.13.2 behavior unchanged.
        with_legacy_chat_input(true, || {
            let (out_leg, rep_leg) = redact_pii(single);
            assert_eq!(rep_leg.emails, 1);
            assert!(out_leg.contains(r"andr\[REDACTED_EMAIL]"), "legacy: {out_leg}");
        });
    }

    #[test]
    fn redact_pii_unicode_escape_email_table() {
        const M: &str = "[REDACTED_EMAIL]";
        let render = |template: &str, bs: &str, upper_hex: bool| -> String {
            let mut out = String::with_capacity(template.len() * 2);
            let bytes = template.as_bytes();
            let mut idx = 0;
            while idx < bytes.len() {
                if bytes[idx] == b'\\'
                    && bytes.get(idx + 1) == Some(&b'u')
                    && idx + 6 <= bytes.len()
                    && bytes[idx + 2..idx + 6].iter().all(u8::is_ascii_hexdigit)
                {
                    out.push_str(bs);
                    out.push('u');
                    let hex = std::str::from_utf8(&bytes[idx + 2..idx + 6]).unwrap();
                    if upper_hex {
                        out.push_str(&hex.to_ascii_uppercase());
                    } else {
                        out.push_str(&hex.to_ascii_lowercase());
                    }
                    idx += 6;
                } else {
                    let ch = template[idx..].chars().next().unwrap();
                    out.push(ch);
                    idx += ch.len_utf8();
                }
            }
            out
        };

        let sixty_five_cjk = r"\u5ba2".repeat(65);
        let sixty_five_in = format!("{sixty_five_cjk}alice@firma.com");
        let sixty_five_out = format!("{sixty_five_cjk}{M}");

        let cases: Vec<(&str, &str, &str)> = vec![
            // Combining marks & surrogate-pair letters
            ("latin_combining_acute", r"andre\u0301@firma.com", M),
            (
                "cjk_plus_surrogate_letter",
                r"\u7530\ud842\udfb7@firma.com",
                M,
            ),
            ("surrogate_letter_only", r"\ud842\udfb7@firma.com", M),
            // Each script ending in its combining mark
            ("hindi_nukta_end", r"\u0915\u093c@firma.com", M),
            ("bengali_nukta_end", r"\u09a1\u09bc@firma.com", M),
            ("thai_tone_mark_end", r"\u0e01\u0e48@firma.com", M),
            ("burmese_asat_end", r"\u1000\u103a@firma.com", M),
            ("khmer_bantoc_end", r"\u1780\u17cb@firma.com", M),
            ("japanese_dakuten_end", r"\u304b\u3099@firma.com", M),
            // Non-ASCII / mixed names that mask whole
            ("cjk_name", r"\u7530\u4e2d@firma.com", M),
            ("cjk_name_trailing_underscore", r"\u7530\u4e2d_@firma.com", M),
            ("ascii_then_cjk_name", r"san\u5f20@firma.com", M),
            ("latin_escaped_mid", r"andr\u00e9@firma.com", M),
            ("latin_escaped_start", r"\u00e9milie@firma.com", M),
            // Unspaced scripts directly preceding ASCII addresses stay intact
            (
                "chinese_prefix_before_ascii",
                r"\u8bf7\u8054\u7cfb\u5ba2\u670dalice@example.com",
                r"\u8bf7\u8054\u7cfb\u5ba2\u670d[REDACTED_EMAIL]",
            ),
            (
                "chinese_phone_prefix_before_ascii",
                r"\u7535\u8bdd13812345678\u90ae\u7bb1alice@example.com",
                r"\u7535\u8bdd13812345678\u90ae\u7bb1[REDACTED_EMAIL]",
            ),
            (
                "fullwidth_and_japanese_prefix_before_ascii",
                r"\uff21\u793e\u306ealice@example.com",
                r"\uff21\u793e\u306e[REDACTED_EMAIL]",
            ),
            (
                "two_addresses_joined_by_cjk",
                r"a@firma.com\u548cb@firma.com",
                r"[REDACTED_EMAIL]\u548c[REDACTED_EMAIL]",
            ),
            // Unspaced script prefix before an ASCII name cannot be distinguished from
            // prose preceding an ASCII address (such as the row above), so the leading
            // unspaced character stays while the ASCII address is masked.
            (
                "cjk_prefix_before_ascii_name",
                r"\u5f20san@firma.com",
                r"\u5f20[REDACTED_EMAIL]",
            ),
            ("sixty_five_cjk_before_ascii", &sixty_five_in, &sixty_five_out),
            // Escaped invisible format, replacement, or lone-surrogate directly before `@`
            // still masks the full address when continuing an existing local part (`j > i`).
            ("zwsp_directly_before_at", r"alice\u200b@example.com", M),
            ("replacement_directly_before_at", r"andr\ufffd@firma.com", M),
            ("lone_surrogate_directly_before_at", r"andr\udce9@firma.com", M),
            // Not directly before `@`: leading prose stays, only the address behind it masks.
            (
                "zwsp_separating_prose_and_address",
                r"hello\u200balice@example.com",
                r"hello\u200b[REDACTED_EMAIL]",
            ),
            // An emoji is not a letter of a local part, so the text stays unchanged on purpose
            // (its first half does not end at `@`).
            (
                "emoji_inside_local_unchanged",
                r"alice\ud83d\ude00@example.com",
                r"alice\ud83d\ude00@example.com",
            ),
        ];

        for (label, input_tpl, expected_tpl) in cases {
            for bs in ["\\", "\\\\", "\\\\\\\\"] {
                for upper_hex in [false, true] {
                    let input = render(input_tpl, bs, upper_hex);
                    let expected = render(expected_tpl, bs, upper_hex);
                    let (out1, _) = redact_pii(&input);
                    assert_eq!(
                        out1, expected,
                        "case={label} bs_len={} upper={upper_hex} input={input}",
                        bs.len()
                    );
                    let (out2, rep2) = redact_pii(&out1);
                    assert_eq!(
                        out2, out1,
                        "idempotency failed: case={label} bs_len={} upper={upper_hex}",
                        bs.len()
                    );
                    assert_eq!(
                        rep2.total(),
                        0,
                        "second pass redacted again: case={label} bs_len={} upper={upper_hex}",
                        bs.len()
                    );
                }
            }
        }
    }
}
