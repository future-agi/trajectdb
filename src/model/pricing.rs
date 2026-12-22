//! Versioned built-in LLM token pricing registry & cost estimator.
//! Following OpenTelemetry GenAI conventions, `input_tokens` is the full input.
//! `cache_read_tokens` and `cache_write_tokens` are disjoint subsets priced at their own rates.

#[derive(Debug, Clone, Copy)]
pub struct ModelPricing {
    /// USD per 1,000,000 uncached input tokens.
    pub input_per_million: f64,
    /// USD per 1,000,000 cached-read input tokens.
    pub cache_read_per_million: f64,
    /// USD per 1,000,000 cache-write input tokens.
    pub cache_write_per_million: f64,
    /// USD per 1,000,000 output tokens.
    pub output_per_million: f64,
    /// USD per 1,000,000 reasoning tokens (if billed separately; otherwise equal to output).
    pub reasoning_per_million: f64,
}

/// Strip common provider/router prefixes (e.g. `openai/`, `anthropic/`, `google/`,
/// `us.anthropic.`, `apac.anthropic.`, `us-gov.anthropic.`, `bedrock/anthropic.`)
/// from a lowercased model identifier.
fn normalize_model_id(raw: &str) -> &str {
    let trimmed = raw.trim();
    let after_slash = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let mut cur = after_slash;
    loop {
        if let Some((prefix, rest)) = cur.split_once('.') {
            let is_vendor_prefix = !prefix.is_empty()
                && prefix.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-')
                && matches!(
                    prefix,
                    "us" | "eu"
                        | "ap"
                        | "apac"
                        | "jp"
                        | "au"
                        | "ca"
                        | "me"
                        | "sa"
                        | "af"
                        | "us-gov"
                        | "gov"
                        | "global"
                        | "anthropic"
                        | "openai"
                        | "google"
                        | "meta"
                        | "deepseek"
                        | "mistral"
                        | "amazon"
                        | "azure"
                        | "vertex"
                        | "bedrock"
                        | "cohere"
                        | "ai21"
                );
            if is_vendor_prefix && !rest.is_empty() {
                cur = rest;
                continue;
            }
        }
        break;
    }
    cur
}

/// Match `norm` against an exact canonical model base name `base`, allowing only
/// dated snapshot / revision / preview suffixes (e.g. `-2025-04-14`, `-20250514`,
/// `-001`, `-latest`, `-v1:0`, `-preview...`, `@20250514`, `:0`) so an older family rate can
/// never capture a newer minor/major model or tier (`-mini`, `-nano`, `-pro`, `-lite`).
fn matches_model(norm: &str, base: &str) -> bool {
    let Some(rest) = norm.strip_prefix(base) else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    if rest.starts_with(':') || rest.starts_with('@') {
        return true;
    }
    if let Some(after_dash) = rest.strip_prefix('-') {
        if after_dash == "latest"
            || after_dash.starts_with("latest-")
            || after_dash.starts_with("preview")
        {
            return true;
        }
        // Dated snapshot (`-2025-04-14`, `-20250514`) or 3-digit revision (`-001`, `-002`)
        let digit_prefix = after_dash
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digit_prefix >= 3 {
            let tail = &after_dash[digit_prefix..];
            if tail.is_empty()
                || tail.starts_with('-')
                || tail.starts_with(':')
                || tail.starts_with('@')
            {
                return true;
            }
        }
        // Bedrock/API revision suffix: `-v1`, `-v1:0`, `-v2`
        if let Some(vrest) = after_dash.strip_prefix('v')
            && vrest.as_bytes().first().is_some_and(|b| b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn matches_any(norm: &str, bases: &[&str]) -> bool {
    bases.iter().any(|b| matches_model(norm, b))
}

/// Look up built-in pricing for common LLM models (exact/snapshot matched after stripping
/// provider prefixes, case-insensitive). Published standard text rates (USD per 1M tokens).
pub fn lookup_pricing(model: &str) -> Option<ModelPricing> {
    let lower = model.to_ascii_lowercase();
    let m = normalize_model_id(&lower);
    if m.is_empty() {
        return None;
    }

    // Anthropic Claude Opus
    if matches_any(
        m,
        &[
            "claude-opus-4-6",
            "claude-opus-4.6",
            "claude-4-6-opus",
            "claude-4.6-opus",
            "claude-opus-4-5",
            "claude-opus-4.5",
            "claude-4-5-opus",
            "claude-4.5-opus",
        ],
    ) {
        return Some(ModelPricing {
            input_per_million: 5.0,
            cache_read_per_million: 0.50,
            cache_write_per_million: 6.25,
            output_per_million: 25.0,
            reasoning_per_million: 25.0,
        });
    }
    if matches_any(
        m,
        &[
            "claude-opus-4-1",
            "claude-opus-4.1",
            "claude-4-1-opus",
            "claude-4.1-opus",
            "claude-opus-4-0",
            "claude-opus-4.0",
            "claude-4-0-opus",
            "claude-4.0-opus",
            "claude-4-opus",
            "claude-opus-4",
        ],
    ) {
        return Some(ModelPricing {
            input_per_million: 15.0,
            cache_read_per_million: 1.5,
            cache_write_per_million: 18.75,
            output_per_million: 75.0,
            reasoning_per_million: 75.0,
        });
    }

    // Anthropic Claude Sonnet
    if matches_any(
        m,
        &[
            "claude-sonnet-4-6",
            "claude-sonnet-4.6",
            "claude-4-6-sonnet",
            "claude-4.6-sonnet",
            "claude-sonnet-4-5",
            "claude-sonnet-4.5",
            "claude-4-5-sonnet",
            "claude-4.5-sonnet",
            "claude-sonnet-4-0",
            "claude-sonnet-4.0",
            "claude-4-sonnet",
            "claude-sonnet-4",
            "claude-3-7-sonnet",
            "claude-3.7-sonnet",
            "claude-3-5-sonnet",
            "claude-3.5-sonnet",
        ],
    ) {
        return Some(ModelPricing {
            input_per_million: 3.0,
            cache_read_per_million: 0.30,
            cache_write_per_million: 3.75,
            output_per_million: 15.0,
            reasoning_per_million: 15.0,
        });
    }

    // Anthropic Claude Haiku
    if matches_any(
        m,
        &[
            "claude-haiku-5-5",
            "claude-haiku-5.5",
            "claude-5-5-haiku",
            "claude-5.5-haiku",
        ],
    ) {
        return Some(ModelPricing {
            input_per_million: 0.10,
            cache_read_per_million: 0.01,
            cache_write_per_million: 0.125,
            output_per_million: 0.50,
            reasoning_per_million: 0.50,
        });
    }
    if matches_any(
        m,
        &[
            "claude-haiku-4-5",
            "claude-haiku-4.5",
            "claude-4-5-haiku",
            "claude-4.5-haiku",
        ],
    ) {
        return Some(ModelPricing {
            input_per_million: 1.0,
            cache_read_per_million: 0.10,
            cache_write_per_million: 1.25,
            output_per_million: 5.0,
            reasoning_per_million: 5.0,
        });
    }
    if matches_any(
        m,
        &[
            "claude-3-5-haiku",
            "claude-3.5-haiku",
            "claude-haiku-3-5",
            "claude-haiku-3.5",
        ],
    ) {
        return Some(ModelPricing {
            input_per_million: 0.80,
            cache_read_per_million: 0.08,
            cache_write_per_million: 1.0,
            output_per_million: 4.0,
            reasoning_per_million: 4.0,
        });
    }
    if matches_any(m, &["claude-3-haiku", "claude-haiku-3"]) {
        return Some(ModelPricing {
            input_per_million: 0.25,
            cache_read_per_million: 0.025,
            cache_write_per_million: 0.3125,
            output_per_million: 1.25,
            reasoning_per_million: 1.25,
        });
    }

    // OpenAI GPT-4o / GPT-4.1 / GPT-5 standard text tiers (USD per 1M tokens)
    let openai_gpt = if matches_model(m, "gpt-4.1-nano") {
        Some((0.10, 0.025, 0.40))
    } else if matches_model(m, "gpt-4.1-mini") {
        Some((0.40, 0.10, 1.60))
    } else if matches_model(m, "gpt-4.1") {
        Some((2.00, 0.50, 8.00))
    } else if matches_model(m, "gpt-5-nano") {
        Some((0.05, 0.005, 0.40))
    } else if matches_model(m, "gpt-5-mini") {
        Some((0.25, 0.025, 2.00))
    } else if matches_any(m, &["gpt-5", "gpt-5.1"]) {
        Some((1.25, 0.125, 10.0))
    } else if matches_model(m, "gpt-4o-mini") {
        Some((0.15, 0.075, 0.60))
    } else if matches_model(m, "gpt-4o") {
        Some((2.50, 1.25, 10.0))
    } else {
        None
    };
    if let Some((input, cached, output)) = openai_gpt {
        return Some(ModelPricing {
            input_per_million: input,
            cache_read_per_million: cached,
            cache_write_per_million: input,
            output_per_million: output,
            reasoning_per_million: output,
        });
    }

    // OpenAI o-series reasoning models
    if matches_any(m, &["o3-mini", "o4-mini", "o1-mini"]) {
        return Some(ModelPricing {
            input_per_million: 1.10,
            cache_read_per_million: 0.55,
            cache_write_per_million: 1.10,
            output_per_million: 4.40,
            reasoning_per_million: 4.40,
        });
    }
    if matches_model(m, "o3") {
        return Some(ModelPricing {
            input_per_million: 2.0,
            cache_read_per_million: 0.50,
            cache_write_per_million: 2.0,
            output_per_million: 8.0,
            reasoning_per_million: 8.0,
        });
    }
    if matches_model(m, "o1") {
        return Some(ModelPricing {
            input_per_million: 15.0,
            cache_read_per_million: 7.50,
            cache_write_per_million: 15.0,
            output_per_million: 60.0,
            reasoning_per_million: 60.0,
        });
    }

    // Google Gemini models
    if matches_any(m, &["gemini-2.5-flash-lite", "gemini-2-5-flash-lite"]) {
        return Some(ModelPricing {
            input_per_million: 0.10,
            cache_read_per_million: 0.01,
            cache_write_per_million: 0.10,
            output_per_million: 0.40,
            reasoning_per_million: 0.40,
        });
    }
    if matches_any(m, &["gemini-2.5-flash", "gemini-2-5-flash"]) {
        return Some(ModelPricing {
            input_per_million: 0.30,
            cache_read_per_million: 0.03,
            cache_write_per_million: 0.30,
            output_per_million: 2.50,
            reasoning_per_million: 2.50,
        });
    }
    if matches_any(m, &["gemini-2.0-flash-lite", "gemini-2-0-flash-lite"]) {
        return Some(ModelPricing {
            input_per_million: 0.075,
            cache_read_per_million: 0.01875,
            cache_write_per_million: 0.075,
            output_per_million: 0.30,
            reasoning_per_million: 0.30,
        });
    }
    if matches_any(m, &["gemini-2.0-flash", "gemini-2-0-flash"]) {
        return Some(ModelPricing {
            input_per_million: 0.10,
            cache_read_per_million: 0.025,
            cache_write_per_million: 0.10,
            output_per_million: 0.40,
            reasoning_per_million: 0.40,
        });
    }
    if matches_any(m, &["gemini-1.5-flash", "gemini-1-5-flash"]) {
        return Some(ModelPricing {
            input_per_million: 0.075,
            cache_read_per_million: 0.01875,
            cache_write_per_million: 0.075,
            output_per_million: 0.30,
            reasoning_per_million: 0.30,
        });
    }
    if matches_any(
        m,
        &[
            "gemini-2.5-pro",
            "gemini-2-5-pro",
            "gemini-1.5-pro",
            "gemini-1-5-pro",
        ],
    ) {
        return Some(ModelPricing {
            input_per_million: 1.25,
            cache_read_per_million: 0.3125,
            cache_write_per_million: 1.25,
            output_per_million: 10.0,
            reasoning_per_million: 10.0,
        });
    }

    // DeepSeek and open-weight families (matched on full lowercased model ID so
    // router/Bedrock prefixes like `us.deepseek.r1-v1:0`, `mistral.mixtral-...`,
    // `mistralai/mixtral-...`, and `qwen/qwq-32b` keep their family rates).
    if lower.contains("deepseek-r1")
        || lower.contains("deepseek.r1")
        || lower.contains("deepseek/r1")
    {
        return Some(ModelPricing {
            input_per_million: 0.55,
            cache_read_per_million: 0.14,
            cache_write_per_million: 0.55,
            output_per_million: 2.19,
            reasoning_per_million: 2.19,
        });
    }
    if lower.contains("deepseek") {
        return Some(ModelPricing {
            input_per_million: 0.27,
            cache_read_per_million: 0.07,
            cache_write_per_million: 0.27,
            output_per_million: 1.10,
            reasoning_per_million: 1.10,
        });
    }
    if lower.contains("llama")
        || lower.contains("qwen")
        || lower.contains("mistral")
        || lower.contains("mixtral")
    {
        return Some(ModelPricing {
            input_per_million: 0.20,
            cache_read_per_million: 0.10,
            cache_write_per_million: 0.20,
            output_per_million: 0.60,
            reasoning_per_million: 0.60,
        });
    }
    None
}

/// Compute USD cost from token counts. Only input outside cache reads and writes
/// is charged at the regular input rate. If the cache counts together exceed
/// `input_tokens`, assume the source reported uncached input separately.
pub fn estimate_cost_usd(
    model: &str,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    reasoning_tokens: u64,
) -> f64 {
    let Some(p) = lookup_pricing(model) else {
        return 0.0;
    };
    compute_cost_with_pricing(
        p,
        input_tokens,
        output_tokens,
        cache_read_tokens,
        cache_write_tokens,
        reasoning_tokens,
    )
}

/// Previous dev/level-1 built-in pricing table retained for Multi-Raft replicated entries
/// stamped below `LEVEL_PER_MODEL_PRICING`.
pub(crate) fn lookup_pricing_v1(model: &str) -> Option<ModelPricing> {
    let m = model.to_ascii_lowercase();
    if m.is_empty() {
        return None;
    }
    if m.contains("claude-4-opus") || m.contains("claude-opus-4") {
        return Some(ModelPricing {
            input_per_million: 15.0,
            cache_read_per_million: 1.5,
            cache_write_per_million: 18.75,
            output_per_million: 75.0,
            reasoning_per_million: 75.0,
        });
    }
    if m.contains("claude-4-sonnet")
        || m.contains("claude-sonnet-4")
        || m.contains("claude-3-7-sonnet")
        || m.contains("claude-3.7-sonnet")
        || m.contains("claude-3-5-sonnet")
        || m.contains("claude-3.5-sonnet")
    {
        return Some(ModelPricing {
            input_per_million: 3.0,
            cache_read_per_million: 0.30,
            cache_write_per_million: 3.75,
            output_per_million: 15.0,
            reasoning_per_million: 15.0,
        });
    }
    if m.contains("claude") && m.contains("haiku") {
        return Some(ModelPricing {
            input_per_million: 0.80,
            cache_read_per_million: 0.08,
            cache_write_per_million: 1.0,
            output_per_million: 4.0,
            reasoning_per_million: 4.0,
        });
    }
    if m.contains("gpt-4o") || m.contains("gpt-4.1") || m.contains("gpt-5") {
        let (input, cached, output) = if m.contains("gpt-4.1-nano") {
            (0.10, 0.025, 0.40)
        } else if m.contains("gpt-5-nano") {
            (0.05, 0.005, 0.40)
        } else if m.contains("gpt-4o-mini")
            || m.contains("gpt-4.1-mini")
            || m.contains("gpt-5-mini")
        {
            (0.15, 0.075, 0.60)
        } else if m.contains("-nano") || m.contains("-mini") {
            return None;
        } else {
            (2.50, 1.25, 10.0)
        };
        return Some(ModelPricing {
            input_per_million: input,
            cache_read_per_million: cached,
            cache_write_per_million: input,
            output_per_million: output,
            reasoning_per_million: output,
        });
    }
    if m.contains("o3-mini") || m.contains("o4-mini") || m.contains("o1-mini") {
        return Some(ModelPricing {
            input_per_million: 1.10,
            cache_read_per_million: 0.55,
            cache_write_per_million: 1.10,
            output_per_million: 4.40,
            reasoning_per_million: 4.40,
        });
    }
    if m == "o3" || m.starts_with("o3-") || m == "o1" || m.starts_with("o1-") {
        return Some(ModelPricing {
            input_per_million: 10.0,
            cache_read_per_million: 2.50,
            cache_write_per_million: 10.0,
            output_per_million: 40.0,
            reasoning_per_million: 40.0,
        });
    }
    if m.contains("gemini") && m.contains("flash") {
        return Some(ModelPricing {
            input_per_million: 0.15,
            cache_read_per_million: 0.0375,
            cache_write_per_million: 0.15,
            output_per_million: 0.60,
            reasoning_per_million: 3.50,
        });
    }
    if m.contains("gemini") && m.contains("pro") {
        return Some(ModelPricing {
            input_per_million: 1.25,
            cache_read_per_million: 0.3125,
            cache_write_per_million: 1.25,
            output_per_million: 10.0,
            reasoning_per_million: 10.0,
        });
    }
    if m.contains("deepseek-r1") {
        return Some(ModelPricing {
            input_per_million: 0.55,
            cache_read_per_million: 0.14,
            cache_write_per_million: 0.55,
            output_per_million: 2.19,
            reasoning_per_million: 2.19,
        });
    }
    if m.contains("deepseek") {
        return Some(ModelPricing {
            input_per_million: 0.27,
            cache_read_per_million: 0.07,
            cache_write_per_million: 0.27,
            output_per_million: 1.10,
            reasoning_per_million: 1.10,
        });
    }
    if m.contains("llama") || m.contains("qwen") || m.contains("mistral") {
        return Some(ModelPricing {
            input_per_million: 0.20,
            cache_read_per_million: 0.10,
            cache_write_per_million: 0.20,
            output_per_million: 0.60,
            reasoning_per_million: 0.60,
        });
    }
    None
}

/// Built-in pricing table matching the earlier `v1.12.0` release verbatim (before `gpt-4.1-nano`
/// / `gpt-5-nano` tiers, `-mini`/`-nano` rejection, and `cache_write_tokens` uncached-input
/// deduction were added). Preserves `v1.12.0`'s exact family ordering (`claude` before `gpt`) and
/// exact mini substrings (`gpt-4o-mini`, `gpt-4.1-mini`, `gpt-5-mini`).
pub(crate) fn lookup_pricing_v1120(model: &str) -> Option<ModelPricing> {
    let m = model.to_ascii_lowercase();
    if m.is_empty() {
        return None;
    }
    if m.contains("claude-4-opus") || m.contains("claude-opus-4") {
        return Some(ModelPricing {
            input_per_million: 15.0,
            cache_read_per_million: 1.5,
            cache_write_per_million: 18.75,
            output_per_million: 75.0,
            reasoning_per_million: 75.0,
        });
    }
    if m.contains("claude-4-sonnet")
        || m.contains("claude-sonnet-4")
        || m.contains("claude-3-7-sonnet")
        || m.contains("claude-3.7-sonnet")
        || m.contains("claude-3-5-sonnet")
        || m.contains("claude-3.5-sonnet")
    {
        return Some(ModelPricing {
            input_per_million: 3.0,
            cache_read_per_million: 0.30,
            cache_write_per_million: 3.75,
            output_per_million: 15.0,
            reasoning_per_million: 15.0,
        });
    }
    if m.contains("claude") && m.contains("haiku") {
        return Some(ModelPricing {
            input_per_million: 0.80,
            cache_read_per_million: 0.08,
            cache_write_per_million: 1.0,
            output_per_million: 4.0,
            reasoning_per_million: 4.0,
        });
    }
    if m.contains("gpt-4o") || m.contains("gpt-4.1") || m.contains("gpt-5") {
        let (input, cached, output) = if m.contains("gpt-4o-mini")
            || m.contains("gpt-4.1-mini")
            || m.contains("gpt-5-mini")
        {
            (0.15, 0.075, 0.60)
        } else {
            (2.50, 1.25, 10.0)
        };
        return Some(ModelPricing {
            input_per_million: input,
            cache_read_per_million: cached,
            cache_write_per_million: input,
            output_per_million: output,
            reasoning_per_million: output,
        });
    }
    lookup_pricing_v1(model)
}

/// Earlier `v1.12.0` cost estimator (`uncached_input = input.saturating_sub(cache_read)` without
/// subtracting `cache_write`, and `gpt-4.1-nano` / `gpt-5-nano` priced at `gpt-4o` rates).
pub(crate) fn estimate_cost_usd_v1120(
    model: &str,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    reasoning_tokens: u64,
) -> f64 {
    let Some(p) = lookup_pricing_v1120(model) else {
        return 0.0;
    };
    let uncached_input = input_tokens.saturating_sub(cache_read_tokens);
    let regular_output = output_tokens.saturating_sub(reasoning_tokens);
    (uncached_input as f64) * (p.input_per_million / 1_000_000.0)
        + (cache_read_tokens as f64) * (p.cache_read_per_million / 1_000_000.0)
        + (cache_write_tokens as f64) * (p.cache_write_per_million / 1_000_000.0)
        + (regular_output as f64) * (p.output_per_million / 1_000_000.0)
        + (reasoning_tokens as f64) * (p.reasoning_per_million / 1_000_000.0)
}

/// Apply-level 1 (pre-level-2) cost estimator for Multi-Raft entries below `LEVEL_PER_MODEL_PRICING`.
pub(crate) fn estimate_cost_usd_v1(
    model: &str,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    reasoning_tokens: u64,
) -> f64 {
    let Some(p) = lookup_pricing_v1(model) else {
        return 0.0;
    };
    compute_cost_with_pricing(
        p,
        input_tokens,
        output_tokens,
        cache_read_tokens,
        cache_write_tokens,
        reasoning_tokens,
    )
}

fn compute_cost_with_pricing(
    p: ModelPricing,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    reasoning_tokens: u64,
) -> f64 {
    let uncached_input = cache_read_tokens
        .checked_add(cache_write_tokens)
        .and_then(|cached| input_tokens.checked_sub(cached))
        .unwrap_or(input_tokens);
    let regular_output = output_tokens.saturating_sub(reasoning_tokens);
    (uncached_input as f64) * (p.input_per_million / 1_000_000.0)
        + (cache_read_tokens as f64) * (p.cache_read_per_million / 1_000_000.0)
        + (cache_write_tokens as f64) * (p.cache_write_per_million / 1_000_000.0)
        + (regular_output as f64) * (p.output_per_million / 1_000_000.0)
        + (reasoning_tokens as f64) * (p.reasoning_per_million / 1_000_000.0)
}

/// Fast approximate token count (~4 chars/token heuristic for English/code).
pub fn approx_tokens(text: &str) -> u64 {
    if text.is_empty() {
        return 0;
    }
    text.len().div_ceil(4) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cost_calculation_no_double_count() {
        // 100k input where 80k are cache reads + 10k output on claude-3-7-sonnet
        // uncached = 20k * $3/M = $0.06
        // cache_read = 80k * $0.30/M = $0.024
        // output = 10k * $15/M = $0.15
        // total = $0.234
        let cost = estimate_cost_usd("claude-3-7-sonnet", 100_000, 10_000, 80_000, 0, 0);
        assert!((cost - 0.234).abs() < 1e-9, "got {cost}");
    }
}
