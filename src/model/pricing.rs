//! Versioned built-in LLM token pricing registry & cost estimator.
//! Respects OpenTelemetry GenAI semantic conventions: `cache_read_tokens` is a subset of `input_tokens`
//! and is never double-counted.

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

/// Look up built-in pricing for common LLM models (prefix/substring matched, case-insensitive).
pub fn lookup_pricing(model: &str) -> Option<ModelPricing> {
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
    if m.contains("gpt-4o-mini") || m.contains("gpt-4.1-mini") || m.contains("gpt-5-mini") {
        return Some(ModelPricing {
            input_per_million: 0.15,
            cache_read_per_million: 0.075,
            cache_write_per_million: 0.15,
            output_per_million: 0.60,
            reasoning_per_million: 0.60,
        });
    }
    if m.contains("gpt-4o") || m.contains("gpt-4.1") || m.contains("gpt-5") {
        return Some(ModelPricing {
            input_per_million: 2.50,
            cache_read_per_million: 1.25,
            cache_write_per_million: 2.50,
            output_per_million: 10.0,
            reasoning_per_million: 10.0,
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

/// Compute USD cost from token counts.
/// Per OpenTelemetry GenAI spec, `cache_read_tokens` is a subset of `input_tokens`.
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
    let uncached_input = input_tokens.saturating_sub(cache_read_tokens);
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
