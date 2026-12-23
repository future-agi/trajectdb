//! Forkable Trajectory Replay & Deterministic Tool Playback Cassette Builder.

use std::collections::BTreeMap;

use crate::codec::json::JsonValue;
use crate::error::{DbError, Result};
use crate::model::eval::{ReplayCheckpoint, ToolCassette};
use crate::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};
use crate::model::span::{ChatMessage, Span, SpanKind};
use crate::storage::merkle_dag::MerkleDagStore;

#[derive(Debug, Clone)]
pub struct ReplayPlan {
    pub checkpoint: ReplayCheckpoint,
    pub suggested_fork_trace_id: TraceId,
    pub reconstructed_messages: Vec<ChatMessage>,
    pub remaining_cassettes: Vec<ToolCassette>,
}

impl ReplayPlan {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "suggested_fork_trace_id".into(),
            JsonValue::String(self.suggested_fork_trace_id.to_hex()),
        );
        m.insert("checkpoint".into(), self.checkpoint.to_json());
        m.insert(
            "reconstructed_messages".into(),
            JsonValue::Array(self.reconstructed_messages.iter().map(|c| c.to_json()).collect()),
        );
        m.insert(
            "remaining_cassettes".into(),
            JsonValue::Array(self.remaining_cassettes.iter().map(|c| c.to_json()).collect()),
        );
        JsonValue::Object(m)
    }
}

/// Build a forkable replay checkpoint at `target_step` of a recorded trace.
/// Reconstructs conversation state from inline messages or the Merkle-DAG and packages tool cassettes
/// so an evaluation harness can deterministically replay from step `target_step` with a new prompt/model.
pub fn build_replay_plan(
    trace_id: TraceId,
    spans: Vec<Span>,
    target_step: u32,
    dag: &MerkleDagStore,
) -> Result<ReplayPlan> {
    let qctx = crate::query::executor::QueryExecutionContext::new(None, usize::MAX, None);
    build_replay_plan_with_ctx(trace_id, spans, target_step, dag, &qctx)
}

/// Build a forkable replay checkpoint while enforcing per-query deadline and memory budgets.
pub fn build_replay_plan_with_ctx(
    trace_id: TraceId,
    mut spans: Vec<Span>,
    target_step: u32,
    dag: &MerkleDagStore,
    qctx: &crate::query::executor::QueryExecutionContext,
) -> Result<ReplayPlan> {
    qctx.check()?;
    if spans.is_empty() {
        return Err(DbError::NotFound(format!("trace {}", trace_id.to_hex())));
    }
    spans.sort_by(|a, b| a.start_ns.cmp(&b.start_ns).then_with(|| a.step_index.cmp(&b.step_index)));
    qctx.check()?;

    // Find the span at or closest before `target_step`
    let target_span_id = spans
        .iter()
        .rev()
        .find(|s| s.step_index <= target_step)
        .unwrap_or(&spans[0])
        .span_id;

    // Pick the latest conversation across both storage forms, not the latest tool span.
    let prompt = spans.iter_mut().rev().find(|s| {
        s.step_index <= target_step && (s.context_dag_head.is_some() || !s.input_messages.is_empty())
    });
    let dag_head = prompt.as_ref().and_then(|s| s.context_dag_head);
    let reconstructed_messages = match prompt {
        Some(s) if !s.input_messages.is_empty() => std::mem::take(&mut s.input_messages),
        _ => match dag_head {
            Some(head) => dag.reconstruct_messages(head)?,
            None => Vec::new(),
        },
    };
    let msg_bytes: usize = reconstructed_messages
        .iter()
        .map(|m| m.role.len() + m.content.len() + 64)
        .sum();
    qctx.reserve_memory(msg_bytes)?;

    // Extract tool cassettes across the trace
    let mut prior_cassettes = Vec::new();
    let mut remaining_cassettes = Vec::new();
    for (idx, s) in spans.iter().enumerate() {
        if idx.is_multiple_of(256) {
            qctx.check()?;
        }
        if matches!(s.kind, SpanKind::Tool | SpanKind::Mcp) && !s.tool_name.is_empty() {
            let args_text = if s.tool_args.is_empty() {
                match s.tool_args_ref {
                    Some(h) => {
                        let b = dag
                            .read_blob(h)
                            .map_err(crate::engine::map_replicated_hydration_error)?;
                        String::from_utf8_lossy(&b).into_owned()
                    }
                    None => String::new(),
                }
            } else {
                s.tool_args.clone()
            };
            let result_text = if s.tool_result.is_empty() {
                match s.tool_result_ref {
                    Some(h) => {
                        let b = dag
                            .read_blob(h)
                            .map_err(crate::engine::map_replicated_hydration_error)?;
                        String::from_utf8_lossy(&b).into_owned()
                    }
                    None => String::new(),
                }
            } else {
                s.tool_result.clone()
            };
            qctx.reserve_memory(s.tool_name.len() + args_text.len() + result_text.len() + 128)?;
            let cassette = ToolCassette {
                step_index: s.step_index,
                tool_name: s.tool_name.clone(),
                args_hash: s.tool_args_ref.unwrap_or_else(|| Hash256::of(args_text.as_bytes())),
                args_text,
                result_text,
                status: s.status,
                duration_ns: s.duration_ns(),
            };
            if s.step_index <= target_step {
                prior_cassettes.push(cassette);
            } else {
                remaining_cassettes.push(cassette);
            }
        }
    }
    qctx.check()?;

    let checkpoint = ReplayCheckpoint {
        checkpoint_id: format!("cp_{}", SpanId::new_random().to_hex()),
        trace_id,
        span_id: target_span_id,
        step_index: target_step,
        context_dag_head: dag_head,
        env_state_ref: None,
        scratchpad_ref: None,
        cassettes: prior_cassettes,
        created_ns: now_unix_nanos(),
    };

    Ok(ReplayPlan {
        checkpoint,
        suggested_fork_trace_id: TraceId::new_random(),
        reconstructed_messages,
        remaining_cassettes,
    })
}
