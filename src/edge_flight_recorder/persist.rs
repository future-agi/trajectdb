//! Durable recorder state. A snapshot includes the actual TDFR bytes. A WAL
//! record refers to already-durable clips by id and carries only new bundles.
//! The version byte tells how the ACK history is stored: 1 for the complete
//! list, 3 for a reference to the list of the recorder state before the record.
//! Bytes 2 and 4 are reserved for the same two forms with a ring capture.
//! In-flight status is deliberately transient. Until ACK a clip is pending
//! again on every replay, including after a checkpoint taken during upload.
use super::*;
use crate::edge::{corrupt, too_large};

impl WireReader<'_> {
    fn flag(&mut self) -> Result<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(corrupt("invalid recorder flag")),
        }
    }
    fn ident(&mut self) -> Result<String> {
        self.read_str(MAX_IDENTIFIER_BYTES)
    }
    fn hash(&mut self) -> Result<[u8; 32]> {
        Ok(self.read_exact(32)?.try_into().unwrap())
    }
    fn size(&mut self) -> Result<usize> {
        usize::try_from(self.read_u64()?).map_err(|_| corrupt("invalid recorder size"))
    }
    fn count(&mut self, limit: usize) -> Result<usize> {
        let n = self.read_u32()? as usize;
        if n > limit || n > self.remaining() {
            return Err(corrupt("invalid recorder count"));
        }
        Ok(n)
    }
    fn condition(&mut self, depth: usize, left: &mut usize) -> Result<TriggerCondition> {
        if depth > MAX_TRIGGER_CONDITION_DEPTH || *left == 0 {
            return Err(corrupt("invalid condition tree"));
        }
        *left -= 1;
        use TriggerCondition::*;
        Ok(match self.read_u8()? {
            1 => HumanSteeringOverride {
                min_torque_nm: self.read_f64()?,
            },
            2 => HumanBrakeOverride {
                min_decel_mps2: self.read_f64()?,
            },
            3 => ShadowPolicyDivergence {
                min_l2: self.read_f64()?,
                consecutive_frames: self.read_u32()?,
            },
            4 => TimeToCollisionBelow {
                max_ttc_s: self.read_f64()?,
                min_ego_speed_mps: self.read_f64()?,
            },
            5 => VoiceBargeInBurst {
                count_in_window: self.read_u32()?,
                window_ms: self.read_i64()?,
            },
            6 => MetricThreshold {
                metric: self.ident()?,
                op: match self.read_u8()? {
                    0 => ThresholdOp::Gt,
                    1 => ThresholdOp::Ge,
                    2 => ThresholdOp::Lt,
                    3 => ThresholdOp::Le,
                    4 => ThresholdOp::Eq,
                    5 => ThresholdOp::Ne,
                    _ => return Err(corrupt("invalid threshold operator")),
                },
                value: self.read_f64()?,
            },
            tag @ (7 | 8) => {
                let mut children = Vec::new();
                for _ in 0..self.count(*left)? {
                    children.push(self.condition(depth + 1, left)?);
                }
                if tag == 7 {
                    CompoundAnd(children)
                } else {
                    CompoundOr(children)
                }
            }
            _ => return Err(corrupt("invalid condition")),
        })
    }
    fn policy(&mut self) -> Result<TriggerPolicy> {
        let policy_id = self.ident()?;
        let fleet_id = self.ident()?;
        let version = self.read_u64()?;
        let policy_hash = self.hash()?;
        let mut rules = Vec::new();
        for _ in 0..self.count(MAX_POLICY_RULES)? {
            let mut left = MAX_TRIGGER_CONDITION_NODES;
            rules.push(TriggerRule {
                rule_id: self.ident()?,
                condition: self.condition(1, &mut left)?,
                priority: self.read_u8()?,
                pre_trigger_ms: self.read_i64()?,
                post_trigger_ms: self.read_i64()?,
                cooldown_ms: self.read_i64()?,
                max_clips_per_hour: self.read_u32()?,
            });
        }
        let fleet_signature = self.flag()?.then(|| self.hash()).transpose()?;
        let signer_key_id = self.flag()?.then(|| self.ident()).transpose()?;
        let hybrid_pq_signature = if self.flag()? {
            #[cfg(not(target_arch = "wasm32"))]
            {
                Some(HybridPqSignature::from_bytes(&self.read_bytes(65536)?)?)
            }
            #[cfg(target_arch = "wasm32")]
            {
                return Err(corrupt("hybrid PQ unsupported on wasm32"));
            }
        } else {
            None
        };
        let policy = TriggerPolicy {
            policy_id,
            fleet_id,
            version,
            policy_hash,
            rules,
            fleet_signature,
            signer_key_id,
            hybrid_pq_signature,
        };
        policy.verify_integrity()?;
        Ok(policy)
    }

    fn clip(&mut self, clip_id: [u8; 32]) -> Result<FrozenClip> {
        let fleet_id = self.ident()?;
        let vehicle_or_node_id = self.ident()?;
        let policy_id = self.ident()?;
        let policy_version = self.read_u64()?;
        let primary_rule_id = self.ident()?;
        let mut trigger_rule_ids = Vec::new();
        for _ in 0..self.count(MAX_CLIP_TRIGGERS)? {
            trigger_rule_ids.push(self.ident()?);
        }
        let window_start_ms = self.read_i64()?;
        let window_end_ms = self.read_i64()?;
        let frame_count = self.read_u32()? as usize;
        if frame_count > MAX_CLIP_FRAMES {
            return Err(corrupt("invalid clip frame count"));
        }
        let raw_payload_bytes = self.size()?;
        let sealed_bytes =
            self.read_bytes(MAX_CLIP_BUNDLE_BYTES + TDFR_HEADER_BYTES + TDFR_TRAILER_BYTES + 16)?;
        if sealed_bytes.len() < TDFR_HEADER_BYTES + TDFR_TRAILER_BYTES
            || sealed_bytes[0..4] != TDFR_MAGIC
            || sealed_bytes[8..40] != clip_id
        {
            return Err(corrupt("invalid stored clip"));
        }
        let end = sealed_bytes.len() - TDFR_TRAILER_BYTES;
        if crc32c(&sealed_bytes[..end]).to_le_bytes() != sealed_bytes[end..] {
            return Err(corrupt("invalid stored clip CRC"));
        }
        let flags = u16::from_le_bytes(sealed_bytes[6..8].try_into().unwrap());
        Ok(FrozenClip {
            clip_id,
            fleet_id,
            vehicle_or_node_id,
            policy_id,
            policy_version,
            primary_rule_id,
            trigger_rule_ids,
            priority: sealed_bytes[48],
            triggered_at_ms: i64::from_le_bytes(sealed_bytes[40..48].try_into().unwrap()),
            window_start_ms,
            window_end_ms,
            frame_count,
            raw_payload_bytes,
            encrypted: flags & TDFR_FLAG_ENCRYPTED != 0,
            compressed: flags & TDFR_FLAG_LZ4 != 0,
            sealed_bytes,
        })
    }
}
fn count(out: &mut Vec<u8>, n: usize) -> Result<()> {
    out.extend_from_slice(
        &u32::try_from(n)
            .map_err(|_| too_large("recorder count overflow"))?
            .to_le_bytes(),
    );
    Ok(())
}
fn write_policy(out: &mut Vec<u8>, policy: &TriggerPolicy) -> Result<()> {
    write_str_u32(out, &policy.policy_id)?;
    write_str_u32(out, &policy.fleet_id)?;
    out.extend_from_slice(&policy.version.to_le_bytes());
    out.extend_from_slice(&policy.policy_hash);
    count(out, policy.rules.len())?;
    for rule in &policy.rules {
        rule.write_canonical(&mut |bytes| out.extend_from_slice(bytes));
    }
    out.push(policy.fleet_signature.is_some().into());
    if let Some(sig) = policy.fleet_signature {
        out.extend_from_slice(&sig);
    }
    out.push(policy.signer_key_id.is_some().into());
    if let Some(id) = &policy.signer_key_id {
        write_str_u32(out, id)?;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        out.push(policy.hybrid_pq_signature.is_some().into());
        if let Some(sig) = &policy.hybrid_pq_signature {
            write_bytes_u32(out, &sig.to_bytes()?)?;
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        if policy.hybrid_pq_signature.is_some() {
            return Err(corrupt("hybrid PQ unsupported on wasm32"));
        }
        out.push(0);
    }
    Ok(())
}
/// Encoded size of a clip body, without its id and reference flag.
fn clip_bytes(c: &FrozenClip) -> u64 {
    // Four length-prefixed strings, version, rule count, window,
    // frame count, raw payload length and sealed payload length.
    let fixed = 60
        + c.fleet_id.len()
        + c.vehicle_or_node_id.len()
        + c.policy_id.len()
        + c.primary_rule_id.len()
        + c.sealed_len();
    (fixed + c.trigger_rule_ids.iter().map(|id| 4 + id.len()).sum::<usize>()) as u64
}
fn write_clip(out: &mut Vec<u8>, clip: &FrozenClip) -> Result<()> {
    write_str_u32(out, &clip.fleet_id)?;
    write_str_u32(out, &clip.vehicle_or_node_id)?;
    write_str_u32(out, &clip.policy_id)?;
    out.extend_from_slice(&clip.policy_version.to_le_bytes());
    write_str_u32(out, &clip.primary_rule_id)?;
    count(out, clip.trigger_rule_ids.len())?;
    for rule in &clip.trigger_rule_ids {
        write_str_u32(out, rule)?;
    }
    out.extend_from_slice(&clip.window_start_ms.to_le_bytes());
    out.extend_from_slice(&clip.window_end_ms.to_le_bytes());
    count(out, clip.frame_count)?;
    out.extend_from_slice(&(clip.raw_payload_bytes as u64).to_le_bytes());
    write_bytes_u32(out, &clip.sealed_bytes)
}

impl EdgeFlightRecorder {
    // Measure policy, marks and clip IDs once per durable update.
    // Reference mode omits the clip bodies and the ACK list, so counting copies neither.
    pub(crate) fn durable_bytes(&self) -> Result<u64> {
        let mut header = self.encode_state(Some(self), true)?;
        let mut size = header.len() as u64;
        xchacha20::zeroize_bytes(&mut header);
        let q = &self.upload_queue;
        size += 32 * q.acked.order.len() as u64;
        for c in q.clips.iter().chain(&q.in_flight_clips) {
            size += clip_bytes(c);
        }
        Ok(size)
    }

    /// The value that [`Self::durable_bytes`] will have after `ack_uploaded(clip_id)`, for an id
    /// that is not acknowledged yet.
    pub(crate) fn durable_bytes_after_ack(&self, clip_id: &[u8; 32]) -> Result<u64> {
        let mut size = self.durable_bytes()?;
        let q = &self.upload_queue;
        if let Some(c) = q.clips.iter().chain(&q.in_flight_clips).find(|c| c.clip_id == *clip_id) {
            // The id and the reference flag go with the body.
            size -= 33 + clip_bytes(c);
        }
        if q.acked.order.len() < MAX_ACKED_CLIP_IDS {
            size += 32;
        }
        Ok(size)
    }

    pub(crate) fn has_durable_state(&self) -> bool {
        let q = &self.upload_queue;
        self.active_policy.is_some()
            || self.pinned_policy_auth.is_some()
            || !q.clips.is_empty()
            || !q.in_flight_clips.is_empty()
            || !q.acked.ids.is_empty()
            || self.config.max_ring_bytes != DEFAULT_MAX_RING_BYTES
            || self.config.max_ring_duration_ms != DEFAULT_MAX_RING_DURATION_MS
            || self.config.max_frozen_clips != DEFAULT_MAX_FROZEN_CLIPS
            || self.config.max_upload_queue_bytes != DEFAULT_MAX_UPLOAD_QUEUE_BYTES
            || self.config.vehicle_or_node_id != "node-0"
            || self.config.fleet_id != "default-fleet"
            || !self.config.compress_clips
    }
    pub(crate) fn encode_state(&self, prior: Option<&Self>, encrypted: bool) -> Result<Vec<u8>> {
        let acked = &self.upload_queue.acked;
        // Equal totals are not enough: an ACK for an unknown clip does not change the total.
        // An empty list is always written in full, which costs nothing and older readers accept.
        let acked_by_reference = !acked.order.is_empty()
            && prior.is_some_and(|p| Arc::ptr_eq(&p.upload_queue.acked, acked));
        let mut out = b"TEFR\x01".to_vec();
        if acked_by_reference {
            out[4] = 3;
        }
        let cfg = &self.config;
        write_str_u32(&mut out, &cfg.vehicle_or_node_id)?;
        write_str_u32(&mut out, &cfg.fleet_id)?;
        out.extend_from_slice(&(cfg.max_ring_bytes as u64).to_le_bytes());
        out.extend_from_slice(&cfg.max_ring_duration_ms.to_le_bytes());
        out.extend_from_slice(&(cfg.max_frozen_clips as u64).to_le_bytes());
        out.extend_from_slice(&(cfg.max_upload_queue_bytes as u64).to_le_bytes());
        out.push(cfg.compress_clips.into());
        out.push(self.active_policy.is_some().into());
        if let Some(policy) = &self.active_policy {
            write_policy(&mut out, policy)?;
        }
        count(&mut out, self.policy_high_water.len())?;
        let mut marks: Vec<(&str, u64)> = self
            .policy_high_water
            .iter()
            .map(|(id, v)| (id.as_str(), *v))
            .collect();
        marks.sort_unstable();
        for (id, v) in marks {
            write_str_u32(&mut out, id)?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        let q = &self.upload_queue;
        out.extend_from_slice(&q.acked_total.to_le_bytes());
        count(&mut out, q.acked.order.len())?;
        if !acked_by_reference {
            for id in &q.acked.order {
                out.extend_from_slice(id);
            }
        }
        count(&mut out, q.clips.len() + q.in_flight_clips.len())?;
        for clip in q.clips.iter().chain(&q.in_flight_clips) {
            out.extend_from_slice(&clip.clip_id);
            let known = prior.is_some_and(|p| {
                let q = &p.upload_queue;
                q.contains_pending(&clip.clip_id)
                    || (q.is_in_flight(&clip.clip_id)
                        && (q.in_flight_clips.len() == q.in_flight_ids.len()
                            || q.in_flight_clips.iter().any(|c| c.clip_id == clip.clip_id)))
            });
            out.push(known.into());
            if !known {
                write_clip(&mut out, clip)?;
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        match self.pinned_policy_auth.as_ref() {
            None => out.push(0),
            Some(PolicyAuthMode::HmacSharedSecret(k)) => {
                if !encrypted {
                    return Err(crate::edge::perm_denied(
                        "persistent HMAC policy authentication requires an encrypted edge database",
                    ));
                }
                out.push(1);
                write_bytes_u32(&mut out, k)?;
            }
            Some(PolicyAuthMode::HybridPqPublicKey(vk)) => {
                out.push(2);
                write_bytes_u32(&mut out, &vk.to_bytes())?;
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = encrypted;
            out.push(0);
        }
        Ok(out)
    }

    pub(crate) fn decode_state(
        bytes: &[u8],
        prior: Option<&Self>,
        encrypted: bool,
    ) -> Result<Self> {
        let mut r = WireReader::new(bytes);
        let acked_by_reference = match r.read_exact(5)? {
            b"TEFR\x01" => false,
            b"TEFR\x03" => true,
            _ => return Err(corrupt("invalid recorder state")),
        };
        let cfg = FlightRecorderConfig {
            vehicle_or_node_id: r.ident()?,
            fleet_id: r.ident()?,
            max_ring_bytes: r.size()?,
            max_ring_duration_ms: r.read_i64()?,
            max_frozen_clips: r.size()?,
            max_upload_queue_bytes: r.size()?,
            compress_clips: r.flag()?,
            encryption_key: prior.and_then(|p| p.config.encryption_key.clone()),
        };
        let mut rec = Self::new(cfg)?;
        if r.flag()? {
            rec.install_verified_policy(r.policy()?)?;
        }
        for _ in 0..r.count(bytes.len())? {
            let id = r.ident()?;
            let version = r.read_u64()?;
            if rec
                .policy_high_water_set(id, version)
                .is_some_and(|v| v != version)
            {
                return Err(corrupt("invalid policy watermark"));
            }
        }
        let q = &mut rec.upload_queue;
        q.acked_total = r.read_u64()?;
        if acked_by_reference {
            // Not `count`, which refuses a number above the remaining bytes: no ids follow here.
            let n = r.read_u32()? as usize;
            q.acked = prior
                .map(|p| &p.upload_queue.acked)
                .filter(|acked| acked.order.len() == n)
                .cloned()
                .ok_or_else(|| corrupt("unresolved recorder ACK reference"))?;
        } else {
            for _ in 0..r.count(MAX_ACKED_CLIP_IDS)? {
                q.record_acked(r.hash()?);
            }
        }
        for _ in 0..r.count(q.max_clips)? {
            let id = r.hash()?;
            let clip = if r.flag()? {
                let old = &prior
                    .ok_or_else(|| corrupt("snapshot clip reference"))?
                    .upload_queue;
                old.clips
                    .iter()
                    .chain(&old.in_flight_clips)
                    .find(|c| c.clip_id == id)
                    .cloned()
                    .ok_or_else(|| corrupt("unresolved WAL clip reference"))?
            } else {
                Arc::new(r.clip(id)?)
            };
            if !matches!(
                q.enqueue_shared(clip),
                EnqueueStatus::Enqueued { evicted: 0 }
            ) {
                return Err(corrupt("invalid recorder queue"));
            }
        }
        #[cfg(target_arch = "wasm32")]
        let _ = encrypted;
        match r.read_u8()? {
            0 => {}
            #[cfg(not(target_arch = "wasm32"))]
            1 if encrypted => {
                rec.pin_policy_auth(PolicyAuthMode::HmacSharedSecret(r.read_bytes(bytes.len())?))?
            }
            #[cfg(not(target_arch = "wasm32"))]
            2 => rec.pin_policy_auth(PolicyAuthMode::HybridPqPublicKey(
                HybridPqVerifyingKey::from_bytes(&r.read_bytes(65536)?)?,
            ))?,
            _ => return Err(corrupt("invalid persisted policy authentication mode")),
        }
        if r.remaining() != 0 {
            return Err(corrupt("trailing recorder bytes"));
        }
        Ok(rec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recorder_with_acks(ids: impl IntoIterator<Item = u8>) -> EdgeFlightRecorder {
        let mut rec = EdgeFlightRecorder::new(FlightRecorderConfig::default()).unwrap();
        for i in ids {
            rec.ack_uploaded([i; 32]);
        }
        rec
    }

    fn acks(rec: &EdgeFlightRecorder) -> Vec<[u8; 32]> {
        rec.upload_queue.acked.order.iter().copied().collect()
    }

    #[test]
    fn wal_state_references_the_ack_history_of_the_prior_recorder() {
        let a = recorder_with_acks(0..100);
        let full = a.encode_state(None, false).unwrap();
        let short = a.clone().encode_state(Some(&a), false).unwrap();
        assert!(full.starts_with(b"TEFR\x01"));
        assert!(short.starts_with(b"TEFR\x03"));
        assert_eq!(full.len() - short.len(), 3_200);

        let other = recorder_with_acks(100..200);
        let decoded = EdgeFlightRecorder::decode_state(&full, Some(&other), false).unwrap();
        assert_eq!(acks(&decoded), acks(&a));
        let decoded = EdgeFlightRecorder::decode_state(&short, Some(&a), false).unwrap();
        assert_eq!(acks(&decoded), acks(&a));
        assert!(acks(&a).iter().all(|id| decoded.upload_queue.is_acked(id)));

        let empty = recorder_with_acks([]);
        for prior in [None, Some(&empty)] {
            let err = EdgeFlightRecorder::decode_state(&short, prior, false).err().unwrap();
            assert_eq!(err.error_code(), "ERR_CORRUPTION");
        }
        assert_eq!(a.durable_bytes().unwrap(), a.encode_state(None, true).unwrap().len() as u64);

        // One more ACK, also for an unknown clip, needs the complete list again.
        let mut next = a.clone();
        next.ack_uploaded([200; 32]);
        let state = next.encode_state(Some(&a), false).unwrap();
        assert!(state.starts_with(b"TEFR\x01"));
        assert_eq!(acks(&EdgeFlightRecorder::decode_state(&state, Some(&a), false).unwrap()).len(), 101);

        // Without ACKs the record stays readable for the previous release.
        let state = empty.clone().encode_state(Some(&empty), false).unwrap();
        assert!(state.starts_with(b"TEFR\x01"));
        for byte in [2, 4] {
            let mut unknown = short.clone();
            unknown[4] = byte;
            assert!(EdgeFlightRecorder::decode_state(&unknown, Some(&a), true).is_err());
        }
    }

    #[test]
    fn ack_size_is_the_same_as_measuring_after_the_ack() {
        let mut queued = recorder_with_acks([]);
        let rule = TriggerRule {
            rule_id: "torque".into(),
            condition: TriggerCondition::HumanSteeringOverride { min_torque_nm: 4.0 },
            priority: 0,
            pre_trigger_ms: 1_000,
            post_trigger_ms: 1_000,
            cooldown_ms: 100,
            max_clips_per_hour: 60,
        };
        queued.deploy_trigger_policy(TriggerPolicy::new("p", 1, vec![rule]).unwrap()).unwrap();
        let frame = RecorderFrame::new(1_000, FrameModality::CanBus, vec![7; 64])
            .with_metric("steering_torque_nm", 7.8);
        assert_eq!(queued.ingest_frame(frame).unwrap().len(), 1);
        assert_eq!(queued.flush_pending_clips().unwrap().len(), 1);
        let clip_id = queued.upload_queue.clips[0].clip_id;
        let mut in_flight = queued.clone();
        assert_eq!(in_flight.drain_upload_batch(usize::MAX).len(), 1);
        let mut full = queued.clone();
        for i in 0..MAX_ACKED_CLIP_IDS as u32 {
            let mut id = [0xEE; 32];
            id[..4].copy_from_slice(&i.to_le_bytes());
            full.ack_uploaded(id);
        }
        let full_size = full.durable_bytes().unwrap();

        for (mut rec, id) in
            [(queued.clone(), clip_id), (in_flight, clip_id), (queued, [9; 32]), (full.clone(), [9; 32])]
        {
            let expected = rec.durable_bytes_after_ack(&id).unwrap();
            rec.ack_uploaded(id);
            assert_eq!(rec.durable_bytes().unwrap(), expected);
            assert_eq!(rec.encode_state(None, true).unwrap().len() as u64, expected);
        }
        assert_eq!(full.durable_bytes_after_ack(&[9; 32]).unwrap(), full_size);
    }
}
