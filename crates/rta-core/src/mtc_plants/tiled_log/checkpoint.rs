use super::*;

/// Formats a 0-based tile index `N` into the `C2SP tlog-tiles@v1.0.0` decimal directory path:
/// `0 -> "000"`, `67 -> "067"`, `1234067 -> "x001/x234/067"`.
pub fn format_c2sp_tile_index_path(mut tile_index: u64) -> String {
    let mut groups = Vec::with_capacity(4);
    groups.push(format!("{:03}", tile_index % 1_000));
    tile_index /= 1_000;
    while tile_index > 0 {
        groups.push(format!("x{:03}", tile_index % 1_000));
        tile_index /= 1_000;
    }
    groups.reverse();
    groups.join("/")
}

/// Formats a full or partial hash tile relative URL/file path (`tile/<L>/<N>` or `tile/<L>/<N>.p/<W>`).
pub fn format_c2sp_hash_tile_path(
    level: u8,
    tile_index: u64,
    partial_width: Option<u16>,
) -> String {
    let idx = format_c2sp_tile_index_path(tile_index);
    match partial_width {
        None | Some(256) => format!("tile/{level}/{idx}"),
        Some(w) => format!("tile/{level}/{idx}.p/{w}"),
    }
}

/// Formats a full or partial entry-bundle relative URL/file path (`tile/entries/<N>` or `tile/entries/<N>.p/<W>`).
pub fn format_c2sp_entry_bundle_path(tile_index: u64, partial_width: Option<u16>) -> String {
    let idx = format_c2sp_tile_index_path(tile_index);
    match partial_width {
        None | Some(256) => format!("tile/entries/{idx}"),
        Some(w) => format!("tile/entries/{idx}.p/{w}"),
    }
}

/// Parsed `C2SP tlog-tiles` relative path request (`tile/...`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum C2spTileRequest {
    HashTile {
        level: u8,
        tile_index: u64,
        /// `None` => full tile (`256`); `Some(w)` => partial tile (`1 <= w <= 255`).
        partial_width: Option<u16>,
    },
    EntryBundle {
        tile_index: u64,
        partial_width: Option<u16>,
    },
}

/// Strictly parses a `C2SP tlog-tiles@v1.0.0` relative path under `<log_prefix>/`.
pub fn parse_c2sp_tile_rel_path(rel_path: &str) -> Result<C2spTileRequest, String> {
    let rest = rel_path
        .strip_prefix("tile/")
        .ok_or_else(|| "TILE_PATH_MUST_START_WITH_TILE_SLASH".to_string())?;
    let (head, tail) = rest
        .split_once('/')
        .ok_or_else(|| "MALFORMED_C2SP_TILE_PATH".to_string())?;
    let (tile_index, partial_width) = parse_c2sp_index_and_partial(tail)?;
    if head == "entries" {
        Ok(C2spTileRequest::EntryBundle {
            tile_index,
            partial_width,
        })
    } else {
        if head.len() > 1 && head.starts_with('0') {
            return Err("NON_CANONICAL_TILE_LEVEL".into());
        }
        let level: u8 = head
            .parse()
            .map_err(|_| "INVALID_C2SP_TILE_LEVEL".to_string())?;
        if level > 6 {
            return Err("C2SP_TILE_LEVEL_EXCEEDS_UINT48_HEIGHT".into());
        }
        Ok(C2spTileRequest::HashTile {
            level,
            tile_index,
            partial_width,
        })
    }
}

fn parse_c2sp_index_and_partial(s: &str) -> Result<(u64, Option<u16>), String> {
    let (idx_part, partial_width) = if let Some((lhs, rhs)) = s.split_once(".p/") {
        if rhs.is_empty() || (rhs.len() > 1 && rhs.starts_with('0')) {
            return Err("NON_CANONICAL_PARTIAL_TILE_WIDTH".into());
        }
        let w: u16 = rhs
            .parse()
            .map_err(|_| "INVALID_PARTIAL_TILE_WIDTH".to_string())?;
        if !(1..=255).contains(&w) {
            return Err("PARTIAL_TILE_WIDTH_MUST_BE_1_TO_255".into());
        }
        (lhs, Some(w))
    } else {
        (s, None)
    };

    let segs: Vec<&str> = idx_part.split('/').collect();
    if segs.is_empty() {
        return Err("EMPTY_TILE_INDEX_PATH".into());
    }
    let mut acc = 0u64;
    for (i, seg) in segs.iter().enumerate() {
        let is_last = i + 1 == segs.len();
        let digits = if is_last {
            if seg.len() != 3 || !seg.bytes().all(|b| b.is_ascii_digit()) {
                return Err("INVALID_FINAL_TILE_INDEX_SEGMENT".into());
            }
            *seg
        } else {
            let d = seg
                .strip_prefix('x')
                .ok_or_else(|| "INTERMEDIATE_TILE_SEGMENT_MISSING_X_PREFIX".to_string())?;
            if d.len() != 3 || !d.bytes().all(|b| b.is_ascii_digit()) {
                return Err("INVALID_INTERMEDIATE_TILE_SEGMENT".into());
            }
            if i == 0 && d == "000" {
                return Err("NON_MINIMAL_LEADING_X000_TILE_SEGMENT".into());
            }
            d
        };
        let val: u64 = digits.parse().unwrap();
        acc = acc
            .checked_mul(1_000)
            .and_then(|v| v.checked_add(val))
            .ok_or("TILE_INDEX_OVERFLOW_U64")?;
    }
    let max_tile_index = MTC_MAX_TREE_SIZE / (MTC_TILE_WIDTH as u64);
    if acc > max_tile_index {
        return Err("TILE_INDEX_EXCEEDS_UINT48_TREE_DOMAIN".into());
    }
    Ok((acc, partial_width))
}

/// Computes the deterministic 4-byte `c2sp.org/signed-note` key identifier binding the cosigner's
/// name, PQ key-type byte (`0x06` for `ML-DSA-44` per `c2sp.org/tlog-checkpoint@v1.1.0`, `0x65`
/// for `ML-DSA-65`), and raw public key bytes:
/// `SHA-256(cosigner_name || "\n" || [alg_type_byte] || raw_public_key)[0..4]` (`M03`, `MT-08`).
pub fn compute_c2sp_cosigner_key_id(
    cosigner_name: &str,
    alg: MtcCosignerSigAlg,
    raw_public_key: &[u8],
) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(cosigner_name.as_bytes());
    h.update(b"\n");
    h.update([alg.c2sp_note_type_byte()]);
    h.update(raw_public_key);
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

/// Per-cosigner `c2sp.org/signed-note` witness metadata (`key_id` + independent witness timestamp; `MT-08`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcSignedNoteMeta {
    #[cbor(key = 1)]
    pub cosigner_id: TrustAnchorId,
    #[cbor(key = 2)]
    pub key_id: ByteArray<4>,
    #[cbor(key = 3)]
    pub timestamp_unix: u64,
}

/// Aligned subtree descriptor `(start, end, subtree_hash)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct AlignedSubtreeDigest {
    #[cbor(key = 1)]
    pub start: u64,
    #[cbor(key = 2)]
    pub end: u64,
    #[cbor(key = 3)]
    pub subtree_hash: ByteArray<32>,
}

/// Published checkpoint & batch covering-subtree cosignature bundle (`draft-09` §5.3 & §6.3).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcCheckpoint {
    #[cbor(key = 1)]
    pub ca_id: TrustAnchorId,
    #[cbor(key = 2)]
    pub log_number: u16,
    #[cbor(key = 3)]
    pub timestamp_unix: u64,
    #[cbor(key = 4)]
    pub prev_tree_size: u64,
    #[cbor(key = 5)]
    pub tree_size: u64,
    #[cbor(key = 6)]
    pub root_hash: ByteArray<32>,
    #[cbor(key = 7)]
    pub left_covering: AlignedSubtreeDigest,
    #[cbor(key = 8)]
    pub right_covering: AlignedSubtreeDigest,
    /// Full-tree checkpoint signatures (`timestamp > 0, start = 0, end = tree_size`).
    #[cbor(key = 9)]
    pub checkpoint_signatures: Vec<MtcCosignature>,
    /// Standalone certificate subtree cosignatures (`timestamp == 0`) for `left_covering`.
    #[cbor(key = 10)]
    pub left_subtree_signatures: Vec<MtcCosignature>,
    /// Standalone certificate subtree cosignatures (`timestamp == 0`) for `right_covering`.
    #[cbor(key = 11)]
    pub right_subtree_signatures: Vec<MtcCosignature>,
    /// Per-cosigner PK-bound 4-byte `signed-note` key IDs and witness timestamps (`MT-08`).
    #[cbor(key = 12)]
    #[serde(default)]
    pub checkpoint_note_meta: Vec<MtcSignedNoteMeta>,
}

impl MtcCheckpoint {
    pub(crate) fn validate_covering_ranges(&self) -> Result<(), String> {
        let expected = find_covering_subtrees(self.prev_tree_size, self.tree_size)?;
        let actual = (
            (self.left_covering.start, self.left_covering.end),
            (self.right_covering.start, self.right_covering.end),
        );
        if actual != expected {
            return Err("CORRUPT_CHECKPOINT_COVERING_SUBTREE_BOUNDS".into());
        }
        Ok(())
    }

    /// Each nonempty covering subtree needs its own quorum over timestamp zero,
    /// even when its range coincides with the timestamped full-tree checkpoint.
    pub fn verify_quorum(&self, ctx: &MtcVerifierContext) -> Result<(), String> {
        if self.ca_id != ctx.ca_id
            || !ctx.track.allows_log_number(self.log_number)
            || self.timestamp_unix == 0
            || self.tree_size == 0
        {
            return Err("LANDMARK_CHECKPOINT_TRUST_MISMATCH".into());
        }
        self.validate_covering_ranges()?;
        let log_id = self.ca_id.issuance_log_id(self.log_number)?;
        let origin = log_id.to_mtc_origin_string()?;
        let minimum = match ctx.track {
            MtcCaTrack::TrackAPublicWebPki => 2,
            MtcCaTrack::TrackBSovereignAgent => 1,
        }
        .max(ctx.policy.min_independent_mirror_orgs);

        let verify_subtree_quorum = |sigs: &[MtcCosignature],
                                     sub: AlignedSubtreeDigest,
                                     use_note_ts: bool|
         -> Result<(), String> {
            if sub.start == sub.end {
                return if sigs.is_empty() && *sub.subtree_hash == EMPTY_TREE_SHA256 {
                    Ok(())
                } else {
                    Err("CORRUPT_EMPTY_CHECKPOINT_COVERING_SUBTREE".into())
                };
            }
            if !sigs.is_sorted_by(|a, b| {
                crate::mtc_plants::compare_cosigner_ids(a.cosigner_id.as_bytes(), b.cosigner_id.as_bytes())
                    .is_lt()
            }) {
                return Err("CHECKPOINT_COSIGNER_IDS_NOT_STRICTLY_INCREASING".into());
            }
            let mut ca = false;
            let mut orgs = std::collections::BTreeSet::new();
            for sig in sigs {
                let Some(key) = ctx.prepared_cosigner(sig.cosigner_id.as_bytes()) else {
                    continue;
                };
                let timestamp = if !use_note_ts {
                    0
                } else if self.checkpoint_note_meta.is_empty() {
                    self.timestamp_unix
                } else {
                    let meta = self
                        .checkpoint_note_meta
                        .iter()
                        .find(|m| m.cosigner_id == sig.cosigner_id)
                        .ok_or("MISSING_CHECKPOINT_NOTE_KEY_ID_META")?;
                    if *meta.key_id != key.kid
                        || meta.timestamp_unix == 0
                        || (key.key.is_ca_cosigner && meta.timestamp_unix != self.timestamp_unix)
                        || meta.timestamp_unix.abs_diff(self.timestamp_unix)
                            > MIRROR_MAX_CLOCK_SKEW_SECS
                    {
                        return Err("INVALID_CHECKPOINT_NOTE_META".into());
                    }
                    meta.timestamp_unix
                };
                let target = CosignedSubtree {
                    cosigner_id: sig.cosigner_id.clone(),
                    timestamp,
                    log_id: log_id.clone(),
                    start: sub.start,
                    end: sub.end,
                    subtree_hash: *sub.subtree_hash,
                };
                if key.verify(&target, &origin, &sig.signature) {
                    if key.key.is_ca_cosigner {
                        ca = true;
                    } else {
                        orgs.insert(key.key.operator_org_id.as_str());
                    }
                }
            }
            if !ca || orgs.len() < minimum {
                return Err("LANDMARK_CHECKPOINT_MISSING_REQUIRED_COSIGNER_QUORUM".into());
            }
            Ok(())
        };
        verify_subtree_quorum(
            &self.checkpoint_signatures,
            AlignedSubtreeDigest {
                start: 0,
                end: self.tree_size,
                subtree_hash: self.root_hash,
            },
            true,
        )?;
        verify_subtree_quorum(&self.left_subtree_signatures, self.left_covering, false)?;
        verify_subtree_quorum(&self.right_subtree_signatures, self.right_covering, false)
    }

    /// Records the PK-bound 4-byte `c2sp.org/signed-note` key ID and witness timestamp for a cosigner (`MT-08`).
    pub fn record_cosigner_note_meta(
        &mut self,
        cosigner_id: TrustAnchorId,
        alg: MtcCosignerSigAlg,
        raw_pk: &[u8],
        witness_timestamp_unix: u64,
    ) -> Result<(), String> {
        let cname = cosigner_id.to_mtc_origin_string()?;
        let kid = compute_c2sp_cosigner_key_id(&cname, alg, raw_pk);
        if let Some(existing) = self
            .checkpoint_note_meta
            .iter_mut()
            .find(|m| m.cosigner_id == cosigner_id)
        {
            existing.key_id = ByteArray::new(kid);
            existing.timestamp_unix = witness_timestamp_unix;
        } else {
            self.checkpoint_note_meta.push(MtcSignedNoteMeta {
                cosigner_id,
                key_id: ByteArray::new(kid),
                timestamp_unix: witness_timestamp_unix,
            });
        }
        Ok(())
    }

    /// Returns `true` iff `checkpoint_signatures` is non-empty and every signature has a recorded
    /// PK-bound `MtcSignedNoteMeta` entry (`M03`, `R2-MT-05`).
    pub fn has_complete_note_meta(&self) -> bool {
        !self.checkpoint_signatures.is_empty()
            && self.checkpoint_signatures.iter().all(|cs| {
                self.checkpoint_note_meta
                    .iter()
                    .any(|m| m.cosigner_id == cs.cosigner_id)
            })
    }

    /// Formats the `c2sp.org/tlog-checkpoint` + `c2sp.org/signed-note` text document (`M03`, `M07`, `MT-08`, `R2-MT-05`):
    /// - 3-line body: `<origin>\n<tree_size>\n<base64(root_hash)>\n`
    /// - Blank line separator `\n`
    /// - Standard `signed-note` signature lines:
    ///   `— <signer_name> <base64(key_id_4B || witness_timestamp_u64_be || signature_bytes)>\n`
    ///
    /// Fails closed with `MISSING_CHECKPOINT_NOTE_KEY_ID_META` if any cosigner signature lacks
    /// public-key-bound `checkpoint_note_meta` (never falls back to hashing an empty public key).
    pub fn to_c2sp_checkpoint_text(&self) -> Result<String, String> {
        let log_id = self.ca_id.issuance_log_id(self.log_number)?;
        let origin = log_id.to_mtc_origin_string()?;
        let root_b64 = BASE64_STD.encode(*self.root_hash);
        let mut text = format!("{origin}\n{}\n{root_b64}\n", self.tree_size);
        if !self.checkpoint_signatures.is_empty() {
            text.push('\n');
            for cs in &self.checkpoint_signatures {
                let cname = cs.cosigner_id.to_mtc_origin_string()?;
                let meta = self
                    .checkpoint_note_meta
                    .iter()
                    .find(|m| m.cosigner_id == cs.cosigner_id)
                    .ok_or_else(|| format!("MISSING_CHECKPOINT_NOTE_KEY_ID_META: {cname}"))?;
                let key_id = *meta.key_id;
                let ts = meta.timestamp_unix;
                let mut raw_sig = Vec::with_capacity(4 + 8 + cs.signature.len());
                raw_sig.extend_from_slice(&key_id);
                raw_sig.extend_from_slice(&ts.to_be_bytes());
                raw_sig.extend_from_slice(&cs.signature);
                let sig_b64 = BASE64_STD.encode(&raw_sig);
                text.push_str(&format!("— {cname} {sig_b64}\n"));
            }
        }
        Ok(text)
    }

    /// Strictly parses and cryptographically verifies a `c2sp.org/signed-note` MTC checkpoint
    /// against `ctx`'s CA Trust Anchor and independent Mirror Cosigner quorum policy (`M01`, `M07`, `MT-08`).
    /// Returns `(tree_size, root_hash, min_verified_witness_timestamp_unix)`.
    pub fn parse_and_verify_c2sp_signed_note(
        text: &str,
        ctx: &MtcVerifierContext,
        expected_log_number: u16,
    ) -> Result<(u64, [u8; 32], u64), String> {
        if !text.ends_with('\n') || text.contains('\r') {
            return Err("INVALID_SIGNED_NOTE_NEWLINE_TERMINATION".into());
        }
        let Some((note_body, sig_block)) = text.split_once("\n\n") else {
            return Err("UNSIGNED_C2SP_CHECKPOINT_NOTE".into());
        };
        let body_lines: Vec<&str> = note_body.split('\n').collect();
        if body_lines.len() != 3 {
            return Err("INVALID_C2SP_CHECKPOINT_BODY_LINE_COUNT".into());
        }
        let expected_log_id = ctx.ca_id.issuance_log_id(expected_log_number)?;
        let expected_origin = expected_log_id.to_mtc_origin_string()?;
        if body_lines[0] != expected_origin {
            return Err(format!(
                "CHECKPOINT_ORIGIN_MISMATCH: expected '{}', got '{}'",
                expected_origin, body_lines[0]
            ));
        }
        let size_s = body_lines[1];
        if size_s.is_empty() || (size_s.len() > 1 && size_s.starts_with('0')) {
            return Err("NON_CANONICAL_CHECKPOINT_TREE_SIZE".into());
        }
        let tree_size: u64 = size_s
            .parse()
            .map_err(|_| "INVALID_CHECKPOINT_TREE_SIZE".to_string())?;
        if tree_size > MTC_MAX_TREE_SIZE {
            return Err("CHECKPOINT_TREE_SIZE_EXCEEDS_UINT48".into());
        }
        let root_vec = BASE64_STD
            .decode(body_lines[2])
            .map_err(|_| "INVALID_CHECKPOINT_ROOT_BASE64".to_string())?;
        let root_hash: [u8; 32] = root_vec
            .try_into()
            .map_err(|_| "INVALID_CHECKPOINT_ROOT_HASH_LEN".to_string())?;

        let sig_block_trimmed = sig_block
            .strip_suffix('\n')
            .ok_or("EMPTY_SIGNED_NOTE_SIGNATURE_BLOCK")?;
        if sig_block_trimmed.is_empty() {
            return Err("EMPTY_SIGNED_NOTE_SIGNATURE_BLOCK".into());
        }

        let mut ca_timestamps: Vec<u64> = Vec::new();
        let mut verified_mirrors: Vec<(String, u64)> = Vec::new();
        // Per `c2sp.org/signed-note@v1.1.0`, lines are uniquely keyed by `(signer_name, key_id_4b)`
        // so the same cosigner can co-sign under an old and rotated key during key rollover (`M03`).
        let mut seen_signer_key_ids: std::collections::BTreeSet<(Vec<u8>, [u8; 4])> =
            std::collections::BTreeSet::new();
        let mut verified_cosigner_ids: std::collections::BTreeSet<Vec<u8>> =
            std::collections::BTreeSet::new();
        let mut mismatched_trusted_cosigners: std::collections::BTreeSet<Vec<u8>> =
            std::collections::BTreeSet::new();
        let mut saw_skewed_mirror_ts = false;

        for line in sig_block_trimmed.split('\n') {
            let Some(rest) = line.strip_prefix("— ") else {
                return Err("MALFORMED_SIGNED_NOTE_SIGNATURE_PREFIX".into());
            };
            let Some((signer_name, b64_blob)) = rest.split_once(' ') else {
                return Err("MALFORMED_SIGNED_NOTE_SIGNATURE_COLUMNS".into());
            };
            if signer_name.is_empty() || b64_blob.is_empty() || b64_blob.contains(' ') {
                return Err("SIGNED_NOTE_EXTRA_SIGNATURE_COLUMNS_FORBIDDEN".into());
            }
            let raw = BASE64_STD
                .decode(b64_blob)
                .map_err(|_| "INVALID_SIGNED_NOTE_SIGNATURE_BASE64".to_string())?;
            if raw.len() <= 12 {
                return Err("TRUNCATED_SIGNED_NOTE_COSIGNATURE_BLOB".into());
            }
            let key_id: [u8; 4] = raw[0..4].try_into().unwrap();
            let Some(dotted) = signer_name.strip_prefix(crate::mtc_plants::MTC_PEN_ORIGIN_PREFIX) else {
                continue;
            };
            let Ok(cosigner_id) = TrustAnchorId::from_dotted_ascii(dotted) else {
                continue;
            };
            let cid_bytes = cosigner_id.as_bytes().to_vec();
            if !seen_signer_key_ids.insert((cid_bytes.clone(), key_id)) {
                return Err("DUPLICATE_COSIGNER_KEY_ID_LINE_IN_SIGNED_NOTE".into());
            }
            let Some(prepared) = ctx.prepared_cosigner(&cid_bytes) else {
                continue;
            };
            let trusted = &prepared.key;
            if signer_name != prepared.name || key_id != prepared.kid {
                // Could be a rotated key line for the same cosigner; track mismatch and continue.
                mismatched_trusted_cosigners.insert(cid_bytes);
                continue;
            }
            let ts = u64::from_be_bytes(raw[4..12].try_into().unwrap());
            if ts == 0 {
                return Err("CHECKPOINT_COSIGNATURE_TIMESTAMP_MUST_BE_NONZERO".into());
            }
            let sig_bytes = &raw[12..];
            let target = CosignedSubtree {
                cosigner_id: trusted.cosigner_id.clone(),
                timestamp: ts,
                log_id: expected_log_id.clone(),
                start: 0,
                end: tree_size,
                subtree_hash: root_hash,
            };
            if prepared.verify(&target, &expected_origin, sig_bytes) {
                verified_cosigner_ids.insert(cid_bytes);
                if trusted.is_ca_cosigner {
                    ca_timestamps.push(ts);
                } else {
                    verified_mirrors.push((trusted.operator_org_id.clone(), ts));
                }
            }
        }

        let ca_ok = !ca_timestamps.is_empty();
        let mut mirror_orgs = std::collections::BTreeSet::new();
        let mut min_ts = u64::MAX;
        if ca_ok {
            for &cts in &ca_timestamps {
                min_ts = min_ts.min(cts);
            }
            for (org, ts) in verified_mirrors {
                if ca_timestamps
                    .iter()
                    .any(|&cts| ts.abs_diff(cts) <= MIRROR_MAX_CLOCK_SKEW_SECS)
                {
                    min_ts = min_ts.min(ts);
                    mirror_orgs.insert(org);
                } else {
                    saw_skewed_mirror_ts = true;
                }
            }
        } else if !ctx.policy.require_ca_cosigner {
            if let Some(first_ts) = verified_mirrors.first().map(|(_, ts)| *ts) {
                for (org, ts) in verified_mirrors {
                    if ts.abs_diff(first_ts) <= MIRROR_MAX_CLOCK_SKEW_SECS {
                        min_ts = min_ts.min(ts);
                        mirror_orgs.insert(org);
                    } else {
                        saw_skewed_mirror_ts = true;
                    }
                }
            }
        }

        let ca_satisfied = !ctx.policy.require_ca_cosigner || ca_ok;
        if !ca_satisfied || mirror_orgs.len() < ctx.policy.min_independent_mirror_orgs {
            if saw_skewed_mirror_ts {
                return Err("CHECKPOINT_WITNESS_TIMESTAMP_SKEW_EXCEEDED".into());
            }
            if mismatched_trusted_cosigners
                .iter()
                .any(|cid| !verified_cosigner_ids.contains(cid))
            {
                return Err("SIGNED_NOTE_KEY_ID_MISMATCH".into());
            }
            return Err(format!(
                "CHECKPOINT_QUORUM_INSUFFICIENT: ca_ok={ca_ok}, verified_mirror_orgs={}/{}",
                mirror_orgs.len(),
                ctx.policy.min_independent_mirror_orgs
            ));
        }
        Ok((
            tree_size,
            root_hash,
            if min_ts == u64::MAX { 0 } else { min_ts },
        ))
    }

    /// Selects the covering subtree & cosignatures for an entry `index` in `[prev_tree_size, tree_size)`.
    pub fn covering_for_index(
        &self,
        index: u64,
    ) -> Option<(AlignedSubtreeDigest, &[MtcCosignature])> {
        if index >= self.left_covering.start && index < self.left_covering.end {
            Some((self.left_covering, &self.left_subtree_signatures))
        } else if index >= self.right_covering.start && index < self.right_covering.end {
            Some((self.right_covering, &self.right_subtree_signatures))
        } else {
            None
        }
    }
}

/// Single Landmark entry in an issuance log's append-only Landmark sequence (`draft-09` §6.4.1).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcLandmarkRecord {
    #[cbor(key = 1)]
    pub landmark_number: u64,
    #[cbor(key = 2)]
    pub tree_size: u64,
    #[cbor(key = 3)]
    pub expiry_unix: u64,
    #[cbor(key = 4)]
    pub left_subtree: AlignedSubtreeDigest,
    #[cbor(key = 5)]
    pub right_subtree: AlignedSubtreeDigest,
}

impl MtcLandmarkRecord {
    /// Landmark zero (`L = 0, tree_size = 0, expiry = 0, subtrees = [0, 0), [0, 0)`; `draft-09` §6.4.1).
    pub fn landmark_zero() -> Self {
        let empty = AlignedSubtreeDigest {
            start: 0,
            end: 0,
            subtree_hash: ByteArray::new(EMPTY_TREE_SHA256),
        };
        Self {
            landmark_number: 0,
            tree_size: 0,
            expiry_unix: 0,
            left_subtree: empty,
            right_subtree: empty,
        }
    }

    #[inline]
    pub const fn is_active(&self, now_unix: u64) -> bool {
        self.landmark_number > 0 && self.expiry_unix > now_unix
    }
}

/// Append-only Landmark sequence & `c2sp.org/mtc-tlog` `landmarks` publisher (`draft-09` §6.4.1–§6.4.4).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcLandmarkBundle {
    #[cbor(key = 1)]
    pub log_number: u16,
    /// Consecutively numbered landmarks starting at `records[0] == Landmark 0`.
    #[cbor(key = 2)]
    pub records: Vec<MtcLandmarkRecord>,
}

impl MtcLandmarkBundle {
    pub fn new(log_number: u16) -> Self {
        Self {
            log_number,
            records: vec![MtcLandmarkRecord::landmark_zero()],
        }
    }

    #[inline]
    pub fn latest_landmark_number(&self) -> u64 {
        (self.records.len().saturating_sub(1)) as u64
    }

    #[inline]
    pub fn latest_tree_size(&self) -> u64 {
        self.records.last().map_or(0, |r| r.tree_size)
    }

    /// Exports all active landmark subtrees (`expiry_unix > now_unix`) for relying-party verification.
    pub fn active_trusted_subtrees(&self, now_unix: u64) -> Vec<TrustedLandmarkSubtree> {
        let mut out = Vec::new();
        let first = self.records.partition_point(|r| r.expiry_unix <= now_unix);
        for rec in &self.records[first..] {
            if !rec.is_active(now_unix) {
                continue;
            }
            for sub in [rec.left_subtree, rec.right_subtree] {
                if sub.start < sub.end {
                    out.push(TrustedLandmarkSubtree {
                        log_number: self.log_number,
                        landmark_number: rec.landmark_number,
                        start: sub.start,
                        end: sub.end,
                        subtree_hash: *sub.subtree_hash,
                        expiry_unix: rec.expiry_unix,
                    });
                }
            }
        }
        out
    }

    /// Selects the lowest-numbered Landmark `L` with `L.tree_size > index` and returns
    /// `(landmark_number, covering_subtree)` per `draft-09` §6.4.4.
    pub fn select_landmark_subtree_for_index(
        &self,
        index: u64,
    ) -> Option<(u64, AlignedSubtreeDigest)> {
        let pos = self.records.partition_point(|r| r.tree_size <= index);
        let rec = self.records.get(pos)?;
        [rec.left_subtree, rec.right_subtree]
            .into_iter()
            .find(|s| (s.start..s.end).contains(&index))
            .map(|s| (rec.landmark_number, s))
    }

    /// Formats the `c2sp.org/mtc-tlog` `landmarks` document.
    pub fn encode_c2sp_landmarks_text(&self, now_unix: u64) -> String {
        let latest = self.latest_landmark_number();
        let mut out = format!("{latest}\n");
        for rec in self.records.iter().rev() {
            out.push_str(&format!("{} {}\n", rec.tree_size, rec.expiry_unix));
            if !rec.is_active(now_unix) {
                break;
            }
        }
        out
    }

    /// Strictly parses and validates a `c2sp.org/mtc-tlog` `landmarks` text document at `now_unix` (`M15`).
    pub fn decode_c2sp_landmarks_text(
        text: &str,
        now_unix: u64,
    ) -> Result<Vec<(u64, u64, u64)>, String> {
        if text.is_empty() || !text.ends_with('\n') || text.contains('\r') {
            return Err("INVALID_C2SP_LANDMARKS_NEWLINE_FORMAT".into());
        }
        let parse_strict_u64 = |s: &str, err_tag: &'static str| -> Result<u64, String> {
            if s.is_empty()
                || !s.bytes().all(|b| b.is_ascii_digit())
                || (s.len() > 1 && s.starts_with('0'))
            {
                return Err(err_tag.into());
            }
            s.parse::<u64>().map_err(|_| err_tag.to_string())
        };
        let body = &text[..text.len() - 1];
        let mut lines = body.split('\n');
        let first = lines.next().ok_or("EMPTY_C2SP_LANDMARKS_DOC")?;
        let latest = parse_strict_u64(first, "INVALID_LATEST_LANDMARK_HEADER")?;
        if latest > MTC_MAX_TREE_SIZE {
            return Err("LANDMARK_NUMBER_EXCEEDS_UINT48_BOUND".into());
        }
        let mut out = Vec::new();
        let mut prev_size: Option<u64> = None;
        let mut prev_exp: Option<u64> = None;
        let mut saw_expired = false;

        for (i, line) in lines.enumerate() {
            if line.is_empty() {
                return Err("EMPTY_LINE_FORBIDDEN_IN_C2SP_LANDMARKS".into());
            }
            let lm_no = latest
                .checked_sub(i as u64)
                .ok_or("C2SP_LANDMARKS_COUNT_EXCEEDS_LATEST_NUMBER")?;
            let (sz_s, exp_s) = line
                .split_once(' ')
                .ok_or("MALFORMED_C2SP_LANDMARK_ENTRY_LINE")?;
            if exp_s.contains(' ') {
                return Err("EXTRA_COLUMNS_IN_C2SP_LANDMARK_LINE".into());
            }
            let sz = parse_strict_u64(sz_s, "INVALID_LANDMARK_TREE_SIZE")?;
            if sz > MTC_MAX_TREE_SIZE {
                return Err("LANDMARK_TREE_SIZE_EXCEEDS_UINT48_CAPACITY".into());
            }
            let exp = parse_strict_u64(exp_s, "INVALID_LANDMARK_EXPIRY")?;
            if lm_no == 0 && (sz != 0 || exp != 0) {
                return Err("LANDMARK_ZERO_MUST_BE_0_0".into());
            }
            if lm_no > 0 && sz == 0 {
                return Err("POSITIVE_LANDMARK_MUST_HAVE_NONZERO_TREE_SIZE".into());
            }
            if let (Some(ps), Some(pe)) = (prev_size, prev_exp) {
                if sz >= ps || exp > pe {
                    return Err("C2SP_LANDMARKS_NOT_MONOTONICALLY_DECREASING".into());
                }
            }
            if lm_no == 0 || exp <= now_unix {
                saw_expired = true;
            }
            prev_size = Some(sz);
            prev_exp = Some(exp);
            out.push((lm_no, sz, exp));
        }
        if out.is_empty() || !saw_expired {
            return Err("C2SP_LANDMARKS_MISSING_EXPIRED_ANCHOR_ENTRY".into());
        }
        Ok(out)
    }
}
