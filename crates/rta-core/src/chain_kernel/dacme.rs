//! Per-name attestation rules and historical roster checkpoints.

use super::*;

impl Chain {
    /// Valid, fresh, account-bound, unused `dACME` attestations for `(domain, spki_sha256, requester)`
    /// at `at_height`: returns `(validator_ids, consumed (digest, expires_at_height) pairs)`.
    fn collect_valid_dacme_attestations<U: MapRead<Hash256, u64>>(
        &self,
        used: &U,
        domain: &str,
        spki_sha256: &Hash256,
        requester: AccountId,
        at_height: u64,
        attestations: &[DAcmeReplicaAttestation],
    ) -> (BTreeSet<NodeId>, Vec<(Hash256, u64)>) {
        if self
            .enforce_dacme_subset(attestations, &self.dacme_attestor_pks)
            .is_err()
        {
            return (BTreeSet::new(), Vec::new());
        }
        self.collect_valid_dacme_attestations_preverified(
            &self.dacme_attestor_pks,
            used,
            domain,
            spki_sha256,
            requester,
            at_height,
            attestations,
            None,
            false,
        )
    }

    /// Rejects the entire transaction if ANY `dACME` attestation attributed to an active attestor
    /// in `self.dacme_attestor_pks` carries an invalid `ML-DSA-65` signature (`RFC-004` §3.3),
    /// eliminating silent skip divergence between live execution and witness-pruned replay.
    pub(super) fn validate_dacme_witnesses(
        pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
        attestations: &[DAcmeReplicaAttestation],
    ) -> Result<(), String> {
        if attestations.windows(2).any(|pair| {
            (&pair[0].domain, pair[0].validator_id) >= (&pair[1].domain, pair[1].validator_id)
        }) {
            return Err(
                "DACME_NON_CANONICAL: expected strictly increasing (domain, validator_id)".into(),
            );
        }
        if attestations
            .iter()
            .any(|a| !pks.contains_key(&a.validator_id))
        {
            return Err("DACME_UNKNOWN_ATTESTOR".into());
        }
        Ok(())
    }

    fn dacme_subset_cap(n: usize) -> usize {
        13usize.max(bft_quorum(n).saturating_add(4))
    }

    /// Keep the checkpoint containing the oldest still-valid issuance height.
    /// Deletions are bounded by the previous window even after a large height jump.
    pub(super) fn stage_dacme_checkpoints(
        &self,
        pks: &crate::records::DacmeMap,
        entries: &mut OverlayMap<'_, Hash256, BeaconNamespaceEntry>,
        new_height: u64,
        fast: Hash256,
        strong: Hash256,
    ) {
        use crate::pki_chain::DACME_ATTESTATION_MAX_TTL_BLOCKS as TTL;
        use crate::state_delta::{
            dacme_anchor_state_key, DacmeAnchor, DACME_CHECKPOINT_BLOCKS as STEP,
        };

        let oldest = new_height.saturating_sub(TTL) / STEP;
        let previous = self.height.saturating_sub(TTL) / STEP;
        for bucket in previous..oldest.min(self.height / STEP + 1) {
            entries.remove(&dacme_anchor_state_key(bucket * STEP));
        }
        if pks.is_empty() {
            return;
        }
        // Genesis and a newly configured pool can start without a checkpoint.
        // Persist the same parent inputs used by dacme_subset_at on that tip.
        let save_parent = self.height / STEP >= oldest
            && !entries.contains_key(&dacme_anchor_state_key(self.height));
        let mut write = |height, fast, strong, roster: &crate::records::DacmeMap| {
            let key = dacme_anchor_state_key(height);
            let anchor = DacmeAnchor {
                height,
                fast_beacon: ByteArray::new(fast),
                strong_beacon: ByteArray::new(strong),
                attestors: roster.keys().copied().collect(),
                handovers: Vec::new(),
            };
            entries.insert(key, BeaconNamespaceEntry::DacmeCheckpoint { anchor });
        };
        if save_parent {
            write(
                self.height,
                self.fast_beacon,
                self.latest_strong_beacon,
                &self.dacme_attestor_pks,
            );
        }
        if new_height / STEP != self.height / STEP {
            write(new_height, fast, strong, pks);
        } else if pks.keys().ne(self.dacme_attestor_pks.keys()) {
            if let Some(BeaconNamespaceEntry::DacmeCheckpoint { anchor }) =
                entries.get_mut(&dacme_anchor_state_key(new_height))
            {
                anchor
                    .handovers
                    .push((new_height, pks.keys().copied().collect()));
            }
        }
    }

    /// A challenge and its redemption use the same checkpoint and candidate IDs
    /// across roster expansion. Retired keys never count towards today's quorum.
    pub fn dacme_subset_at(&self, height: u64, domain: &str) -> Result<Vec<NodeId>, String> {
        self.dacme_subset_on(height, domain, &self.dacme_attestor_pks)
    }
    fn dacme_subset_on(
        &self,
        height: u64,
        domain: &str,
        pks: &crate::records::DacmeMap,
    ) -> Result<Vec<NodeId>, String> {
        use crate::pki_chain::DACME_ATTESTATION_MAX_TTL_BLOCKS;
        use crate::state_delta::dacme_anchor_state_key;
        if height > self.height || self.height - height > DACME_ATTESTATION_MAX_TTL_BLOCKS {
            return Err("DACME_SAMPLING_ANCHOR_UNAVAILABLE".into());
        }
        let n = pks.len();
        if n <= Self::dacme_subset_cap(n) {
            return Ok(pks.keys().copied().collect());
        }
        let current;
        let (at, fast, strong, ids) = match self.beacon_entries.get(&dacme_anchor_state_key(height))
        {
            Some(BeaconNamespaceEntry::DacmeCheckpoint { anchor }) if anchor.height <= height => {
                let (at, ids) =
                    if height == self.height && pks.keys().ne(self.dacme_attestor_pks.keys()) {
                        // Later transactions in the handover block authenticate
                        // against the new roster, with the last finalized tip.
                        current = pks.keys().copied().collect::<Vec<_>>();
                        (
                            self.height.checked_add(1).ok_or("dACME height overflow")?,
                            current.as_slice(),
                        )
                    } else {
                        anchor
                            .handovers
                            .iter()
                            .rev()
                            .find(|(h, _)| *h <= height)
                            .map_or((anchor.height, anchor.attestors.as_slice()), |(h, ids)| {
                                (*h, ids.as_slice())
                            })
                    };
                (at, &*anchor.fast_beacon, &*anchor.strong_beacon, ids)
            }
            None if height == self.height => {
                current = pks.keys().copied().collect::<Vec<_>>();
                (
                    height,
                    &self.fast_beacon,
                    &self.latest_strong_beacon,
                    current.as_slice(),
                )
            }
            _ => return Err("DACME_SAMPLING_ANCHOR_UNAVAILABLE".into()),
        };
        let cap = Self::dacme_subset_cap(ids.len());
        let mut selected = if ids.len() <= cap {
            ids.to_vec()
        } else {
            select_dacme_attestor_subset(
                ids,
                cap,
                &self.chain_id,
                at,
                fast,
                strong,
                domain.to_ascii_lowercase().as_bytes(),
            )
        };
        selected.retain(|id| pks.contains_key(id));
        Ok(selected)
    }

    fn enforce_dacme_subset(
        &self,
        attestations: &[DAcmeReplicaAttestation],
        pks: &crate::records::DacmeMap,
    ) -> Result<(), String> {
        if pks.len() <= Self::dacme_subset_cap(pks.len()) {
            return Ok(());
        }
        // issued_at_height is signed. Mixing samples for one name would let a caller
        // assemble a quorum from the union of many different draws.
        let mut draws = BTreeMap::new();
        for att in attestations {
            let name = att.domain.to_ascii_lowercase();
            if !draws.contains_key(&name) {
                let ids = self.dacme_subset_on(att.issued_at_height, &name, pks)?;
                draws.insert(name.clone(), (att.issued_at_height, ids));
            }
            let (height, ids) = &draws[&name];
            if *height != att.issued_at_height || !ids.contains(&att.validator_id) {
                return Err("DACME_ATTESTOR_OUTSIDE_SUBSET".into());
            }
        }
        Ok(())
    }

    pub(super) fn enforce_active_dacme_signatures_valid(
        &self,
        pks: &crate::records::DacmeMap,
        attestations: &[DAcmeReplicaAttestation],
        pv: Option<&PreverifiedStage1Input>,
        witness_free_replay: bool,
    ) -> Result<(), String> {
        self.enforce_dacme_subset(attestations, pks)?;
        if witness_free_replay || attestations.is_empty() {
            return Ok(());
        }
        if let Some(p) = pv {
            if p.valid_dacme_digests.is_some() {
                if p.has_invalid_active_dacme_sig {
                    return Err(
                        "DACME_INVALID_SIGNATURE: forged or corrupted signature from active dACME attestor"
                            .into(),
                    );
                }
                return Ok(());
            }
        }
        for att in attestations {
            if let Some(pk) = pks.get(&att.validator_id) {
                if !att.verify(pk) {
                    return Err(format!(
                        "DACME_INVALID_SIGNATURE: invalid ML-DSA-65 signature from active dACME attestor {}",
                        att.validator_id
                    ));
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn collect_valid_dacme_attestations_preverified<U: MapRead<Hash256, u64>>(
        &self,
        pks: &crate::records::DacmeMap,
        used: &U,
        domain: &str,
        spki_sha256: &Hash256,
        requester: AccountId,
        at_height: u64,
        attestations: &[DAcmeReplicaAttestation],
        preverified_digests: Option<&BTreeSet<Hash256>>,
        witness_free_replay: bool,
    ) -> (BTreeSet<NodeId>, Vec<(Hash256, u64)>) {
        let mut ids = BTreeSet::new();
        let mut consumed = Vec::new();
        for att in attestations {
            if att.domain.to_lowercase() != domain
                || !att.caa_authorized
                || !att.challenge_verified
                || *att.spki_sha256 != *spki_sha256
                || att.requester_account != Some(requester)
                || !att.is_fresh_at(at_height)
            {
                continue;
            }
            let d = att.digest();
            if used.map_contains_key(&d) {
                continue;
            }
            let sig_ok = if witness_free_replay {
                pks.contains_key(&att.validator_id)
            } else {
                match preverified_digests {
                    Some(verified) => verified.contains(&d),
                    None => pks
                        .get(&att.validator_id)
                        .is_some_and(|pk| att.verify(pk)),
                }
            };
            if sig_ok && ids.insert(att.validator_id) {
                consumed.push((d, att.expires_at_height));
            }
        }
        (ids, consumed)
    }

    /// Validator IDs holding a valid, fresh, account-bound, unused, CAA-authorized,
    /// challenge-verified `dACME` attestation for `domain` bound to `(spki_sha256, requester)`.
    pub fn dacme_attestors_for(
        &self,
        domain: &str,
        spki_sha256: &Hash256,
        requester: AccountId,
        at_height: u64,
        attestations: &[DAcmeReplicaAttestation],
    ) -> BTreeSet<NodeId> {
        self.collect_valid_dacme_attestations(
            &self.used_dacme_attestations,
            domain,
            spki_sha256,
            requester,
            at_height,
            attestations,
        )
        .0
    }

    /// Distinct `dACME` attestors that must corroborate each DNS name before it counts as
    /// validated: the [`bft_quorum`] of [`Self::dacme_attestor_pks`] (`9` of the `13` devnet
    /// attestors). Deliberately independent of the ICA signing threshold.
    pub fn dacme_quorum(&self) -> usize {
        bft_quorum(self.dacme_attestor_pks.len())
    }

    pub(super) fn install_dacme_roster(&mut self, roster: crate::records::DacmeMap) -> crate::records::DacmeMap {
        let previous = std::mem::replace(&mut self.dacme_attestor_pks, roster);
        self.genesis_dacme.get_or_insert_with(|| previous.clone());
        previous
    }
}
