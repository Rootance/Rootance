//! Signed finite manifests. No implicit state, privileged modules or balance fields.
use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CollectionPolicy {
    #[cbor(key = 1)]
    pub write: VerifyGuard,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_or_delete: Option<VerifyGuard>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub veto: Option<VerifyGuard>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tkd_read_guard: Option<VerifyGuard>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CollectionDraft {
    #[cbor(key = 1)]
    pub slug: String,
    #[cbor(key = 2)]
    pub mutation_mode: MutationMode,
    #[cbor(key = 3)]
    pub bond_mode: BondAccountingMode,
    #[cbor(key = 4)]
    pub initial_vault_gas: u64,
    #[cbor(key = 5)]
    pub max_record_bytes: u16,
    #[cbor(key = 6)]
    pub policy: CollectionPolicy,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct InitialRecord {
    #[cbor(key = 1)]
    pub collection_index: u8,
    #[cbor(key = 2)]
    pub value: RecordInput,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AppBlueprint {
    #[cbor(key = 1)]
    pub collections: Vec<CollectionDraft>,
    #[cbor(key = 2)]
    pub initial_records: Vec<InitialRecord>,
}

impl AppBlueprint {
    pub(super) fn check_access(
        &self,
        target: &CollectionRef,
        reads: &mut BTreeSet<Hash256>,
        writes: &mut BTreeSet<Hash256>,
    ) -> Result<(), String> {
        if !(1..=8).contains(&self.collections.len())
            || self.initial_records.len() > 16
            || self.collections[0].slug != target.collection_slug
        {
            return Err("invalid record manifest size or first slug".into());
        }
        let mut names = BTreeSet::new();
        for draft in &self.collections {
            if !names.insert(&draft.slug) {
                return Err("duplicate record collection".into());
            }
            writes.insert(app_collection_state_key(&target.ns_owner, &draft.slug)?);
        }
        for r in &self.initial_records {
            let d = self
                .collections
                .get(r.collection_index as usize)
                .ok_or("bad record initial index")?;
            if r.value.expected_seq_no != 0 || r.value.body.len() > MAX_APP_RECORD_WIRE_BYTES {
                return Err("invalid initial record record".into());
            }
            super::state::validate_attrs(&r.value.attrs)?;
            let f =
                app_record_state_key(&target.ns_owner, &d.slug, FORMAL_SLOT, &r.value.record_key)?;
            let s =
                app_record_state_key(&target.ns_owner, &d.slug, STAGED_SLOT, &r.value.record_key)?;
            reads.extend([f, s]);
            if !writes.insert(
                if matches!(d.mutation_mode, MutationMode::TimelockStaged { .. }) {
                    s
                } else {
                    f
                },
            ) {
                return Err("duplicate record initial row".into());
            }
        }
        Ok(())
    }

    pub(super) fn resolve(
        &self,
        mut policy: CollectionPolicy,
        first: u64,
        owner: &NamespaceOwner,
    ) -> Result<CollectionPolicy, String> {
        for guard in [
            Some(&mut policy.write),
            policy.veto.as_mut(),
            policy.tkd_read_guard.as_mut(),
            policy.revoke_or_delete.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            guard.invalidate_cache();
            for node in &mut guard.nodes {
                if let GuardNode::DepRecordActive {
                    expected_ns_owner,
                    expected_collection_slug,
                    expected_instance_id,
                    expected_policy_seq,
                    ..
                } = node
                {
                    // Zero instance is a manifest-local reference. The sequence field
                    // carries the signed zero-based index only until resolution.
                    if *expected_instance_id == 0 {
                        let i =
                            usize::try_from(*expected_policy_seq).map_err(|_| "bad local index")?;
                        let d = self
                            .collections
                            .get(i)
                            .ok_or("missing local record collection")?;
                        if expected_ns_owner.is_some() || *expected_collection_slug != d.slug {
                            return Err("local record name mismatch".into());
                        }
                        *expected_instance_id = first
                            .checked_add(*expected_policy_seq)
                            .ok_or("instance overflow")?;
                        *expected_policy_seq = 1;
                    } else if expected_ns_owner.as_ref().unwrap_or(owner) == owner
                        && self
                            .collections
                            .iter()
                            .any(|d| d.slug == *expected_collection_slug)
                    {
                        return Err("record local reference must use its manifest index".into());
                    }
                }
            }
        }
        Ok(policy)
    }
}
