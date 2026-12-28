//! The same policy evaluator runs on the block overlay and on a signer's
//! authenticated view. A missing proof is an error, distinct from proven absence.
use super::*;
use crate::{
    chain_kernel::QueuedThresholdSyscall,
    pq_tkd::{
        lifecycle::{MasterLifecycleStatus, Purpose},
        TkdIdentityScope,
    },
    state_delta::TkdMasterRecord,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct AppDerivationSchedule {
    #[cbor(key = 1)]
    pub activation_height: u64,
    #[cbor(key = 2)]
    pub allow_k0: bool,
}

impl TkdIdentityScope {
    pub fn app_reference(&self) -> Result<Option<CollectionRef>, String> {
        let Self::AppStateGuarded {
            ns_owner,
            collection_slug,
            expected_instance_id,
            expected_policy_seq,
        } = self
        else {
            return Ok(None);
        };
        if !ns_owner.is_ra() {
            ns_owner.account()?;
        } else if *collection_slug != AUDIT_ACCESS
            || *expected_instance_id != 2
            || *expected_policy_seq != 1
        {
            return Err("invalid audit scope".into());
        }
        app_collection_state_key(ns_owner, collection_slug)?;
        if *expected_instance_id == 0 || *expected_policy_seq == 0 {
            return Err("invalid application scope version".into());
        }
        Ok(Some(CollectionRef {
            ns_owner: ns_owner.clone(),
            collection_slug: collection_slug.clone(),
            expected_instance_id: *expected_instance_id,
            expected_policy_seq: *expected_policy_seq,
        }))
    }

    pub fn validate_app_deps(&self, deps: &[ByteArray<32>]) -> Result<(), String> {
        if (self.app_reference()?.is_none() && !deps.is_empty())
            || deps.len() > 4
            || deps.iter().collect::<BTreeSet<_>>().len() != deps.len()
        {
            return Err("invalid TKD application read dependencies".into());
        }
        Ok(())
    }

    /// Decode only the reserved app tag. Round-trip to reject aliases and a foreign chain.
    pub fn parse_app_scope(chain: &str, scope: &str) -> Result<Option<Self>, String> {
        let Some((_, tag)) = scope.split_once('|') else {
            if scope.starts_with("app:") {
                return Err("unbound application scope".into());
            }
            return Ok(None);
        };
        if !tag.starts_with("app:") {
            return Ok(None);
        }
        let mut parts = tag.split(':');
        let (
            Some("app"),
            Some(kind),
            Some(account),
            Some(slug),
            Some(instance),
            Some(policy),
            None,
        ) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        )
        else {
            return Err("malformed application scope".into());
        };
        let parsed = Self::AppStateGuarded {
            ns_owner: match (kind, account) {
                ("self", _) => NamespaceOwner::Account {
                    owner_account: AccountId::from_base64url(account).map_err(|e| e.to_string())?,
                },
                ("sys", "ra") => audit_access_ref().ns_owner,
                _ => return Err("invalid application namespace".into()),
            },
            collection_slug: slug.to_owned(),
            expected_instance_id: instance.parse().map_err(|_| "invalid app instance")?,
            expected_policy_seq: policy.parse().map_err(|_| "invalid app policy")?,
        };
        parsed.app_reference()?;
        if chain.is_empty()
            || chain.contains('|')
            || parsed.canonical_scope_for_chain(chain) != scope
        {
            return Err("noncanonical application scope".into());
        }
        Ok(Some(parsed))
    }
}

impl From<CollectionRef> for TkdIdentityScope {
    fn from(r: CollectionRef) -> Self {
        Self::AppStateGuarded {
            ns_owner: r.ns_owner,
            collection_slug: r.collection_slug,
            expected_instance_id: r.expected_instance_id,
            expected_policy_seq: r.expected_policy_seq,
        }
    }
}

impl QueuedThresholdSyscall {
    /// Only structural checks here. A revoked or subsequently deleted grant must
    /// not prevent restart, timeout, a bound receipt, or historical verification.
    pub fn app_derivation(&self, chain: &str) -> Result<Option<AppDerivation<'_>>, String> {
        let Self::TkdDerive {
            enforced_scope,
            identity,
            caller_account,
            ciphertext,
            tpk,
            app_guard_deps,
            execution,
            ..
        } = self
        else {
            return Ok(None);
        };
        let Some(scope) = TkdIdentityScope::parse_app_scope(chain, enforced_scope)? else {
            if !app_guard_deps.is_empty() {
                return Err("unexpected application keys on non-app call".into());
            }
            return Ok(None);
        };
        let e = execution
            .as_ref()
            .ok_or("app derivation requires a Simplex order")?;
        if e.context.chain_id != chain
            || e.self_test.is_some()
            || e.beacon_round.is_some()
            || e.crl.is_some()
            || caller_account.is_system_reserved()
            || ciphertext.is_some()
        {
            return Err("invalid application derivation order".into());
        }
        tpk.validate()?;
        AppDerivation::new(&scope, *caller_account, identity, app_guard_deps).map(Some)
    }
}

/// Data committed by the order. Dependencies identify formal slots in signed order.
pub struct AppDerivation<'a> {
    pub target: CollectionRef,
    pub caller: AccountId,
    pub suffix: &'a str,
    pub deps: &'a [ByteArray<32>],
}
impl<'a> AppDerivation<'a> {
    pub fn new(
        scope: &TkdIdentityScope,
        caller: AccountId,
        suffix: &'a str,
        deps: &'a [ByteArray<32>],
    ) -> Result<Self, String> {
        scope.validate_app_deps(deps)?;
        crate::chain_kernel::validate_tkd_identity_suffix(suffix)?;
        if caller.is_system_reserved() {
            return Err("reserved application caller".into());
        }
        Ok(Self {
            target: scope.app_reference()?.ok_or("expected application scope")?,
            caller,
            suffix,
            deps,
        })
    }

    pub fn check_route(
        &self,
        schedule: Option<RecordsEconomics>,
        height: u64,
        registered: Option<&TkdMasterRecord>,
        k0_active: bool,
    ) -> Result<(), String> {
        if schedule.is_some_and(|q| q.derivations_paused(height)) {
            return Err("G2_DERIVATIONS_PAUSED".into());
        }
        if self.target.ns_owner.is_ra()
            && (!schedule.is_some_and(|q| q.q3_active(height)) || registered.is_none())
        {
            return Err("audit access requires Q3 and a named identity master".into());
        }
        let q = schedule
            .filter(|q| q.q2_active(height))
            .and_then(|q| q.q2)
            .ok_or("records Q2 inactive")?;
        match registered {
            Some(r) => {
                if !r.purpose.is_identity() || r.activated_height > height {
                    return Err("KEY_SCOPE_MISMATCH".into());
                }
                if let Purpose::IdentitySharded {
                    shard_prefix_bits,
                    shard_id,
                } = r.purpose
                {
                    crate::pq_tkd::lifecycle::validate_tkd_shard_coordinate(
                        shard_prefix_bits,
                        shard_id,
                    )?;
                    let expected_shard = crate::pq_tkd::lifecycle::tkd_shard_for_ns_owner(
                        &self.target.ns_owner,
                        shard_prefix_bits,
                    )?;
                    if expected_shard != shard_id {
                        return Err("TKD_SHARD_ROUTE_MISMATCH".into());
                    }
                }
                match r.status {
                    MasterLifecycleStatus::Active => Ok(()),
                    MasterLifecycleStatus::ExtractOnly { sunset_height }
                        if height < sunset_height =>
                    {
                        Ok(())
                    }
                    _ => Err("application master retired or past sunset".into()),
                }
            }
            None if q.allow_k0 && k0_active => Ok(()),
            None => Err("application K0 route disabled".into()),
        }
    }

    /// The lookup functions must read one sequential overlay or one verified root.
    pub fn authorize(
        &self,
        now: u64,
        row: impl FnMut(&Hash256) -> Result<Option<AppValue>, String>,
        identity: impl FnMut(&str) -> Result<Option<AccountId>, String>,
    ) -> Result<(), String> {
        self.authorize_at(None, 0, false, now, row, identity)
    }
    /// The caller must first authenticate the master and the GLOBAL schedule
    /// at this same height. Legacy and K0 orders never gain a G2 grant.
    pub fn authorize_at(
        &self,
        schedule: Option<RecordsEconomics>,
        height: u64,
        named: bool,
        now: u64,
        mut row: impl FnMut(&Hash256) -> Result<Option<AppValue>, String>,
        mut identity: impl FnMut(&str) -> Result<Option<AccountId>, String>,
    ) -> Result<(), String> {
        if schedule.is_some_and(|q| q.derivations_paused(height)) {
            return Err("G2_DERIVATIONS_PAUSED".into());
        }
        let target = load_spec(&self.target, &mut row, false)?;
        let guard = target
            .tkd_read_guard
            .as_ref()
            .ok_or("missing application read guard")?;
        guard.validate(GuardRole::TkdRead)?;
        let mut slots = BTreeMap::new();
        let mut identities = BTreeMap::new();
        for node in &guard.nodes {
            match node {
                GuardNode::OwnsVerifiedIdentity { identity_uri, .. } => {
                    identities.insert(identity_uri.as_str(), identity(identity_uri)?);
                }
                GuardNode::DepRecordActive {
                    dep_idx,
                    expected_ns_owner,
                    expected_collection_slug,
                    expected_instance_id,
                    expected_policy_seq,
                    ..
                } => {
                    let Some(key) = self.deps.get(usize::from(*dep_idx)) else {
                        continue;
                    };
                    let col = CollectionRef {
                        ns_owner: expected_ns_owner
                            .as_ref()
                            .unwrap_or(&self.target.ns_owner)
                            .clone(),
                        collection_slug: expected_collection_slug.clone(),
                        expected_instance_id: *expected_instance_id,
                        expected_policy_seq: *expected_policy_seq,
                    };
                    let dependent;
                    let descriptor = if col == self.target {
                        &target
                    } else {
                        dependent = load_spec(&col, &mut row, true)?;
                        &dependent
                    };
                    let mode = &descriptor.mutation_mode;
                    let rec = match row(key)? {
                        Some(AppValue::Record(v)) => {
                            if v.record.revocable != (*mode == MutationMode::RevocableClaim)
                                || v.record.updated_at_unix_ms > now
                            {
                                return Err("bad application dependency".into());
                            }
                            Some(v)
                        }
                        None => None,
                        _ => return Err("expected formal application record".into()),
                    };
                    if let Some(b) = &descriptor.module {
                        let r = rec.as_ref().ok_or("missing grant")?;
                        let p = GovernanceProposal::decode(&r.record)?;
                        let GovernanceAction::SignalingOrDecryptGrant {
                            authorized_subject,
                            scope_or_sub_id_prefix: prefix,
                            ..
                        } = &p.action
                        else {
                            return Err("not a decrypt grant".into());
                        };
                        if !named
                            || !schedule.is_some_and(|q| {
                                q.q2_active(height)
                                    && q.g2_at(p.created_height).is_some()
                                    && p.created_height <= height
                            })
                            || self.target.ns_owner != col.ns_owner
                            || col.ns_owner.is_gov()
                            || b.role != ModuleRole::Proposals
                            || r.instance_id != descriptor.instance_id
                            || r.record_key.as_slice() != p.id.to_be_bytes()
                            || p.config_instance != b.config_instance
                            || !p.live_grant()
                            || p.grant_veto.is_none()
                            || now < p.executable_after_unix_ms
                            || !r.record.active_at(now)
                            || *authorized_subject != self.caller
                            || prefix.is_empty()
                            || !self
                                .suffix
                                .split_once('/')
                                .is_some_and(|(name, suffix)| name == prefix && !suffix.is_empty())
                            || !matches!(node,GuardNode::DepRecordActive{expected_schema_id:Some(id),..} if **id==GOV_PROPOSAL_SCHEMA)
                        {
                            return Err("invalid, cancelled or unbound G2 decrypt grant".into());
                        }
                    }
                    slots.insert(*dep_idx, (col, rec));
                }
                _ => {}
            }
        }
        if slots.len() != self.deps.len() {
            return Err("unused TKD read key".into());
        }
        let deps = slots
            .iter()
            .map(|(&i, (col, rec))| ReadSlot {
                key: *self.deps[usize::from(i)],
                collection: col,
                record: rec.as_ref(),
            })
            .collect::<Vec<_>>();
        let projection = RecordTxProjection {
            read_deps: self.deps.to_vec(),
            ..Default::default()
        };
        let ctx = GuardContext {
            sender: self.caller,
            // Signature predicates are statically forbidden for this role.
            sender_alg: CosePasskeyAlg::MlDsa65PostQuantum,
            co_is_pq: &|_| false,
            projection: &projection,
            owner: &self.target.ns_owner,
            timestamp_ms: now,
            current: None,
            proposed: None,
            deps: &deps,
            owns_identity: &|uri, id| identities.get(uri) == Some(&Some(id)),
        };
        if !guard.evaluate_inner(GuardRole::TkdRead, &ctx, Some(self.suffix))? {
            return Err("application derivation denied".into());
        }
        Ok(())
    }
}

fn load_spec(
    target: &CollectionRef,
    row: &mut impl FnMut(&Hash256) -> Result<Option<AppValue>, String>,
    dependency: bool,
) -> Result<AppCollectionSpec, String> {
    let Some(AppValue::Collection(v)) = row(&target.key()?)? else {
        return Err("missing application collection".into());
    };
    let s = v.spec;
    if (s.module.is_some() && !dependency) || s.bound_weight_slot.is_some() || s.ns_owner.is_gov() {
        return Err("G1 cannot authorize conditional derivation".into());
    }
    if s.ns_owner != target.ns_owner
        || s.collection_slug != target.collection_slug
        || s.instance_id != target.expected_instance_id
        || s.policy_seq != target.expected_policy_seq
    {
        return Err("stale application reference".into());
    }
    Ok(s)
}

/// Only committed registration and certificate state, checked at the same height.
pub fn active_identity_owner(
    reg: &crate::identity::IdentityRegistration,
    cert: &crate::mtc_plants::CtCertRecord,
    height: u64,
    now: u64,
) -> Option<AccountId> {
    (reg.updated_height <= height
        && cert.status == crate::mtc_plants::CertLifecycleStatus::Active
        && if cert.expires_at_unix_secs != 0 {
            now / 1000 <= cert.expires_at_unix_secs
        } else {
            height <= cert.expires_at_height
        })
    .then_some(reg.owner)
}

impl AppDerivation<'_> {
    pub(crate) fn check_overlay(
        &self,
        schedule: Option<RecordsEconomics>,
        named: bool,
        height: u64,
        now: u64,
        apps: &OverlayMap<'_, Hash256, AppValue>,
        identities: &OverlayMap<'_, String, crate::identity::IdentityRegistration>,
        certs: &OverlayMap<'_, Hash256, crate::mtc_plants::CtCertRecord>,
    ) -> Result<(), String> {
        self.authorize_at(
            schedule,
            height,
            named,
            now,
            |k| Ok(apps.get(k).cloned()),
            |uri| {
                Ok(identities.get(uri).and_then(|reg| {
                    certs
                        .get(&*reg.record_key)
                        .and_then(|cert| active_identity_owner(reg, cert, height, now))
                }))
            },
        )
    }
}
