//! Guardian authorization uses a pinned signature-only APPC policy. All
//! timestamps come from the executing block, including historical replay.
use super::*;
use crate::chain_kernel::{validate_passkey_credential, PasskeyCredential};
pub const RECOVERY_DELAY_MS: u64 = 172_800_000;
pub const RECOVERY_FREEZE_MS: u64 = 604_800_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct GuardianPolicyRef {
    #[cbor(key = 1)]
    pub collection_key: ByteArray<32>,
    #[cbor(key = 2)]
    pub expected_instance_id: u64,
    #[cbor(key = 3)]
    pub expected_policy_seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct RecoveryRequest {
    #[cbor(key = 1)]
    pub target: AccountId,
    #[cbor(key = 2)]
    pub target_key_epoch: u64,
    #[cbor(key = 3)]
    pub guardian_account: Option<AccountId>,
    #[cbor(key = 4)]
    pub policy_ref: Option<GuardianPolicyRef>,
    #[cbor(key = 5)]
    pub proposed_credentials: Vec<PasskeyCredential>,
    #[cbor(key = 6)]
    pub enable_pq_lock: bool,
    #[cbor(key = 7)]
    pub projection: RecordTxProjection,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PendingAccountRecovery {
    #[cbor(key = 1)]
    pub proposed_credentials: Vec<PasskeyCredential>,
    #[cbor(key = 2)]
    pub executable_after_unix_ms: u64,
    #[cbor(key = 3)]
    pub proposer: AccountId,
    #[cbor(key = 4)]
    pub staged_at_unix_ms: u64,
    #[cbor(key = 5)]
    pub target_key_epoch: u64,
    #[cbor(key = 6)]
    pub policy_ref: Option<GuardianPolicyRef>,
    #[cbor(key = 7)]
    pub guardian_account: Option<AccountId>,
    #[cbor(key = 8)]
    pub enable_pq_lock: bool,
    #[cbor(key = 9)]
    pub recovery_id: ByteArray<32>,
}

/// Optional on-demand guardian & recovery state attached to [`AccountState`].
/// Collapses back to `None` whenever all fields are empty/zero.
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct AccountRecoveryState {
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardian_account: Option<AccountId>,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardian_policy_ref: Option<GuardianPolicyRef>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_recovery: Option<Box<PendingAccountRecovery>>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub recovery_frozen_until_unix_ms: u64,
}

impl AccountRecoveryState {
    pub fn is_empty(&self) -> bool {
        self.guardian_account.is_none()
            && self.guardian_policy_ref.is_none()
            && self.pending_recovery.is_none()
            && self.recovery_frozen_until_unix_ms == 0
    }
}

impl GuardianPolicyRef {
    pub(crate) fn policy<'r>(
        &self,
        owner: AccountId,
        rows: &'r OverlayMap<'_, Hash256, AppValue>,
    ) -> Result<&'r AppCollectionSpec, String> {
        let Some(AppValue::Collection(row)) = rows.get(&*self.collection_key) else {
            return Err("missing guardian policy".into());
        };
        let s = &row.spec;
        if s.instance_id != self.expected_instance_id
            || s.policy_seq != self.expected_policy_seq
            || s.ns_owner.account()? != owner
            || s.fixed_template_id.is_some()
        {
            return Err("guardian policy binding mismatch".into());
        }
        // Only explicit pinned identities may authorize recovery. No sender,
        // record, time, dependency, or mutable identity predicates.
        for node in &s.write_guard.nodes {
            use GuardNode::*;
            match node {
                AccountSigned {
                    subject: SubjectRef::PinnedAccount { account },
                    ..
                } if *account != owner && !account.is_system_reserved() => {}
                RawKeySigned {
                    key_source: RawKeySource::PinnedDigest { .. },
                    ..
                }
                | AllOf { .. }
                | AnyOf { .. }
                | ThresholdKOfN { .. } => {}
                _ => return Err("unsupported recovery predicate".into()),
            }
        }
        s.write_guard.validate(GuardRole::Write)?;
        Ok(s)
    }
}

pub(crate) fn replacement(
    keys: &[PasskeyCredential],
    pq: bool,
    has_anchor: bool,
    q4: Option<Q4Schedule>,
) -> Result<(), String> {
    if !(1..=4).contains(&keys.len()) || q4.is_none() {
        return Err("invalid Q4 recovery size or schedule".into());
    }
    if has_anchor && !keys.iter().any(|c| c.alg.is_pq()) {
        return Err("LOCKOUT_GUARD: an inline anchor requires a PQ credential".into());
    }
    let mut ids = BTreeSet::new();
    let mut components = BTreeSet::new();
    for c in keys {
        validate_passkey_credential(c)?;
        c.check_rp(q4)?;
        if (pq && !c.alg.is_pq())
            || !ids.insert(&c.cred_id)
            || c.subkeys().any(|pk| !components.insert(pk))
        {
            return Err("duplicate or classical recovery credential".into());
        }
    }
    Ok(())
}

impl RecoveryRequest {
    pub(crate) fn stage(
        &self,
        tx: &SignedPasskeyTx,
        alg: CosePasskeyAlg,
        co_is_pq: &dyn Fn(&AccountCoSignerClaim) -> bool,
        target: &AccountState,
        rows: &OverlayMap<'_, Hash256, AppValue>,
        now: u64,
        q4: Option<Q4Schedule>,
    ) -> Result<Box<PendingAccountRecovery>, String> {
        if self.target.is_system_reserved()
            || self.target == tx.sender
            || target.account_id != self.target
            || target.key_epoch != self.target_key_epoch
            || target.guardian_account() != self.guardian_account
            || target.guardian_policy_ref() != self.policy_ref
            || target.pending_recovery().is_some()
            || now < target.recovery_frozen_until_unix_ms()
        {
            return Err("recovery unavailable or stale binding".into());
        }
        replacement(
            &self.proposed_credentials,
            target.pq_lock || self.enable_pq_lock,
            target.inline_pq_auth_anchor.is_some(),
            q4,
        )?;
        match (self.guardian_account, self.policy_ref) {
            (Some(g), None) if g == tx.sender && self.projection == RecordTxProjection::default() => {
            }
            (None, Some(r)) => {
                let spec = r.policy(self.target, rows)?;
                if !spec.write_guard.evaluate(
                    GuardRole::Write,
                    &GuardContext {
                        sender: tx.sender,
                        sender_alg: alg,
                        co_is_pq,
                        projection: &self.projection,
                        owner: &spec.ns_owner,
                        timestamp_ms: now,
                        current: None,
                        proposed: None,
                        deps: &[],
                        owns_identity: &|_, _| false,
                    },
                )? {
                    return Err("guardian policy denied".into());
                }
            }
            _ => return Err("guardian authorization required".into()),
        }
        Ok(Box::new(PendingAccountRecovery {
            proposed_credentials: self.proposed_credentials.clone(),
            executable_after_unix_ms: now
                .checked_add(RECOVERY_DELAY_MS)
                .ok_or("recovery delay overflow")?,
            proposer: tx.sender,
            staged_at_unix_ms: now,
            target_key_epoch: self.target_key_epoch,
            policy_ref: self.policy_ref,
            guardian_account: self.guardian_account,
            enable_pq_lock: self.enable_pq_lock,
            recovery_id: tx.signing_digest().into(),
        }))
    }
}

impl AccountState {
    pub fn guardian_account(&self) -> Option<AccountId> {
        self.recovery.as_ref().and_then(|r| r.guardian_account)
    }

    pub fn guardian_policy_ref(&self) -> Option<GuardianPolicyRef> {
        self.recovery.as_ref().and_then(|r| r.guardian_policy_ref)
    }

    pub fn pending_recovery(&self) -> Option<&PendingAccountRecovery> {
        self.recovery
            .as_ref()
            .and_then(|r| r.pending_recovery.as_deref())
    }

    pub fn recovery_frozen_until_unix_ms(&self) -> u64 {
        self.recovery
            .as_ref()
            .map_or(0, |r| r.recovery_frozen_until_unix_ms)
    }

    pub fn set_guardian_config(
        &mut self,
        guardian_account: Option<AccountId>,
        guardian_policy_ref: Option<GuardianPolicyRef>,
        clear_freeze: bool,
    ) {
        let mut rec = self.recovery.take().unwrap_or_default();
        rec.guardian_account = guardian_account;
        rec.guardian_policy_ref = guardian_policy_ref;
        if clear_freeze {
            rec.recovery_frozen_until_unix_ms = 0;
        }
        if !rec.is_empty() {
            self.recovery = Some(rec);
        }
    }

    pub fn set_pending_recovery(&mut self, pending: Box<PendingAccountRecovery>) {
        let rec = self.recovery.get_or_insert_with(Default::default);
        rec.pending_recovery = Some(pending);
        rec.recovery_frozen_until_unix_ms = 0;
    }

    pub fn veto_pending_recovery(&mut self, frozen_until_unix_ms: u64) {
        let mut rec = self.recovery.take().unwrap_or_default();
        rec.pending_recovery = None;
        rec.recovery_frozen_until_unix_ms = frozen_until_unix_ms;
        if !rec.is_empty() {
            self.recovery = Some(rec);
        }
    }

    pub fn take_pending_recovery(&mut self) -> Option<Box<PendingAccountRecovery>> {
        let mut rec = self.recovery.take()?;
        let pending = rec.pending_recovery.take();
        if !rec.is_empty() {
            self.recovery = Some(rec);
        }
        pending
    }

    pub fn clear_pending_recovery(&mut self) {
        let _ = self.take_pending_recovery();
    }

    pub fn validate_recovery(&self, now: u64, q4: Option<Q4Schedule>) -> Result<(), String> {
        if self.recovery.as_ref().is_some_and(|r| r.is_empty()) {
            return Err("non-canonical empty AccountRecoveryState".into());
        }
        let guardian_account = self.guardian_account();
        let guardian_policy_ref = self.guardian_policy_ref();
        let frozen_until = self.recovery_frozen_until_unix_ms();
        let pending = self.pending_recovery();
        if (guardian_policy_ref.is_some() && guardian_account.is_some())
            || guardian_account.is_some_and(|a| a == self.account_id || a.is_system_reserved())
            || guardian_policy_ref
                .is_some_and(|r| r.expected_instance_id == 0 || r.expected_policy_seq == 0)
            || (q4.is_none()
                && (guardian_policy_ref.is_some() || frozen_until != 0 || pending.is_some()))
            || frozen_until > now.saturating_add(RECOVERY_FREEZE_MS)
        {
            return Err("invalid guardian configuration".into());
        }
        for cred in self.credentials.values() {
            cred.check_rp(q4)?;
        }
        if let Some(p) = pending {
            if p.target_key_epoch != self.key_epoch
                || p.guardian_account != guardian_account
                || p.policy_ref != guardian_policy_ref
                || (p.policy_ref.is_none() && p.guardian_account != Some(p.proposer))
                || p.proposer.is_system_reserved()
                || p.proposer == self.account_id
                || p.staged_at_unix_ms > now
                || p.staged_at_unix_ms.checked_add(RECOVERY_DELAY_MS)
                    != Some(p.executable_after_unix_ms)
                || frozen_until != 0
            {
                return Err("invalid pending recovery".into());
            }
            replacement(
                &p.proposed_credentials,
                self.pq_lock || p.enable_pq_lock,
                self.inline_pq_auth_anchor.is_some(),
                q4,
            )?;
        }
        Ok(())
    }

    pub(crate) fn bump_credential_epoch(&mut self) -> Result<(), String> {
        self.key_epoch = self.key_epoch.checked_add(1).ok_or("key_epoch overflow")?;
        self.clear_pending_recovery();
        Ok(())
    }

    pub(crate) fn check_recovery_id(
        &self,
        id: ByteArray<32>,
        now: u64,
        execute: bool,
    ) -> Result<&PendingAccountRecovery, String> {
        self.pending_recovery()
            .filter(|p| p.recovery_id == id && (now >= p.executable_after_unix_ms) == execute)
            .ok_or_else(|| "missing recovery or outside permitted window".into())
    }
}
