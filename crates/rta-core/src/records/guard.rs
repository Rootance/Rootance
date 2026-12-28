//! Bounded, topologically ordered guards shared by execution and offline policy checks.
//! Sub-identity constraints can only be evaluated for a state-only TKD read.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Cbor)]
pub enum RecordSource {
    TargetCurrent,
    TargetNew,
    ReadDep {
        #[cbor(key = 1)]
        dep_idx: u8,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Cbor)]
pub enum SubjectRef {
    TxSender,
    PinnedAccount {
        #[cbor(key = 1)]
        account: AccountId,
    },
    RecordAttrAccount {
        #[cbor(key = 2)]
        source: RecordSource,
        #[cbor(key = 3)]
        attr_slot: u8,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Cbor)]
pub enum RawKeySource {
    PinnedDigest {
        #[cbor(key = 1)]
        pubkey_sha256: ByteArray<32>,
    },
    RecordAttrDigest {
        #[cbor(key = 2)]
        source: RecordSource,
        #[cbor(key = 3)]
        attr_slot: u8,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub enum AttrOperand {
    RecordAttr {
        #[cbor(key = 1)]
        source: RecordSource,
        #[cbor(key = 2)]
        attr_slot: u8,
    },
    Literal {
        #[cbor(key = 3)]
        value: ScalarAttr,
    },
    CurrentTimestampMs,
    CallerAccount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Cbor)]
pub enum CompareOp {
    Eq,
    Ne,
    Ge,
    Le,
    BitMaskAll,
    BitMaskAny,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub enum GuardNode {
    AllOf {
        #[cbor(key = 1)]
        children: Vec<u8>,
    },
    AnyOf {
        #[cbor(key = 1)]
        children: Vec<u8>,
    },
    ThresholdKOfN {
        #[cbor(key = 1)]
        children: Vec<u8>,
        #[cbor(key = 2)]
        k: u8,
    },

    Not {
        #[cbor(key = 3)]
        child: u8,
    },

    AccountSigned {
        #[cbor(key = 4)]
        subject: SubjectRef,
        #[cbor(key = 5)]
        require_pq: bool,
    },
    RawKeySigned {
        #[cbor(key = 6)]
        alg: CosePasskeyAlg,
        #[cbor(key = 7)]
        key_source: RawKeySource,
        #[cbor(key = 8)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require_webauthn_rp_id: Option<String>,
    },

    TargetExists,
    CallerMatches {
        #[cbor(key = 4)]
        subject: SubjectRef,
    },
    OwnsVerifiedIdentity {
        #[cbor(key = 4)]
        subject: SubjectRef,
        #[cbor(key = 9)]
        identity_uri: String,
    },
    DepRecordActive {
        #[cbor(key = 10)]
        dep_idx: u8,
        #[cbor(key = 11)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_ns_owner: Option<NamespaceOwner>,
        #[cbor(key = 12)]
        expected_collection_slug: String,
        #[cbor(key = 13)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pinned_record_key: Option<ByteBuf>,
        #[cbor(key = 14)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_schema_id: Option<ByteArray<32>>,
        #[cbor(key = 26)]
        expected_instance_id: u64,
        #[cbor(key = 27)]
        expected_policy_seq: u64,
    },
    AttrCompare {
        #[cbor(key = 15)]
        lhs: AttrOperand,
        #[cbor(key = 16)]
        op: CompareOp,
        #[cbor(key = 17)]
        rhs: AttrOperand,
    },

    TkdSubIdPrefixAttr {
        #[cbor(key = 10)]
        dep_idx: u8,
        #[cbor(key = 18)]
        attr_slot: u8,
        #[cbor(key = 19)]
        delimiter: u8,
    },
    TkdSubIdPrefixKey {
        #[cbor(key = 10)]
        dep_idx: u8,
        #[cbor(key = 19)]
        delimiter: u8,
        #[cbor(key = 20)]
        key_delimiter: u8,
    },
    WallClockWindow {
        #[cbor(key = 21)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        not_before_ms: Option<u64>,
        #[cbor(key = 22)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        not_after_ms: Option<u64>,
    },
    MaxRecordTtlMs {
        #[cbor(key = 23)]
        max_ttl_ms: u64,
    },
    EnforceSchema {
        #[cbor(key = 24)]
        schema_id: ByteArray<32>,
        #[cbor(key = 25)]
        required_attr_kinds: Vec<u8>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GuardRole {
    Write,
    RevokeOrDelete,
    Veto,
    TkdRead,
}

#[derive(Clone, Copy, Default)]
struct Flow {
    // A successful branch must establish every record read by that branch.
    proves: u8,
    needs: u8,
}

fn check_source(
    role: GuardRole,
    source: RecordSource,
    slot: u8,
    flow: &mut Flow,
) -> Result<(), String> {
    if role == GuardRole::TkdRead && !matches!(source, RecordSource::ReadDep { .. }) {
        return Err("TKD read requires a dependency source".into());
    }
    if slot >= 8 || (role == GuardRole::RevokeOrDelete && source == RecordSource::TargetNew) {
        return Err("invalid record attribute source".into());
    }
    if let RecordSource::ReadDep { dep_idx } = source {
        if dep_idx >= 4 {
            return Err("record dependency slot out of bounds".into());
        }
        flow.needs |= 1 << dep_idx;
    }
    Ok(())
}

impl VerifyGuard {
    /// Check every node, even if some other branch would already authorize the call.
    /// Caches validated roles per-instance (`Task 2.2`) so repeated evaluations skip DAG traversal.
    pub fn validate(&self, role: GuardRole) -> Result<(), String> {
        let stamp56 = self.nodes_stamp56();
        if self.validated_roles.has(stamp56, role) {
            #[cfg(debug_assertions)]
            debug_assert!(self.validate_uncached(role).is_ok());
            return Ok(());
        }
        self.validate_uncached(role)?;
        self.validated_roles.insert(stamp56, role);
        Ok(())
    }

    fn validate_uncached(&self, role: GuardRole) -> Result<(), String> {
        use GuardNode::*;
        if !(1..=32).contains(&self.nodes.len()) {
            return Err("invalid record guard size".into());
        }
        let mut flow = [Flow::default(); 32];
        let mut used = 0u32;
        let mut identity_count = 0;
        let mut bound = 0u8;
        for (i, node) in self.nodes.iter().enumerate() {
            if role == GuardRole::TkdRead
                && matches!(
                    node,
                    AccountSigned { .. }
                        | RawKeySigned { .. }
                        | ThresholdKOfN { .. }
                        | TargetExists
                        | DepRecordActive {
                            expected_policy_seq: 0,
                            ..
                        }
                )
            {
                return Err("transaction predicate or unpinned version in TKD read".into());
            }
            let mut f = Flow::default();
            match node {
                AllOf { children } | AnyOf { children } | ThresholdKOfN { children, .. } => {
                    if children.is_empty() || children.len() > i {
                        return Err("invalid record guard children".into());
                    }
                    let mut mask = 0u32;
                    let mut kind = None;
                    if matches!(node, AnyOf { .. }) {
                        f.proves = 0xf;
                    }
                    for &child in children {
                        let j = child as usize;
                        if j >= i || mask & (1 << j) != 0 {
                            return Err("unordered or duplicate record edge".into());
                        }
                        mask |= 1 << j;
                        f.needs |= flow[j].needs;
                        match node {
                            AllOf { .. } => f.proves |= flow[j].proves,
                            AnyOf { .. } => f.proves &= flow[j].proves,
                            ThresholdKOfN { k, .. } => {
                                let account = match self.nodes[j] {
                                    AccountSigned { .. } => true,
                                    RawKeySigned { .. } => false,
                                    _ => {
                                        return Err(
                                            "record threshold expects direct signatures".into()
                                        )
                                    }
                                };
                                if *k == 0
                                    || usize::from(*k) > children.len()
                                    || kind.replace(account).is_some_and(|x| x != account)
                                {
                                    return Err("invalid record signature threshold".into());
                                }
                            }
                            _ => unreachable!(),
                        }
                    }
                    used |= mask;
                }
                Not { child } => {
                    let j = *child as usize;
                    if j >= i
                        || !matches!(
                            self.nodes[j],
                            TargetExists
                                | DepRecordActive {
                                    pinned_record_key: Some(_),
                                    expected_policy_seq: 1..,
                                    ..
                                }
                        )
                    {
                        return Err("unsafe record negation".into());
                    }
                    used |= 1 << j;
                }
                AccountSigned { subject, .. }
                | CallerMatches { subject }
                | OwnsVerifiedIdentity { subject, .. } => {
                    match subject {
                        SubjectRef::PinnedAccount { account } if account.is_system_reserved() => {
                            return Err("reserved record subject".into())
                        }
                        SubjectRef::RecordAttrAccount { source, attr_slot } => {
                            check_source(role, *source, *attr_slot, &mut f)?
                        }
                        _ => {}
                    }
                    if let OwnsVerifiedIdentity { identity_uri, .. } = node {
                        identity_count += 1;
                        if identity_count > 2 || identity_uri.len() > 512 {
                            return Err("record identity limit".into());
                        }
                        crate::identity::classify_identity_uri(identity_uri)?;
                    }
                }
                RawKeySigned {
                    alg,
                    key_source,
                    require_webauthn_rp_id,
                } => {
                    if !alg.raw_binding(require_webauthn_rp_id.is_some()) {
                        return Err("unsupported record raw signature".into());
                    }
                    if let RawKeySource::RecordAttrDigest { source, attr_slot } = key_source {
                        check_source(role, *source, *attr_slot, &mut f)?;
                    }
                }
                DepRecordActive {
                    dep_idx,
                    expected_ns_owner,
                    expected_collection_slug,
                    pinned_record_key,
                    expected_instance_id,
                    ..
                } => {
                    if *dep_idx >= 4
                        || bound & (1 << dep_idx) != 0
                        || *expected_instance_id == 0
                        || pinned_record_key
                            .as_ref()
                            .is_some_and(|k| !(1..=128).contains(&k.len()))
                    {
                        return Err("invalid record guard dependency".into());
                    }
                    if let Some(owner) = expected_ns_owner {
                        if !owner.is_ra() {
                            owner.account()?;
                        }
                        app_collection_state_key(owner, expected_collection_slug)?;
                    } else {
                        push_slug(&mut Vec::new(), expected_collection_slug)?;
                    }
                    f.proves = 1 << dep_idx;
                    bound |= f.proves;
                }
                AttrCompare { lhs, rhs, .. } => {
                    for operand in [lhs, rhs] {
                        match operand {
                            AttrOperand::RecordAttr { source, attr_slot } => {
                                check_source(role, *source, *attr_slot, &mut f)?
                            }
                            AttrOperand::Literal { value } => {
                                super::state::validate_attrs(std::slice::from_ref(value))?
                            }
                            _ => {}
                        }
                    }
                }
                WallClockWindow {
                    not_before_ms,
                    not_after_ms,
                } => {
                    if not_before_ms.zip(*not_after_ms).is_some_and(|(a, b)| a > b)
                        || (not_before_ms.is_none() && not_after_ms.is_none())
                    {
                        return Err("invalid record time window".into());
                    }
                }
                MaxRecordTtlMs { .. } | EnforceSchema { .. } => {
                    if role != GuardRole::Write {
                        return Err("write-only record predicate".into());
                    }
                    if let EnforceSchema {
                        required_attr_kinds: kinds,
                        ..
                    } = node
                    {
                        if kinds.len() > 8 || kinds.iter().any(|k| !(1..=4).contains(k)) {
                            return Err("bad record schema".into());
                        }
                    }
                }
                TkdSubIdPrefixAttr {
                    dep_idx,
                    attr_slot,
                    delimiter,
                } => {
                    if role != GuardRole::TkdRead || !valid_separator(*delimiter) {
                        return Err("invalid TKD prefix predicate".into());
                    }
                    check_source(
                        role,
                        RecordSource::ReadDep { dep_idx: *dep_idx },
                        *attr_slot,
                        &mut f,
                    )?;
                }
                TkdSubIdPrefixKey {
                    dep_idx,
                    delimiter,
                    key_delimiter,
                } => {
                    if role != GuardRole::TkdRead
                        || !valid_separator(*delimiter)
                        || !valid_separator(*key_delimiter)
                    {
                        return Err("invalid TKD key predicate".into());
                    }
                    check_source(role, RecordSource::ReadDep { dep_idx: *dep_idx }, 0, &mut f)?;
                }
                TargetExists => {}
            }
            f.needs &= !f.proves;
            flow[i] = f;
        }
        let last = self.nodes.len() - 1;
        if flow[last].needs != 0 || used != (1u32 << last) - 1 {
            return Err("unbound record attribute or unreachable node".into());
        }
        Ok(())
    }
}

/// A declared formal slot from the current overlay or from an authenticated proof.
/// The collection reference must have been checked against the same APPC.
pub struct ReadSlot<'a> {
    pub key: Hash256,
    pub collection: &'a CollectionRef,
    pub record: Option<&'a AppRecordValueWire>,
}

/// All signatures in the projection have already been verified (or finalized).
pub struct GuardContext<'a> {
    pub sender: AccountId,
    pub sender_alg: CosePasskeyAlg,
    pub co_is_pq: &'a dyn Fn(&AccountCoSignerClaim) -> bool,
    pub projection: &'a RecordTxProjection,
    pub owner: &'a NamespaceOwner,
    pub timestamp_ms: u64,
    pub current: Option<&'a AppStateRecord>,
    pub proposed: Option<&'a RecordInput>,
    pub deps: &'a [ReadSlot<'a>],
    pub owns_identity: &'a dyn Fn(&str, AccountId) -> bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SignerId {
    Account(AccountId),
    Raw(Hash256),
}

impl GuardContext<'_> {
    fn attr(&self, source: RecordSource, slot: u8) -> Result<Option<&ScalarAttr>, String> {
        let attrs = match source {
            RecordSource::TargetCurrent => self.current.map(|r| &r.attrs),
            RecordSource::TargetNew => self.proposed.map(|r| &r.attrs),
            RecordSource::ReadDep { dep_idx } => self
                .deps
                .get(dep_idx as usize)
                .and_then(|d| d.record)
                .filter(|r| r.record.active_at(self.timestamp_ms))
                .map(|r| &r.record.attrs),
        };
        Ok(attrs.and_then(|a| a.get(slot as usize)))
    }
    fn subject(&self, subject: SubjectRef) -> Result<Option<AccountId>, String> {
        match subject {
            SubjectRef::TxSender => Ok(Some(self.sender)),
            SubjectRef::PinnedAccount { account } => Ok(Some(account)),
            SubjectRef::RecordAttrAccount { source, attr_slot } => {
                match self.attr(source, attr_slot)? {
                    Some(ScalarAttr::Account { id }) => Ok(Some(*id)),
                    _ => Ok(None),
                }
            }
        }
    }
    fn operand(&self, op: &AttrOperand) -> Result<Option<ScalarAttr>, String> {
        Ok(match op {
            AttrOperand::Literal { value } => Some(value.clone()),
            AttrOperand::CurrentTimestampMs => Some(ScalarAttr::Uint64 {
                val: self.timestamp_ms,
            }),
            AttrOperand::CallerAccount => Some(ScalarAttr::Account { id: self.sender }),
            AttrOperand::RecordAttr { source, attr_slot } => {
                self.attr(*source, *attr_slot)?.cloned()
            }
        })
    }
    fn compare(&self, lhs: &AttrOperand, op: CompareOp, rhs: &AttrOperand) -> Result<bool, String> {
        let (Some(a), Some(b)) = (self.operand(lhs)?, self.operand(rhs)?) else {
            return Ok(false);
        };
        if std::mem::discriminant(&a) != std::mem::discriminant(&b) {
            return Ok(false);
        }
        use CompareOp::*;
        match op {
            Eq => Ok(a == b),
            Ne => Ok(a != b),
            _ => match (a, b) {
                (ScalarAttr::Uint64 { val: x }, ScalarAttr::Uint64 { val: y }) => Ok(match op {
                    Ge => x >= y,
                    Le => x <= y,
                    BitMaskAll => x & y == y,
                    BitMaskAny => x & y != 0,
                    _ => unreachable!(),
                }),
                _ => Ok(false),
            },
        }
    }
}

impl VerifyGuard {
    pub fn evaluate(&self, role: GuardRole, ctx: &GuardContext<'_>) -> Result<bool, String> {
        self.evaluate_inner(role, ctx, None)
    }
    pub(super) fn evaluate_inner(
        &self,
        role: GuardRole,
        ctx: &GuardContext<'_>,
        sub: Option<&str>,
    ) -> Result<bool, String> {
        if sub.is_some() != (role == GuardRole::TkdRead) {
            return Err("missing TKD read context".into());
        }
        self.validate(role)?;
        if ctx.deps.len() != ctx.projection.read_deps.len()
            || ctx.deps.len() > 4
            || ctx
                .deps
                .iter()
                .zip(&ctx.projection.read_deps)
                .any(|(d, k)| d.key != **k)
        {
            return Err("record declaration mismatch".into());
        }
        use GuardNode::*;
        let mut yes = [false; 32];
        let mut subjects = [None; 32];
        for (i, node) in self.nodes.iter().enumerate() {
            yes[i] = match node {
                AllOf { children } => children.iter().all(|&j| yes[j as usize]),
                AnyOf { children } => children.iter().any(|&j| yes[j as usize]),
                ThresholdKOfN { children, k } => {
                    children
                        .iter()
                        .filter_map(|&j| subjects[j as usize])
                        .collect::<BTreeSet<_>>()
                        .len()
                        >= *k as usize
                }
                Not { child } => {
                    if let DepRecordActive { dep_idx, .. } = &self.nodes[*child as usize] {
                        if ctx.deps.get(*dep_idx as usize).is_none() {
                            return Err("missing negative record dependency".into());
                        }
                    }
                    !yes[*child as usize]
                }
                TargetExists => ctx.current.is_some(),
                AccountSigned {
                    subject,
                    require_pq,
                } => {
                    let id = ctx.subject(*subject)?;
                    if let Some(id) = id {
                        if (id == ctx.sender && (!require_pq || ctx.sender_alg.is_pq()))
                            || ctx
                                .projection
                                .co_signers
                                .iter()
                                .any(|s| s.account == id && (!require_pq || (ctx.co_is_pq)(s)))
                        {
                            subjects[i] = Some(SignerId::Account(id));
                        }
                    }
                    subjects[i].is_some()
                }
                RawKeySigned {
                    alg,
                    key_source,
                    require_webauthn_rp_id,
                } => {
                    let digest = match key_source {
                        RawKeySource::PinnedDigest { pubkey_sha256 } => Some(**pubkey_sha256),
                        RawKeySource::RecordAttrDigest { source, attr_slot } => {
                            match ctx.attr(*source, *attr_slot)? {
                                Some(ScalarAttr::Bytes32 { digest }) => Some(**digest),
                                _ => None,
                            }
                        }
                    };
                    if let Some(hash) = digest {
                        if ctx.projection.raw_signers.iter().any(|s| {
                            s.alg == *alg
                                && *s.pubkey_sha256 == hash
                                && s.rp_id_sha256 == require_webauthn_rp_id.as_deref().map(rp_hash)
                        }) {
                            subjects[i] = Some(SignerId::Raw(hash));
                        }
                    }
                    subjects[i].is_some()
                }
                CallerMatches { subject } => ctx.subject(*subject)? == Some(ctx.sender),
                OwnsVerifiedIdentity {
                    subject,
                    identity_uri,
                } => ctx
                    .subject(*subject)?
                    .is_some_and(|id| (ctx.owns_identity)(identity_uri, id)),
                DepRecordActive {
                    dep_idx,
                    expected_ns_owner,
                    expected_collection_slug,
                    pinned_record_key,
                    expected_schema_id,
                    expected_instance_id,
                    expected_policy_seq,
                } => {
                    let Some(d) = ctx.deps.get(*dep_idx as usize) else {
                        continue;
                    };
                    let col = d.collection;
                    if col.ns_owner != *expected_ns_owner.as_ref().unwrap_or(ctx.owner)
                        || col.collection_slug != *expected_collection_slug
                        || col.expected_instance_id != *expected_instance_id
                        || col.expected_policy_seq == 0
                        || (*expected_policy_seq != 0
                            && col.expected_policy_seq != *expected_policy_seq)
                    {
                        return Err("record dependency reference mismatch".into());
                    }
                    if let Some(key) = pinned_record_key {
                        if col.record_key(FORMAL_SLOT, key)? != d.key {
                            return Err("wrong pinned record key".into());
                        }
                    }
                    if let Some(row) = d.record {
                        if row.instance_id != col.expected_instance_id
                            || row.ns_owner != col.ns_owner
                            || row.collection_slug != col.collection_slug
                            || col.record_key(FORMAL_SLOT, &row.record_key)? != d.key
                            || row.slot_kind != FORMAL_SLOT
                            || expected_schema_id.is_some_and(|id| id != row.record.schema_id)
                        {
                            return Err("record dependency preimage or schema mismatch".into());
                        }
                        row.record.active_at(ctx.timestamp_ms)
                    } else {
                        if pinned_record_key.is_none() {
                            return Err("unproven record key preimage".into());
                        }
                        false
                    }
                }
                TkdSubIdPrefixAttr {
                    dep_idx,
                    attr_slot,
                    delimiter,
                } => match ctx.attr(RecordSource::ReadDep { dep_idx: *dep_idx }, *attr_slot)? {
                    Some(ScalarAttr::ShortAscii { text }) => {
                        matches_prefix(sub, text.as_bytes(), *delimiter)
                    }
                    _ => false,
                },
                TkdSubIdPrefixKey {
                    dep_idx,
                    delimiter,
                    key_delimiter,
                } => {
                    let Some(r) = ctx.deps.get(*dep_idx as usize).and_then(|d| d.record) else {
                        continue;
                    };
                    let Some((prefix, _)) = split_component(&r.record_key, *key_delimiter) else {
                        return Err("invalid delimited TKD record key".into());
                    };
                    r.record.active_at(ctx.timestamp_ms) && matches_prefix(sub, prefix, *delimiter)
                }
                AttrCompare { lhs, op, rhs } => ctx.compare(lhs, *op, rhs)?,
                WallClockWindow {
                    not_before_ms,
                    not_after_ms,
                } => {
                    not_before_ms.is_none_or(|n| n <= ctx.timestamp_ms)
                        && not_after_ms.is_none_or(|n| n >= ctx.timestamp_ms)
                }
                MaxRecordTtlMs { max_ttl_ms } => ctx.proposed.is_some_and(|r| {
                    if *max_ttl_ms == 0 {
                        r.expires_at_unix_ms == 0
                    } else {
                        r.expires_at_unix_ms > ctx.timestamp_ms
                            && r.expires_at_unix_ms - ctx.timestamp_ms <= *max_ttl_ms
                    }
                }),
                EnforceSchema {
                    schema_id,
                    required_attr_kinds,
                } => ctx.proposed.is_some_and(|r| {
                    r.schema_id == *schema_id
                        && r.attrs
                            .iter()
                            .map(|v| match v {
                                ScalarAttr::Uint64 { .. } => 1,
                                ScalarAttr::Account { .. } => 2,
                                ScalarAttr::Bytes32 { .. } => 3,
                                ScalarAttr::ShortAscii { .. } => 4,
                            })
                            .eq(required_attr_kinds.iter().copied())
                }),
            };
        }
        Ok(yes[self.nodes.len() - 1])
    }
}

fn valid_separator(b: u8) -> bool {
    b"._:/@+-".contains(&b)
}

fn split_component(bytes: &[u8], delimiter: u8) -> Option<(&[u8], &[u8])> {
    if !bytes.is_ascii() || bytes.iter().any(|b| !b.is_ascii_graphic()) {
        return None;
    }
    let at = bytes.iter().position(|b| *b == delimiter)?;
    (at > 0 && at + 1 < bytes.len()).then(|| (&bytes[..at], &bytes[at + 1..]))
}
fn matches_prefix(sub: Option<&str>, prefix: &[u8], delimiter: u8) -> bool {
    sub.and_then(|s| split_component(s.as_bytes(), delimiter))
        .is_some_and(|(p, _)| p == prefix)
}

fn rp_hash(rp: &str) -> ByteArray<32> {
    use sha2::{Digest, Sha256};
    Hash256::from(Sha256::digest(rp.as_bytes())).into()
}
impl AppCollectionSpec {
    pub(super) fn check_rp_guards(&self, q4: Option<Q4Schedule>) -> Result<(), String> {
        for g in [
            Some(&self.write_guard),
            self.revoke_or_delete_guard.as_ref(),
            self.veto_guard.as_ref(),
            self.tkd_read_guard.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            for node in &g.nodes {
                if let GuardNode::RawKeySigned {
                    require_webauthn_rp_id: Some(rp),
                    ..
                } = node
                {
                    if q4.is_none_or(|s| s.rp_id_sha256 != rp_hash(rp)) {
                        return Err("unregistered record RP".into());
                    }
                }
            }
        }
        Ok(())
    }
}
