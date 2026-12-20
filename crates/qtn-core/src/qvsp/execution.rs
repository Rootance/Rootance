//! Pure planning over the current overlay, followed by settlement in the
//! transaction's existing fee/nonce savepoint.
use super::*;

type Rows<'a> = OverlayMap<'a, Hash256, AppValue>;

/// Position after proposer filtering and same-sender ordering.
#[derive(Clone, Copy)]
pub(crate) struct Position {
    pub height: u64,
    pub ordinal: u32,
    pub timestamp_ms: u64,
}

pub(crate) struct Plan {
    pub gas: u64,
    next: QvspEconomics,
    previous: u64,
    replacement: u64,
    writes: BTreeMap<Hash256, Option<AppValue>>,
}

fn adjust(current: u64, old: u64, new: u64) -> Result<u64, String> {
    current
        .checked_sub(old)
        .and_then(|x| x.checked_add(new))
        .ok_or_else(|| "invalid QVSP balance".into())
}

impl Plan {
    pub(crate) fn settle(
        self,
        account: &mut AccountState,
        rows: &mut Rows<'_>,
        economics: &mut Option<QvspEconomics>,
    ) -> Result<(), String> {
        if self.replacement > self.previous {
            account.consume_gas(self.replacement - self.previous)?;
        } else {
            account.received_gas = account
                .received_gas
                .checked_add(self.previous - self.replacement)
                .ok_or("QVSP refund overflow")?;
        }
        account.locked_storage_gas =
            adjust(account.locked_storage_gas, self.previous, self.replacement)?;
        *economics = Some(self.next);
        for (key, value) in self.writes {
            if let Some(v) = value {
                rows.insert(key, v);
            } else {
                rows.remove(&key);
            }
        }
        Ok(())
    }
}

fn collection<'a>(
    rows: &'a Rows<'_>,
    target: &CollectionRef,
) -> Result<&'a AppCollectionSpec, String> {
    let Some(AppValue::Collection(v)) = rows.get(&target.key()?) else {
        return Err("unknown QVSP collection".into());
    };
    if v.spec.instance_id != target.expected_instance_id
        || v.spec.policy_seq != target.expected_policy_seq
    {
        return Err("stale QVSP reference".into());
    }
    Ok(&v.spec)
}

impl QvspRequest {
    pub(crate) fn plan(
        &self,
        sender: AccountId,
        rows: &Rows<'_>,
        economics: Option<QvspEconomics>,
        pos: Position,
    ) -> Result<Plan, String> {
        use QvspAction::*;
        let mut next = economics
            .filter(|e| pos.height >= e.activation_height)
            .ok_or("QVSP inactive")?;
        // access_set has already checked ownership, shape and the signed projection.
        let target = &self.target;
        let ck = target.key()?;
        for (key, col) in self.projection.read_deps.iter().zip(&self.read_collections) {
            let s = collection(rows, col)?;
            let Some(AppValue::Record(r)) = rows.get(&**key) else {
                return Err("missing QVSP dependency".into());
            };
            if r.instance_id != s.instance_id
                || r.ns_owner != s.ns_owner
                || r.collection_slug != s.collection_slug
                || (r.record.expires_at_unix_ms != 0
                    && pos.timestamp_ms > r.record.expires_at_unix_ms)
            {
                return Err("inactive QVSP dependency".into());
            }
        }
        let mut writes = BTreeMap::new();
        let (gas, previous, replacement) = match &self.action {
            CreateAppCollection {
                mutation_mode,
                bond_mode,
                vault_bond_gas,
            } => {
                if rows.get(&ck).is_some() {
                    return Err("QVSP collection exists".into());
                }
                let spec = AppCollectionSpec {
                    version: 1,
                    ns_owner: target.ns_owner.clone(),
                    collection_slug: target.collection_slug.clone(),
                    mutation_mode: mutation_mode.clone(),
                    bond_mode: *bond_mode,
                    vault_bond_gas: *vault_bond_gas,
                    vault_sponsor: sender,
                    max_record_bytes: MAX_APP_RECORD_WIRE_BYTES as u16,
                    write_guard: VerifyGuard::owner(sender),
                    spec_locked_bond_gas: 0,
                    active_record_count: 0,
                    instance_id: next.next_collection_instance_id,
                    policy_seq: 1,
                    allocated_record_bond_gas: 0,
                };
                next.next_collection_instance_id = next
                    .next_collection_instance_id
                    .checked_add(1)
                    .ok_or("QVSP instance overflow")?;
                let value = AppValue::Collection(AppCollectionValueWire { spec }).priced()?;
                let amount = value
                    .bond()
                    .checked_add(*vault_bond_gas)
                    .ok_or("QVSP vault overflow")?;
                writes.insert(ck, Some(value));
                (5, 0, amount)
            }
            DeleteAppCollection => {
                let s = collection(rows, target)?;
                if s.active_record_count != 0
                    || s.vault_bond_gas != 0
                    || s.allocated_record_bond_gas != 0
                {
                    return Err("QVSP collection not empty".into());
                }
                writes.insert(ck, None);
                (0, s.spec_locked_bond_gas, 0)
            }
            action => {
                let mut s = collection(rows, target)?.clone();
                let (gas, old, new) = match action {
                    ManageCollectionBond { amount, withdraw } => {
                        if s.bond_mode != BondAccountingMode::CollectionVault || *amount == 0 {
                            return Err("invalid QVSP vault operation".into());
                        }
                        let before = s.vault_bond_gas;
                        s.vault_bond_gas = if *withdraw {
                            adjust(before, *amount, 0)?
                        } else {
                            adjust(before, 0, *amount)?
                        };
                        (1, before, s.vault_bond_gas)
                    }
                    _ => {
                        let gas = self.plan_record(rows, &s, pos, &mut writes)?;
                        let mut old = 0u64;
                        let mut new = 0u64;
                        for (k, v) in &writes {
                            if let Some(r) = rows.get(k) {
                                old = old.checked_add(r.bond()).ok_or("QVSP old bond overflow")?;
                                s.active_record_count = adjust(s.active_record_count, 1, 0)?;
                            }
                            if let Some(r) = v {
                                new = new.checked_add(r.bond()).ok_or("QVSP new bond overflow")?;
                                s.active_record_count = adjust(s.active_record_count, 0, 1)?;
                            }
                        }
                        if s.bond_mode == BondAccountingMode::CollectionVault {
                            s.vault_bond_gas = adjust(s.vault_bond_gas, 0, old)?
                                .checked_sub(new)
                                .ok_or("insufficient QVSP vault")?;
                            s.allocated_record_bond_gas =
                                adjust(s.allocated_record_bond_gas, old, new)?;
                            (gas, 0, 0)
                        } else {
                            (gas, old, new)
                        }
                    }
                };
                let v = AppValue::Collection(AppCollectionValueWire { spec: s });
                v.encode()?;
                writes.insert(ck, Some(v));
                (gas, old, new)
            }
        };
        // A release is credited after fee collection. It cannot finance the fee.
        let debit = gas
            .checked_add(replacement.saturating_sub(previous))
            .ok_or("QVSP debit overflow")?;
        if debit > self.max_debit_gas {
            return Err("QVSP signed debit limit exceeded".into());
        }
        next.locked_storage_gas_supply =
            adjust(next.locked_storage_gas_supply, previous, replacement)?;
        Ok(Plan {
            gas,
            next,
            previous,
            replacement,
            writes,
        })
    }

    fn plan_record(
        &self,
        rows: &Rows<'_>,
        s: &AppCollectionSpec,
        pos: Position,
        writes: &mut BTreeMap<Hash256, Option<AppValue>>,
    ) -> Result<u64, String> {
        use QvspAction::*;
        let target = &self.target;
        match &self.action {
            PutAppRecord { value: v } | StageAppRecord { value: v } => {
                let f = target.record_key(FORMAL_SLOT, &v.record_key)?;
                let c = target.record_key(STAGED_SLOT, &v.record_key)?;
                let seq = match rows.get(&f) {
                    Some(AppValue::Record(r)) => r.record.seq_no,
                    None => 0,
                    _ => return Err("wrong QVSP formal row".into()),
                };
                if seq != v.expected_seq_no
                    || rows.get(&c).is_some()
                    || (matches!(s.mutation_mode, MutationMode::ImmutableOnce) && seq != 0)
                {
                    return Err("QVSP write conflict".into());
                }
                let staged = matches!(self.action, StageAppRecord { .. });
                let delay = match s.mutation_mode {
                    MutationMode::TimelockStaged { delay_ms } if staged => delay_ms,
                    MutationMode::MonotonicSeq | MutationMode::ImmutableOnce if !staged => 0,
                    _ => return Err("QVSP mutation mode mismatch".into()),
                };
                let after = pos
                    .timestamp_ms
                    .checked_add(delay)
                    .ok_or("QVSP delay overflow")?;
                if v.expires_at_unix_ms != 0 && v.expires_at_unix_ms <= after {
                    return Err("invalid QVSP expiration".into());
                }
                if staged && (pos.height > u64::MAX >> 16 || pos.ordinal > u16::MAX as u32) {
                    return Err("QVSP candidate id overflow".into());
                }
                let row = AppStagedValueWire {
                    ns_owner: s.ns_owner.clone(),
                    collection_slug: s.collection_slug.clone(),
                    slot_kind: STAGED_SLOT,
                    record_key: v.record_key.clone(),
                    instance_id: s.instance_id,
                    candidate: StagedRecordCandidate {
                        candidate_id: (pos.height << 16) | u64::from(pos.ordinal),
                        base_seq_no: seq,
                        next_schema_id: v.schema_id,
                        next_expires_at_unix_ms: v.expires_at_unix_ms,
                        next_attrs: v.attrs.clone(),
                        next_body: v.body.clone(),
                        executable_after_unix_ms: after,
                        proposer: s.vault_sponsor,
                        staged_bond_gas: 0,
                        staged_bond_payer: s.payer(),
                        base_policy_seq: s.policy_seq,
                    },
                };
                let (k, value) = if staged {
                    (c, AppValue::Staged(row).priced()?)
                } else {
                    (f, row.activate(pos.height, pos.ordinal, pos.timestamp_ms)?)
                };
                let fee = value
                    .payload_bytes()?
                    .div_ceil(1024)
                    .checked_add(2)
                    .and_then(|x| x.checked_add(self.projection.read_deps.len() as u64))
                    .ok_or("QVSP fee overflow")?;
                writes.insert(k, Some(value));
                Ok(fee)
            }
            ActivateStagedAppRecord {
                record_key,
                candidate_id,
            }
            | VetoStagedAppRecord {
                record_key,
                candidate_id,
            } => {
                let c = target.record_key(STAGED_SLOT, record_key)?;
                let Some(AppValue::Staged(row)) = rows.get(&c) else {
                    return Err("QVSP candidate absent".into());
                };
                let v = &row.candidate;
                if v.candidate_id != *candidate_id
                    || v.base_policy_seq != s.policy_seq
                    || row.instance_id != s.instance_id
                {
                    return Err("stale QVSP candidate".into());
                }
                let expired =
                    v.next_expires_at_unix_ms != 0 && pos.timestamp_ms > v.next_expires_at_unix_ms;
                writes.insert(c, None);
                if matches!(self.action, VetoStagedAppRecord { .. }) {
                    if pos.timestamp_ms >= v.executable_after_unix_ms && !expired {
                        return Err("QVSP veto window closed".into());
                    }
                    return Ok(0);
                }
                if pos.timestamp_ms < v.executable_after_unix_ms || expired {
                    return Err("QVSP candidate outside activation window".into());
                }
                let f = target.record_key(FORMAL_SLOT, record_key)?;
                match rows.get(&f) {
                    Some(AppValue::Record(r)) if r.record.seq_no == v.base_seq_no => {}
                    None if v.base_seq_no == 0 => {}
                    _ => return Err("stale QVSP candidate base".into()),
                }
                writes.insert(
                    f,
                    Some(row.activate(pos.height, pos.ordinal, pos.timestamp_ms)?),
                );
                Ok(1)
            }
            _ => Err("expected QVSP record action".into()),
        }
    }
}
