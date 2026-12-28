use super::*;
use crate::chain_kernel::ChainLedgerSnapshot;

impl G2Schedule {
    pub(crate) fn rules(&self) -> GovernanceModuleConfig {
        GovernanceModuleConfig {
            weight_source: VoteWeightSource::NativeL1MatureStake,
            permissions_mask: 0,
            allowed_target_collections: vec![],
            max_spend_per_proposal_urta: 0,
            proposer_guard: VerifyGuard::owner(self.sponsor),
            security_veto_guard: None,
            quorum_bps: 4000,
            pass_threshold_bps: 6670,
            veto_threshold_bps: 3340,
            voting_period_ms: 7 * DAY_MS,
            timelock_delay_ms: 3 * DAY_MS,
            min_proposal_deposit_gas: 1000,
            allow_sealed_ballots: false,
        }
    }
    pub(crate) fn descriptor(&self, slug: &str) -> Result<AppCollectionSpec, String> {
        let target = self.table(slug)?;
        let role = match slug {
            "config" => Some(ModuleRole::Config),
            "proposals" => Some(ModuleRole::Proposals),
            "ballots" => Some(ModuleRole::Ballots),
            _ => None,
        };
        Ok(AppCollectionSpec {
            storage_bytes_per_gas: 0,
            version: 1,
            ns_owner: target.ns_owner,
            collection_slug: target.collection_slug,
            mutation_mode: if role == Some(ModuleRole::Ballots) {
                MutationMode::ImmutableOnce
            } else {
                MutationMode::MonotonicSeq
            },
            bond_mode: if role == Some(ModuleRole::Proposals) {
                BondAccountingMode::RecordCreatorPayer
            } else {
                BondAccountingMode::CollectionVault
            },
            vault_bond_gas: 0,
            vault_sponsor: self.sponsor,
            max_record_bytes: 4096,
            write_guard: VerifyGuard::owner(self.sponsor),
            revoke_or_delete_guard: None,
            veto_guard: None,
            tkd_read_guard: None,
            spec_locked_bond_gas: 0,
            active_record_count: 0,
            instance_id: target.expected_instance_id,
            policy_seq: 1,
            allocated_record_bond_gas: 0,
            fixed_template_id: None,
            module: role.map(|role| ModuleBinding {
                instance_slug: "core".into(),
                config_instance: self.first_instance,
                role,
            }),
            bound_weight_slot: None,
            total_active_weight: 0,
        })
    }
    pub(crate) fn check_table(&self, s: &AppCollectionSpec, height: u64) -> Result<(), String> {
        if s.collection_slug == BULLETINS
            && height >= self.activation_height
            && s.instance_id >= self.first_instance + 6
            && s.module.is_none()
            && s.fixed_template_id.is_none()
            && s.bound_weight_slot.is_none()
            && s.vault_sponsor == self.sponsor
            && s.mutation_mode == MutationMode::MonotonicSeq
            && s.bond_mode == BondAccountingMode::CollectionVault
        {
            return Ok(());
        }
        let mut expected = self.descriptor(&s.collection_slug)?;
        expected.spec_locked_bond_gas = s.spec_locked_bond_gas;
        expected.vault_bond_gas = s.vault_bond_gas;
        expected.allocated_record_bond_gas = s.allocated_record_bond_gas;
        expected.active_record_count = s.active_record_count;
        if &expected != s {
            return Err("altered system descriptor".into());
        }
        Ok(())
    }
}
pub(crate) fn system_row(
    spec: &AppCollectionSpec,
    key: &[u8],
    seq: u64,
    body: Vec<u8>,
    pos: Position,
) -> Result<AppValue, String> {
    let config = spec.collection_slug == "config";
    AppValue::Record(AppRecordValueWire {
        ns_owner: NamespaceOwner::gov(),
        collection_slug: spec.collection_slug.clone(),
        slot_kind: 0,
        record_key: key.to_vec().into(),
        instance_id: spec.instance_id,
        cache: AppWireCache::default(),
        record: AppStateRecord {
            storage_bytes_per_gas: spec.storage_bytes_per_gas,
            schema_id: if config {
                GOV_CONFIG_SCHEMA
            } else {
                GOV_SYSTEM_SCHEMA
            }
            .into(),
            seq_no: seq,
            status: RecordLifecycleStatus::Active,
            updated_at_height: pos.height,
            updated_at_tx_idx: pos.ordinal,
            updated_at_unix_ms: pos.timestamp_ms,
            expires_at_unix_ms: 0,
            attrs: vec![],
            body: body.into(),
            locked_bond_gas: 0,
            bond_payer: None,
            revocable: false,
            module_role: config.then_some(ModuleRole::Config),
        },
    })
    .priced()
}

impl ChainLedgerSnapshot {
    /// Fund the six fixed system tables once, after the optional Q3/Q4
    /// schedules. No running network can install them by transaction.
    pub fn schedule_records_g2(
        &mut self,
        height: u64,
        sponsor: AccountId,
        reviewer: AccountId,
        mut council: [AccountId; 5],
        ballot_vault: u64,
    ) -> Result<(), String> {
        if !self.unsealed_head() || self.height != 0 || height == 0 {
            return Err("G2 requires unsealed genesis".into());
        }
        let mut q = self.records.ok_or("G2 requires Q1/G1")?;
        if q.g2.is_some() || !q.g1_active(height) {
            return Err("invalid G2 activation".into());
        }
        council.sort();
        if council.contains(&reviewer)
            || council.iter().chain([&reviewer, &sponsor]).any(|id| {
                !self
                    .accounts
                    .iter()
                    .any(|a| a.account_id == *id && a.pq_lock)
            })
        {
            return Err("G2 requires distinct PQ council and reviewer plus a PQ sponsor".into());
        }
        let schedule = G2Schedule {
            activation_height: height,
            first_instance: q.next_collection_instance_id,
            sponsor,
            reviewer,
            council,
        };
        q.next_collection_instance_id = q
            .next_collection_instance_id
            .checked_add(6)
            .ok_or("system instance overflow")?;
        q.g2 = Some(schedule);
        q.protocol = Some(ProtocolRuntime::default());
        let mut operators = vec![];
        for raw in &self.app_rows {
            if let AppValue::Record(row) = AppValue::decode(raw)? {
                if row.ns_owner.is_ra() && row.collection_slug == ACCREDITATIONS {
                    let Some(ScalarAttr::Account { id }) = row.record.attrs.first() else {
                        return Err("invalid RA grant".into());
                    };
                    operators.push((
                        authority_index(*id),
                        std::str::from_utf8(&row.record_key)
                            .map_err(|_| "bad RA slug")?
                            .to_owned(),
                    ));
                }
            }
        }
        let mut extra = vec![];
        let mut gas = 0u64;
        for name in G2_TABLES {
            let mut s = schedule.descriptor(name)?;
            s.vault_bond_gas = match name {
                "ballots" => ballot_vault,
                "config" | MANDATES | UPGRADE | COUNCIL => 96,
                _ => 0,
            };
            let body = match name {
                "config" => Some(encode(&GovernanceState::initial(schedule.rules()))?),
                COUNCIL => Some(encode(&council)?),
                _ => None,
            };
            if let Some(body) = body {
                let v = system_row(
                    &s,
                    CONFIG_KEY,
                    1,
                    body,
                    Position {
                        height: 0,
                        ordinal: 0,
                        timestamp_ms: self.last_block_timestamp_ms,
                    },
                )?;
                s.allocated_record_bond_gas = v.bond();
                s.active_record_count = 1;
                extra.push(ByteBuf::from(v.encode()?));
            }
            if name == COUNCIL {
                for (key, slug) in &operators {
                    let v = system_row(
                        &s,
                        key,
                        1,
                        encode(slug)?,
                        Position {
                            height: 0,
                            ordinal: 0,
                            timestamp_ms: self.last_block_timestamp_ms,
                        },
                    )?;
                    s.allocated_record_bond_gas = s
                        .allocated_record_bond_gas
                        .checked_add(v.bond())
                        .ok_or("operator index overflow")?;
                    s.active_record_count = s
                        .active_record_count
                        .checked_add(1)
                        .ok_or("operator index overflow")?;
                    extra.push(ByteBuf::from(v.encode()?));
                }
            }
            let v = AppValue::Collection(AppCollectionValueWire::new(s)).priced()?;
            let AppValue::Collection(c) = &v else {
                unreachable!()
            };
            gas = gas
                .checked_add(c.spec.total_bond()?)
                .ok_or("genesis vault overflow")?;
            extra.push(ByteBuf::from(v.encode()?));
        }
        q.locked_storage_gas_supply = q
            .locked_storage_gas_supply
            .checked_add(gas)
            .ok_or("G2 storage overflow")?;
        q.validate(0, self.total_gas_supply)?;
        let a = self
            .accounts
            .iter_mut()
            .find(|a| a.account_id == sponsor)
            .ok_or("unknown sponsor")?;
        let locked = a
            .locked_storage_gas
            .checked_add(gas)
            .ok_or("G2 storage overflow")?;
        a.consume_gas(gas)?;
        a.locked_storage_gas = locked;
        self.app_rows.extend(extra);
        self.records = Some(q);
        Ok(())
    }
}

impl GovernanceProposal {
    pub(crate) fn validate_protocol(&self, q: RecordsEconomics) -> Result<(), String> {
        let g = q
            .g2_at(self.created_height)
            .ok_or("premature protocol proposal")?;
        let a = self.system_action()?;
        let c = self.control.as_ref().ok_or("missing protocol controls")?;
        let (deposit, duration, delay) = a.class().terms();
        let seats = a.class() == ProtocolClass::Upgrade;
        if self.config_instance != g.first_instance
            || self.config_version != 1
            || !self.native
            || deposit != self.deposit_gas
            || self.sealed.is_none()
                && (self.start_ms.checked_add(duration) != Some(self.deadline_ms)
                    || self.deadline_ms.checked_add(delay) != Some(self.executable_after_unix_ms))
            || seats == c.seats.is_empty()
            || c.seats.len() > 64
            || c.seats.windows(2).any(|w| w[0] >= w[1])
            || c.seats.iter().any(|id| id.is_system_reserved())
            || c.yes
                .checked_add(c.no)
                .is_none_or(|n| n as usize > c.seats.len())
            || (!a.needs_endorsement() && c.review != ComplianceReview::Pending)
            || (self.status == GOV_EXECUTED
                && (a.needs_endorsement() && c.review != ComplianceReview::Endorsed
                    || !a.class().outcome(&self.tally, c)?.0))
        {
            return Err("inconsistent protocol decision".into());
        }
        let ticket = matches!(
            a,
            SystemGovAction::UpdateDacmeOrBeaconRoster {
                next_dacme_attestor_pks_digest: Some(_),
                ..
            }
        );
        if (self.status == GOV_EXECUTED && ticket && c.handover_until == 0)
            || (!ticket && (c.handover_until != 0 || c.delivered))
        {
            return Err("invalid roster ticket".into());
        }
        Ok(())
    }
}
impl G2Schedule {
    pub(crate) fn validate_registry(
        self,
        s: &ChainLedgerSnapshot,
        rows: &BTreeMap<Hash256, AppValue>,
    ) -> Result<(), String> {
        let rt = s
            .records
            .and_then(|q| q.protocol)
            .ok_or("missing G2 runtime")?;
        let pq: BTreeSet<_> = s
            .accounts
            .iter()
            .filter(|a| a.pq_lock)
            .map(|a| a.account_id)
            .collect();
        if !pq.contains(&self.sponsor) || !pq.contains(&self.reviewer) {
            return Err("missing PQ protocol roles".into());
        }
        for name in G2_TABLES {
            if !matches!(
                rows.get(&self.table(name)?.key()?),
                Some(AppValue::Collection(_))
            ) {
                return Err("incomplete system module".into());
            }
        }
        let Some(AppValue::Record(r)) = rows.get(&self.table(COUNCIL)?.record_key(0, CONFIG_KEY)?)
        else {
            return Err("missing council".into());
        };
        let members: [AccountId; 5] = governance::decode(&r.record.body)?;
        if s.records
            .and_then(|q| q.g3)
            .is_some_and(|g| g.mirrors.iter().any(|m| members.contains(m)))
            || members.contains(&self.reviewer)
            || members.iter().any(|id| !pq.contains(id))
            || members.windows(2).any(|w| w[0] >= w[1])
            || (s.height < self.activation_height && members != self.council)
        {
            return Err("invalid council membership".into());
        }
        let mut upgrade = None;
        for row in rows.values() {
            let AppValue::Record(r) = row else { continue };
            if r.ns_owner.is_ra() && r.collection_slug == ACCREDITATIONS {
                let Some(ScalarAttr::Account { id }) = r.record.attrs.first() else {
                    return Err("missing RA operator".into());
                };
                let key = self.table(COUNCIL)?.record_key(0, &authority_index(*id))?;
                let Some(AppValue::Record(index)) = rows.get(&key) else {
                    return Err("missing operator index".into());
                };
                let name: String = governance::decode(&index.record.body)?;
                if name.as_bytes() != r.record_key.as_slice() {
                    return Err("wrong RA operator binding".into());
                }
            }
            if !r.ns_owner.is_gov()
                || r.record.module_role.is_some()
                || r.collection_slug == BULLETINS
            {
                continue;
            }
            if *r.record.schema_id != GOV_SYSTEM_SCHEMA
                || r.record.expires_at_unix_ms != 0
                || r.record.status != RecordLifecycleStatus::Active
                || (r.collection_slug != COUNCIL
                    && r.record.updated_at_height < self.activation_height)
            {
                return Err("invalid control record".into());
            }
            match r.collection_slug.as_str() {
                UPGRADE => {
                    let p: UpgradePlan = governance::decode(&r.record.body)?;
                    if r.record_key.as_slice() != CONFIG_KEY
                        || p.spec.upgrade_id != rt.last_upgrade_id
                        || p.executed_height > s.height
                        || p.executed_ms > s.last_block_timestamp_ms
                    {
                        return Err("inconsistent upgrade record".into());
                    }
                    let b = p
                        .spec
                        .boundary(p.executed_height, p.executed_ms, p.hotfix)?;
                    if !p.cancelled {
                        upgrade = Some(b);
                    }
                }
                MANDATES => {
                    let m: ActiveCommitteeMandate = governance::decode(&r.record.body)?;
                    if m.config_instance != self.first_instance
                        || m.proposal_id == 0
                        || r.record_key.as_slice() != [m.slot.tag_byte()]
                        || m.slot != Slot::Tkd && !m.endorsed
                        || m.consumed && *m.rotation == [0; 32]
                    {
                        return Err("invalid persisted mandate".into());
                    }
                }
                COUNCIL
                    if r.record_key.as_slice() == CONFIG_KEY
                        || r.record_key.starts_with(b"ra/") => {}
                _ => return Err("unrecognized protocol row".into()),
            }
        }
        if rt
            .pending
            .is_some_and(|b| b.due(s.height, s.last_block_timestamp_ms) || Some(b) != upgrade)
            || rt
                .active
                .is_some_and(|b| !b.due(s.height, s.last_block_timestamp_ms) || b.halt)
            || (upgrade.is_some() && upgrade != rt.pending.or(rt.active))
        {
            return Err("inconsistent upgrade activation".into());
        }
        Ok(())
    }
}
