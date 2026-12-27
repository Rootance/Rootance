//! The reservation is a proposer preference. Only the maintenance ceiling is consensus-critical.
use super::{AccountId, MempoolTxEntry, SignedPasskeyTx, MAX_PROPOSAL_USER_TXS};
use rta_core::chain_kernel::{
    SystemPrimitivePayload, MAX_BLOCK_TKD_ADMISSIONS_PER_SHARD, MAX_BLOCK_TOTAL_THRESHOLD_ORDERS,
    MAX_BLOCK_X509_ADMISSIONS,
};
use rta_core::qvsp::{EMERGENCY_RESERVE, MAX_BACKGROUND_TXS, MAX_REVEALS_PER_BLOCK};
use std::collections::{BTreeMap, VecDeque};

fn threshold_bucket_kind(payload: &SystemPrimitivePayload) -> Option<Option<[u8; 32]>> {
    if let Some(master) = payload.governance_pulse_master() {
        return Some(Some(master));
    }
    match payload {
        SystemPrimitivePayload::DeriveTkdByKey { master_key_id, .. } => {
            Some(Some(**master_key_id))
        }
        SystemPrimitivePayload::CallAppVaultDerive { .. }
        | SystemPrimitivePayload::CallTimelockDerive { .. }
        | SystemPrimitivePayload::DeriveTkdIdentityKey { .. } => Some(Some([0u8; 32])),
        SystemPrimitivePayload::RequestThresholdX509Cert { .. } => Some(None),
        _ => None,
    }
}

pub(crate) fn tx_wire_cost(tx: &SignedPasskeyTx) -> Option<usize> {
    let bytes = cbor2::serialized_size(tx).ok()?;
    // Account for separate canonical and witness framing, including all auxiliary signatures.
    let split = cbor2::serialized_size(&tx.split_witness()).ok()?;
    usize::try_from(bytes.max(split)).ok()
}

/// Arrival order, except that the rest of a micro-batch directly follows its first transaction.
/// A compact proposal then refers to each batch once.
fn batch_order(
    pool: &VecDeque<MempoolTxEntry>,
    batch_of: impl Fn(&[u8; 32]) -> Option<[u8; 32]>,
) -> Vec<usize> {
    let mut first = BTreeMap::new();
    let mut order: Vec<(usize, usize)> = pool
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let rank = batch_of(&entry.digest).map_or(i, |batch| *first.entry(batch).or_insert(i));
            (rank, i)
        })
        .collect();
    order.sort_unstable();
    order.into_iter().map(|(_, i)| i).collect()
}

pub(super) fn select_entries(
    pool: &VecDeque<MempoolTxEntry>,
    budget: &mut usize,
    mut next: BTreeMap<AccountId, u64>,
    q1: bool,
    batch_of: impl Fn(&[u8; 32]) -> Option<[u8; 32]>,
) -> Vec<(SignedPasskeyTx, Option<rta_core::chain_kernel::PreverifiedTxAuth>)> {
    let mut groups = BTreeMap::<AccountId, usize>::new();
    let mut ordered = Vec::<Vec<usize>>::new();
    let mut group_of_idx = Vec::<usize>::with_capacity(pool.len());
    let mut prefixes = BTreeMap::new();
    for (idx, entry) in pool.iter().enumerate() {
        let tx = &entry.tx;
        let group = *groups.entry(tx.sender).or_insert_with(|| {
            ordered.push(Vec::new());
            ordered.len() - 1
        });
        ordered[group].push(idx);
        group_of_idx.push(group);
        if next.contains_key(&tx.sender) {
            prefixes.entry((tx.sender, tx.nonce)).or_insert(idx);
        }
    }
    let mut chosen = vec![false; pool.len()];
    let mut result = Vec::new();
    let mut maintenance = 0usize;
    let mut emergency = 0usize;
    let mut seen_reveal_ballots = std::collections::BTreeSet::new();
    // Always reserve emergencies first. Reveals then have a bounded share,
    // including any reveals in a required nonce prefix.
    let mut reveals = 0usize;
    for opening in [false, true] {
        for (idx, entry) in pool.iter().enumerate() {
            let tx = &entry.tx;
            if result.len() == MAX_PROPOSAL_USER_TXS
                || if opening {
                    !q1 || reveals >= MAX_REVEALS_PER_BLOCK
                } else {
                    emergency >= EMERGENCY_RESERVE
                }
            {
                break;
            }
            if chosen[idx]
                || !(if opening {
                    tx.payload.is_governance_reveal()
                } else {
                    tx.payload.is_emergency()
                })
            {
                continue;
            }
            if opening
                && tx
                    .payload
                    .governance_reveal_ballot_id()
                    .is_some_and(|id| seen_reveal_ballots.contains(&id))
            {
                continue;
            }
            let Some(&start) = next.get(&tx.sender) else {
                continue;
            };
            if start == 0
                || tx.nonce < start
                || tx.nonce - start >= rta_core::chain_kernel::MAX_MEMPOOL_NONCE_AHEAD
            {
                continue;
            }
            let mut left = *budget;
            let mut count = maintenance;
            let mut pending_reveals = reveals;
            let mut prefix_ballots = std::collections::BTreeSet::new();
            let mut prefix = Vec::new();
            for nonce in start..=tx.nonce {
                let i = if nonce == tx.nonce {
                    idx
                } else if let Some(i) = prefixes.get(&(tx.sender, nonce)) {
                    *i
                } else {
                    break;
                };
                if let Some(ballot_id) = pool[i].tx.payload.governance_reveal_ballot_id() {
                    if seen_reveal_ballots.contains(&ballot_id)
                        || !prefix_ballots.insert(ballot_id)
                    {
                        break;
                    }
                }
                count += usize::from(q1 && pool[i].tx.payload.is_background_maintenance());
                pending_reveals += usize::from(pool[i].tx.payload.is_governance_reveal());
                if pending_reveals > MAX_REVEALS_PER_BLOCK
                    || count > MAX_BACKGROUND_TXS
                    || result.len() + prefix.len() >= MAX_PROPOSAL_USER_TXS
                {
                    break;
                }
                let Some(remaining) = left.checked_sub(pool[i].wire_cost) else {
                    break;
                };
                left = remaining;
                prefix.push(i);
            }
            if prefix.last() != Some(&idx) {
                continue;
            }
            seen_reveal_ballots.extend(prefix_ballots);
            for i in prefix {
                chosen[i] = true;
                result.push((pool[i].tx.clone(), pool[i].preverified_sig.clone()));
                emergency += usize::from(pool[i].tx.payload.is_emergency());
            }
            *budget = left;
            maintenance = count;
            reveals = pending_reveals;
            next.insert(tx.sender, tx.nonce.saturating_add(1));
        }
    }
    // Reuse all unreserved capacity while preserving `MicroBatch` arrival locality across senders
    // (`RFC-004` §6.2): each sender's own queue stays strictly sorted by `nonce`, while independent
    // senders emit batch by batch (`position[front] <= scan`) instead of interleaving batches.
    let order = batch_order(pool, batch_of);
    let mut position = vec![0; pool.len()];
    for (at, &idx) in order.iter().enumerate() {
        position[idx] = at;
    }
    let mut sender_queues: Vec<VecDeque<usize>> = ordered
        .into_iter()
        .map(|mut g| {
            g.sort_by_key(|&i| pool[i].tx.nonce);
            VecDeque::from(g)
        })
        .collect();
    let mut sender_blocked = vec![false; sender_queues.len()];
    let mut threshold_total = 0usize;
    let mut threshold_x509 = 0usize;
    let mut threshold_tkd_by_key: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    for (tx_chosen, _) in &result {
        if let Some(tkd_opt) = threshold_bucket_kind(&tx_chosen.payload) {
            threshold_total += 1;
            match tkd_opt {
                Some(k) => *threshold_tkd_by_key.entry(k).or_insert(0) += 1,
                None => threshold_x509 += 1,
            }
        }
    }
    for (scan, &scan_idx) in order.iter().enumerate() {
        if result.len() == MAX_PROPOSAL_USER_TXS {
            return result;
        }
        let g = group_of_idx[scan_idx];
        if sender_blocked[g] {
            continue;
        }
        while let Some(&idx) = sender_queues[g].front() {
            if result.len() == MAX_PROPOSAL_USER_TXS {
                return result;
            }
            if chosen[idx] {
                sender_queues[g].pop_front();
                continue;
            }
            if position[idx] > scan {
                break;
            }
            let entry = &pool[idx];
            let tx = &entry.tx;
            // A deferred emergency must not re-enter through the ordinary pass
            // without the same contiguous prefix, even with spare capacity.
            if let Some(&nonce) = next.get(&tx.sender) {
                if nonce == 0 || tx.nonce > nonce {
                    sender_blocked[g] = true;
                    break;
                }
                if tx.nonce < nonce {
                    sender_queues[g].pop_front();
                    continue;
                }
            }
            let background = q1 && tx.payload.is_background_maintenance();
            let reveal = tx.payload.is_governance_reveal();
            let thresh_kind = threshold_bucket_kind(&tx.payload);
            let thresh_capped = thresh_kind.is_some_and(|tkd_opt| {
                threshold_total >= MAX_BLOCK_TOTAL_THRESHOLD_ORDERS
                    || match tkd_opt {
                        Some(k) => {
                            threshold_tkd_by_key.get(&k).copied().unwrap_or(0)
                                >= MAX_BLOCK_TKD_ADMISSIONS_PER_SHARD
                        }
                        None => threshold_x509 >= MAX_BLOCK_X509_ADMISSIONS,
                    }
            });
            if thresh_capped
                || (reveal && reveals == MAX_REVEALS_PER_BLOCK)
                || (background && maintenance == MAX_BACKGROUND_TXS)
                || (reveal
                    && tx
                        .payload
                        .governance_reveal_ballot_id()
                        .is_some_and(|id| seen_reveal_ballots.contains(&id)))
            {
                sender_blocked[g] = true;
                break;
            }
            let Some(remaining) = budget.checked_sub(entry.wire_cost) else {
                sender_blocked[g] = true;
                break;
            };
            if let Some(ballot_id) = tx.payload.governance_reveal_ballot_id() {
                seen_reveal_ballots.insert(ballot_id);
            }
            if let Some(tkd_opt) = thresh_kind {
                threshold_total += 1;
                match tkd_opt {
                    Some(k) => *threshold_tkd_by_key.entry(k).or_insert(0) += 1,
                    None => threshold_x509 += 1,
                }
            }
            sender_queues[g].pop_front();
            chosen[idx] = true;
            if let Some(nonce) = next.get_mut(&tx.sender) {
                *nonce = tx.nonce.saturating_add(1);
            }
            maintenance += usize::from(background);
            reveals += usize::from(reveal);
            *budget = remaining;
            result.push((tx.clone(), entry.preverified_sig.clone()));
        }
    }
    result
}

#[cfg(test)]
fn cost(tx: &SignedPasskeyTx) -> Option<usize> {
    tx_wire_cost(tx)
}

#[cfg(test)]
pub(super) fn select(
    pool: &VecDeque<SignedPasskeyTx>,
    budget: &mut usize,
    next: BTreeMap<AccountId, u64>,
    q1: bool,
) -> Vec<SignedPasskeyTx> {
    let entries: VecDeque<MempoolTxEntry> = pool
        .iter()
        .cloned()
        .map(|tx| {
            let d = tx.signing_digest();
            MempoolTxEntry::new(tx, d, None)
        })
        .collect();
    select_entries(&entries, budget, next, q1, |_| None)
        .into_iter()
        .map(|(tx, _)| tx)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rta_core::{chain_kernel::SystemPrimitivePayload as P, qvsp::*};

    fn tx(id: u128, nonce: u64, emergency: bool) -> SignedPasskeyTx {
        let sender = AccountId::from_u128((1 << 64) + id);
        SignedPasskeyTx {
            chain_id: "q".into(),
            sender,
            cred_id: "k".into(),
            nonce,
            payload: if emergency {
                P::RevokeCert {
                    serial_be: vec![1; 16].into(),
                    reason_code: 0,
                    revocation_utc: "".into(),
                }
            } else {
                P::TransferGas {
                    to: sender,
                    amount: 1,
                }
            },
            signature: vec![1; 64].into(),
            qvsp_witness: None,
        }
    }
    #[test]
    fn qvsp_reserves_bytes_and_reachable_nonce_prefixes_before_truncation() {
        let mut pool: VecDeque<_> = (1..=MAX_PROPOSAL_USER_TXS)
            .map(|i| tx(i as u128, 1, false))
            .collect();
        let mut urgent = tx(5000, 2, true);
        urgent.signature = vec![1; 3309].into();
        let start = BTreeMap::from([(urgent.sender, 1)]);
        pool.push_back(urgent.clone());
        let mut left = usize::MAX;
        assert!(!select(&pool, &mut left, start.clone(), true).contains(&urgent));
        let gap = VecDeque::from([urgent.clone()]);
        assert!(select(&gap, &mut left, start.clone(), true).is_empty());
        let before = tx(5000, 1, false);
        pool.push_back(before.clone());
        let mut left = cost(&urgent).unwrap() + cost(&before).unwrap() - 1;
        assert!(!select(&pool, &mut left, start.clone(), true).contains(&urgent));
        let mut left = cost(&urgent).unwrap() + cost(&before).unwrap();
        assert_eq!(
            select(&pool, &mut left, start.clone(), true),
            vec![before, urgent.clone()]
        );
        assert_eq!(left, 0);
        let mut left = usize::MAX;
        let result = select(&pool, &mut left, start, true);
        assert_eq!(result.len(), MAX_PROPOSAL_USER_TXS);
        assert_eq!(result[1], urgent);
    }

    #[test]
    fn qvsp_background_ceiling_does_not_cap_emergencies() {
        let mut pool = VecDeque::new();
        for i in 1..=40 {
            let mut t = tx(i, 1, false);
            t.payload = P::Qvsp {
                request: Box::new(QvspRequest {
                    target: CollectionRef {
                        ns_owner: NamespaceOwner::Account {
                            owner_account: t.sender,
                        },
                        collection_slug: "a".into(),
                        expected_instance_id: 1,
                        expected_policy_seq: 1,
                    },
                    action: QvspAction::DeleteAppCollection,
                    projection: Default::default(),
                    read_collections: vec![],
                    max_debit_gas: 0,
                }),
            };
            pool.push_back(t);
        }
        let mut start = BTreeMap::new();
        for i in 100..140 {
            let t = tx(i, 1, true);
            start.insert(t.sender, 1);
            pool.push_back(t);
        }
        let mut left = usize::MAX;
        let out = select(&pool, &mut left, start, true);
        assert_eq!(out.iter().filter(|t| t.payload.is_emergency()).count(), 40);
        assert_eq!(
            out.iter()
                .filter(|t| t.payload.is_background_maintenance())
                .count(),
            32
        );
        assert!(out[..32].iter().all(|t| t.payload.is_emergency()));
        assert_eq!(pool.len(), 80);
    }

    #[test]
    fn qvsp_g3_reveals_share_the_budget_with_sweeps_and_cannot_displace_revocations() {
        let mut pool = VecDeque::new();
        let mut next = BTreeMap::new();
        for i in 1..=100 {
            let mut t = tx(i, 1, false);
            let action = if i <= 40 {
                QvspAction::DeleteAppCollection
            } else {
                QvspAction::GovernanceV1 {
                    command: Box::new(GovernanceCommand::RevealGovernanceVote {
                        proposal: ProposalRef {
                            proposal_id: 1,
                            action_digest: [7; 32].into(),
                        },
                        opening: BallotOpening {
                            voter: t.sender,
                            role: VoteRole::Member,
                            choice: VoteChoice::Yes,
                            salt: [8; 32].into(),
                        },
                    }),
                }
            };
            t.payload = P::Qvsp {
                request: Box::new(QvspRequest {
                    target: CollectionRef {
                        ns_owner: NamespaceOwner::gov(),
                        collection_slug: "config".into(),
                        expected_instance_id: 1,
                        expected_policy_seq: 1,
                    },
                    action,
                    projection: Default::default(),
                    read_collections: vec![],
                    max_debit_gas: 0,
                }),
            };
            next.insert(t.sender, 1);
            pool.push_back(t);
        }
        for i in 101..=140 {
            let t = tx(i, 1, true);
            next.insert(t.sender, 1);
            pool.push_back(t);
        }
        let mut left = usize::MAX;
        let out = select(&pool, &mut left, next, true);
        assert!(out[..32].iter().all(|t| t.payload.is_emergency()));
        assert_eq!(out.iter().filter(|t| t.payload.is_emergency()).count(), 40);
        assert_eq!(
            out.iter()
                .filter(|t| t.payload.is_governance_reveal())
                .count(),
            24
        );
        assert_eq!(
            out.iter()
                .filter(|t| t.payload.is_background_maintenance())
                .count(),
            32
        );
    }

    #[test]
    fn qvsp_g3_duplicate_ballot_reveals_cannot_starve_distinct_voters() {
        let mut pool = VecDeque::new();
        let mut next = BTreeMap::new();
        let spammer = AccountId::from_u128((1 << 64) + 1);
        next.insert(spammer, 1);
        // Spammer queues 24 duplicate reveals for their OWN single ballot with consecutive nonces 1..=24.
        for n in 1..=24 {
            let mut t = tx(1, n, false);
            t.payload = P::Qvsp {
                request: Box::new(QvspRequest {
                    target: CollectionRef {
                        ns_owner: NamespaceOwner::gov(),
                        collection_slug: "config".into(),
                        expected_instance_id: 1,
                        expected_policy_seq: 1,
                    },
                    action: QvspAction::GovernanceV1 {
                        command: Box::new(GovernanceCommand::RevealGovernanceVote {
                            proposal: ProposalRef {
                                proposal_id: 1,
                                action_digest: [7; 32].into(),
                            },
                            opening: BallotOpening {
                                voter: spammer,
                                role: VoteRole::Member,
                                choice: VoteChoice::Yes,
                                salt: [n as u8; 32].into(),
                            },
                        }),
                    },
                    projection: Default::default(),
                    read_collections: vec![],
                    max_debit_gas: 0,
                }),
            };
            pool.push_back(t);
        }
        // 23 distinct honest voters each queue 1 reveal for their own ballot.
        for i in 2..=24 {
            let mut t = tx(i, 1, false);
            t.payload = P::Qvsp {
                request: Box::new(QvspRequest {
                    target: CollectionRef {
                        ns_owner: NamespaceOwner::gov(),
                        collection_slug: "config".into(),
                        expected_instance_id: 1,
                        expected_policy_seq: 1,
                    },
                    action: QvspAction::GovernanceV1 {
                        command: Box::new(GovernanceCommand::RevealGovernanceVote {
                            proposal: ProposalRef {
                                proposal_id: 1,
                                action_digest: [7; 32].into(),
                            },
                            opening: BallotOpening {
                                voter: t.sender,
                                role: VoteRole::Member,
                                choice: VoteChoice::No,
                                salt: [8; 32].into(),
                            },
                        }),
                    },
                    projection: Default::default(),
                    read_collections: vec![],
                    max_debit_gas: 0,
                }),
            };
            next.insert(t.sender, 1);
            pool.push_back(t);
        }
        let mut left = usize::MAX;
        let out = select(&pool, &mut left, next, true);
        // Only 1 reveal from `spammer` + all 23 honest voters' reveals = 24 distinct ballots!
        assert_eq!(out.len(), 24);
        assert_eq!(out.iter().filter(|t| t.sender == spammer).count(), 1);
    }
}
