//! The reservation is a proposer preference. Only the maintenance ceiling is consensus-critical.
use super::{AccountId, SignedPasskeyTx, MAX_PROPOSAL_USER_TXS};
use qtn_core::qvsp::{EMERGENCY_RESERVE, MAX_BACKGROUND_TXS, MAX_REVEALS_PER_BLOCK};
use std::collections::{BTreeMap, VecDeque};

fn cost(tx: &SignedPasskeyTx) -> Option<usize> {
    let bytes = cbor2::serialized_size(tx).ok()?;
    // Account for separate canonical and witness framing, including all auxiliary signatures.
    let split = cbor2::serialized_size(&tx.split_witness()).ok()?;
    usize::try_from(bytes.max(split)).ok()
}

pub(super) fn select(
    pool: &VecDeque<SignedPasskeyTx>,
    budget: &mut usize,
    mut next: BTreeMap<AccountId, u64>,
    q1: bool,
) -> Vec<SignedPasskeyTx> {
    let mut groups = BTreeMap::<AccountId, usize>::new();
    let mut ordered = Vec::<Vec<usize>>::new();
    let mut prefixes = BTreeMap::new();
    for (idx, tx) in pool.iter().enumerate() {
        let group = groups.entry(tx.sender).or_insert_with(|| {
            ordered.push(Vec::new());
            ordered.len() - 1
        });
        ordered[*group].push(idx);
        if next.contains_key(&tx.sender) {
            prefixes.entry((tx.sender, tx.nonce)).or_insert(idx);
        }
    }
    let mut chosen = vec![false; pool.len()];
    let mut result = Vec::new();
    let mut maintenance = 0usize;
    let mut emergency = 0usize;
    let mut costs = vec![None; pool.len()];
    let mut size = |i: usize| *costs[i].get_or_insert_with(|| cost(&pool[i]).unwrap_or(usize::MAX));
    // Always reserve emergencies first. Reveals then have a bounded share,
    // including any reveals in a required nonce prefix.
    let mut reveals = 0usize;
    for opening in [false, true] {
        for (idx, tx) in pool.iter().enumerate() {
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
            let Some(&start) = next.get(&tx.sender) else {
                continue;
            };
            if start == 0
                || tx.nonce < start
                || tx.nonce - start >= qtn_core::chain_kernel::MAX_MEMPOOL_NONCE_AHEAD
            {
                continue;
            }
            let mut left = *budget;
            let mut count = maintenance;
            let mut pending_reveals = reveals;
            let mut prefix = Vec::new();
            for nonce in start..=tx.nonce {
                let i = if nonce == tx.nonce {
                    idx
                } else if let Some(i) = prefixes.get(&(tx.sender, nonce)) {
                    *i
                } else {
                    break;
                };
                count += usize::from(q1 && pool[i].payload.is_background_maintenance());
                pending_reveals += usize::from(pool[i].payload.is_governance_reveal());
                if pending_reveals > MAX_REVEALS_PER_BLOCK
                    || count > MAX_BACKGROUND_TXS
                    || result.len() + prefix.len() >= MAX_PROPOSAL_USER_TXS
                {
                    break;
                }
                let Some(remaining) = left.checked_sub(size(i)) else {
                    break;
                };
                left = remaining;
                prefix.push(i);
            }
            if prefix.last() != Some(&idx) {
                continue;
            }
            for i in prefix {
                chosen[i] = true;
                result.push(pool[i].clone());
                emergency += usize::from(pool[i].payload.is_emergency());
            }
            *budget = left;
            maintenance = count;
            reveals = pending_reveals;
            next.insert(tx.sender, tx.nonce.saturating_add(1));
        }
    }
    // Reuse all unreserved capacity. Leave oversized or deferred transactions in the pool.
    for mut group in ordered {
        group.sort_by_key(|&idx| pool[idx].nonce);
        for idx in group {
            if result.len() == MAX_PROPOSAL_USER_TXS {
                return result;
            }
            if chosen[idx] {
                continue;
            }
            let tx = &pool[idx];
            // A deferred emergency must not re-enter through the ordinary pass
            // without the same contiguous prefix, even with spare capacity.
            if let Some(&nonce) = next.get(&tx.sender) {
                if nonce == 0 || tx.nonce > nonce {
                    break;
                }
                if tx.nonce < nonce {
                    continue;
                }
            }
            let background = q1 && tx.payload.is_background_maintenance();
            let reveal = tx.payload.is_governance_reveal();
            if (reveal && reveals == MAX_REVEALS_PER_BLOCK)
                || background && maintenance == MAX_BACKGROUND_TXS
            {
                break;
            }
            let Some(remaining) = budget.checked_sub(size(idx)) else {
                break;
            };
            if let Some(nonce) = next.get_mut(&tx.sender) {
                *nonce = tx.nonce.saturating_add(1);
            }
            maintenance += usize::from(background);
            reveals += usize::from(reveal);
            *budget = remaining;
            result.push(tx.clone());
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use qtn_core::{chain_kernel::SystemPrimitivePayload as P, qvsp::*};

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
}
