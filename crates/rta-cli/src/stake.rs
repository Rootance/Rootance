//! Offline verification of a reviewed G0 cutover. This command never
//! changes node state or reads a signing key. An optional output packages
//! the audited mapping and detached validator votes for a cold restart.
use super::{get_opt_checked, parse_account_id, parse_qtn_to_uqtn};
use rta_core::{
    chain_kernel::{ChainLedgerSnapshot, SystemPrimitivePayload as P},
    stable_codec::from_compact_slice,
    stake::StakeMapping,
};
use serde_json::{json, Value};
use std::fs;

fn option(args: &[String], name: &str) -> Result<String, String> {
    get_opt_checked(args, name)?.ok_or_else(|| format!("missing {name}"))
}

pub(super) fn action(name: &str, args: &[String]) -> Result<P, String> {
    let amount_uqtn = parse_qtn_to_uqtn(&option(args, "--amount")?)?;
    if amount_uqtn == 0 {
        return Err("amount must be positive".into());
    }
    match name {
        "bond-l2" => Ok(P::BondL2SignerStake { amount_uqtn }),
        "unbond-l2" => Ok(P::InitiateL2Unbond { amount_uqtn }),
        "redelegate" => {
            let validator_account = parse_account_id(&option(args, "--validator")?)?;
            let new_validator_account = parse_account_id(&option(args, "--to-validator")?)?;
            if validator_account == new_validator_account
                || validator_account.is_system_reserved()
                || new_validator_account.is_system_reserved()
            {
                return Err("expected two distinct non-reserved validators".into());
            }
            Ok(P::RedelegateStake {
                validator_account,
                new_validator_account,
                amount_uqtn,
            })
        }
        _ => Err("unknown G0 stake action".into()),
    }
}

fn review(snap: &ChainLedgerSnapshot, wire: &[u8], height: u64) -> Result<Value, String> {
    let mapping: StakeMapping = cbor2::from_slice(wire).map_err(|e| e.to_string())?;
    if cbor2::to_canonical_vec(&mapping).map_err(|e| e.to_string())? != wire {
        return Err("expected canonical StakeMapping".into());
    }
    let checked = snap.review_g0(height, &mapping)?;
    let accounts=checked.accounts.iter().map(|(id,a)|json!({
        "account":id,"beforePrincipalUqtn":a.before_principal,"afterPrincipalUqtn":a.after_principal,
        "oldWeights":a.old_weights,"newWeights":a.new_weights,"signer":a.signer,
        "outboundUqtn":a.outbound,"inboundUqtn":a.inbound,"coolingUqtn":a.cooling,
        "unlockHeight":a.unlock_height,"unlockUnixMs":a.unlock_ms,
        "pendingUqtn":[a.pending.validator_uqtn,a.pending.signer_uqtn],
    })).collect::<Vec<_>>();
    Ok(json!({
        "chainId":snap.chain_id,"parentHeaderHash":hex::encode(*snap.last_block_header_hash),
        "activationHeight":height,"auditDigest":hex::encode(*checked.digest),"accounts":accounts,
        "principalUqtn":checked.principal,"coolingUqtn":checked.cooling,"poolOrder":["validator","signer"],
        "oldWeights":checked.old_weights,"newWeights":checked.new_weights,
        "poolBalancesUqtn":checked.pool_balances,"pendingUqtn":checked.pending,"carryUqtn":checked.carry,
    }))
}

pub(super) fn audit(args: &[String]) -> Result<Value, String> {
    let bytes = fs::read(option(args, "--snapshot")?).map_err(|e| e.to_string())?;
    let mapping = fs::read(option(args, "--mapping")?).map_err(|e| e.to_string())?;
    let height = option(args, "--height")?
        .parse()
        .map_err(|_| "invalid activation height")?;
    let snapshot: ChainLedgerSnapshot = from_compact_slice(&bytes)?;
    let mut result = review(&snapshot, &mapping, height)?;
    match (
        get_opt_checked(args, "--genesis-digest")?,
        get_opt_checked(args, "--out")?,
    ) {
        (None, None) if get_opt_checked(args, "--votes")?.is_none() => {}
        (Some(digest), Some(path)) if height > 1 => {
            use rta_core::stake::G0Approval;
            use std::io::Write;
            let genesis: [u8; 32] = hex::decode(digest)
                .map_err(|e| e.to_string())?
                .try_into()
                .map_err(|_| "expected 32-byte genesis digest")?;
            let sources = cbor2::from_slice(&mapping).map_err(|e| e.to_string())?;
            let mut snapshot = snapshot;
            let audit = snapshot.review_g0(height, &sources)?;
            snapshot.schedule_g0(height, sources, *audit.digest)?;
            let mut envelope = G0Approval {
                genesis: genesis.into(),
                plan: *snapshot.g0_cutover.ok_or("missing G0 plan")?,
                votes: Default::default(),
            };
            if let Some(files) = get_opt_checked(args, "--votes")? {
                for item in files.split(',') {
                    let (id, file) = item.split_once('=').ok_or("expected voter=file")?;
                    let id: u32 = id.parse().map_err(|_| "invalid validator number")?;
                    let bytes = fs::read(file).map_err(|e| e.to_string())?;
                    if !(1..=64).contains(&id)
                        || !(1..=4096).contains(&bytes.len())
                        || envelope.votes.insert(id, bytes.into()).is_some()
                    {
                        return Err("invalid or duplicate G0 voter".into());
                    }
                }
            }
            result["approvalDigest"] = json!(hex::encode(envelope.digest()?));
            result["attachedVotes"] = json!(envelope.votes.len());
            let bytes = cbor2::to_canonical_vec(&envelope).map_err(|e| e.to_string())?;
            fs::File::create_new(path)
                .and_then(|mut f| f.write_all(&bytes))
                .map_err(|e| e.to_string())?;
        }
        _ => {
            return Err(
                "for H > 1 supply both --genesis-digest and --out with optional --votes".into(),
            )
        }
    }
    Ok(result)
}

#[test]
fn g0_cli_exact_amounts_and_explicit_targets() {
    use rta_core::chain_kernel::{AccountId, MICRO_QTN};
    let from = AccountId::from_u128(1 << 70);
    let to = AccountId::from_u128(2 << 70);
    let mut args = vec![
        "tx".into(),
        "redelegate".into(),
        "--amount".into(),
        "1.000001".into(),
        "--validator".into(),
        from.to_string(),
        "--to-validator".into(),
        to.to_string(),
    ];
    assert_eq!(
        action("redelegate", &args).unwrap(),
        P::RedelegateStake {
            validator_account: from,
            new_validator_account: to,
            amount_uqtn: MICRO_QTN + 1
        }
    );
    args[7] = from.to_string();
    assert!(action("redelegate", &args).is_err());
    args[3] = "0".into();
    assert!(action("bond-l2", &args).is_err());
    args[3] = "2".into();
    assert_eq!(
        action("unbond-l2", &args).unwrap(),
        P::InitiateL2Unbond {
            amount_uqtn: 2 * MICRO_QTN
        }
    );
}
