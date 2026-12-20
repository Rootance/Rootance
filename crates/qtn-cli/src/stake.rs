//! Offline verification of a reviewed G0 cutover. This command never
//! changes node state, writes an upgrade plan or reads a signing key.
use super::{get_opt_checked, parse_account_id, parse_qtn_to_uqtn};
use qtn_core::{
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
    review(&snapshot, &mapping, height)
}

#[test]
fn g0_cli_exact_amounts_and_explicit_targets() {
    use qtn_core::chain_kernel::{AccountId, MICRO_QTN};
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
