//! Publish a release digest and verify the downloaded file against a pinned proof.
//! Run from the workspace root with the command in docs/verifiable-records.md.
use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes},
};
use rta_core::{
    acme_server::start_cached_test_qtn_acme_cluster,
    chain_kernel::{
        derive_account_id, sign_account_registration_pop, sign_passkey_tx_for_chain, AccountId,
        CosePasskeyAlg, FaucetAccountOpening, PasskeyCredential, SystemPrimitivePayload, MICRO_QTN,
    },
    clock::ChainClock,
    light_client::SimplexVerifierTrust,
    records::{
        AppCollectionSpec, AppQuery, AppRecordState, BondAccountingMode, CollectionRef,
        MutationMode, RecordAction, RecordRequest, RecordInput, VerifyGuard,
    },
    system_ops::SystemOp,
};
use rta_records::{reference, request, LocalClient};
use sha2::{Digest, Sha256};

const CREDENTIAL: &str = "publisher";
const TABLE: &str = "releases";
const KEY: &[u8] = b"stable";
const SCHEMA: &[u8] = b"example.org/release-sha256/v1";
const WRONG_FILE: &str = "download does not match the published digest";

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn create(owner: AccountId) -> RecordRequest {
    request(
        reference(owner, TABLE, 0, 0),
        RecordAction::CreateAppCollection {
            mutation_mode: MutationMode::MonotonicSeq,
            bond_mode: BondAccountingMode::RecordCreatorPayer,
            vault_bond_gas: 0,
            org_template: None,
        },
        20,
    )
}

fn publish(target: &CollectionRef, seq: u64, file: &[u8]) -> RecordRequest {
    let value = RecordInput {
        record_key: KEY.to_vec().into(),
        expected_seq_no: seq,
        schema_id: digest(SCHEMA).into(),
        expires_at_unix_ms: 0,
        attrs: vec![],
        body: digest(file).to_vec().into(),
    };
    request(target.clone(), RecordAction::PutAppRecord { value }, 20)
}

// Accept only the publisher's original, owner-written release collection.
fn checked_ref(owner: AccountId, spec: &AppCollectionSpec) -> Result<CollectionRef, String> {
    let target = reference(owner, TABLE, spec.instance_id, 1);
    if spec.ns_owner != target.ns_owner
        || spec.collection_slug != TABLE
        || spec.policy_seq != 1
        || spec.module.is_some()
        || spec.mutation_mode != MutationMode::MonotonicSeq
        || spec.bond_mode != BondAccountingMode::RecordCreatorPayer
        || spec.write_guard != VerifyGuard::owner(owner)
        || spec.revoke_or_delete_guard.is_some()
    {
        return Err("unexpected release policy".into());
    }
    Ok(target)
}

// The reader needs the public reference, a freshness requirement and the file.
// It never receives the publisher's signing key.
fn verify_download(
    client: &LocalClient<'_>,
    target: &CollectionRef,
    min_height: u64,
    min_seq: u64,
    file: &[u8],
) -> Result<(u64, u64), String> {
    let query = AppQuery {
        owner: target.ns_owner.clone(),
        slug: target.collection_slug.clone(),
        key: Some(KEY.to_vec().into()),
    };
    let view = client.read(&query, min_height)?;
    let spec = view.collection.ok_or("missing collection")?;
    if checked_ref(target.ns_owner.account()?, &spec)? != *target
        || view.state != Some(AppRecordState::Active)
        || view.staged.is_some()
    {
        return Err("wrong collection or inactive release".into());
    }
    let row = view.formal.ok_or("missing release")?;
    if row.seq_no < min_seq
        || row.expires_at_unix_ms != 0
        || *row.schema_id != digest(SCHEMA)
        || !row.attrs.is_empty()
        || row.body.len() != 32
    {
        return Err("release does not match the expected version or schema".into());
    }
    if row.body.as_slice() != digest(file) {
        return Err(WRONG_FILE.into());
    }
    Ok((view.height, row.seq_no))
}

fn main() -> Result<(), String> {
    let (pk, sk) = ml_dsa_65::KG::try_keygen()?;
    let pk = pk.into_bytes();
    let owner = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk, 0);
    let (addr, state) = start_cached_test_qtn_acme_cluster("127.0.0.1:0", 19999, 0, false);
    let (chain_id, pin, start) = {
        let mut state = state.lock().unwrap();
        // Only the disposable simulator uses this bootstrap path.
        let chain = &mut state.chain;
        let mut snapshot = chain.export_ledger_snapshot();
        snapshot.schedule_records(snapshot.height + 1)?;
        chain.restore_ledger_snapshot(snapshot)?;
        chain.clock = ChainClock::Manual;
        let pop = sign_account_registration_pop(
            &chain.chain_id,
            owner,
            0,
            CREDENTIAL,
            true,
            Some(&sk),
            None,
        );
        chain.apply_system_op(SystemOp::FaucetCredit {
            account: owner,
            opening: Some(FaucetAccountOpening {
                credential: PasskeyCredential {
                    cred_id: CREDENTIAL.into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk.to_vec().into(),
                    webauthn_rp_id_sha256: None,
                },
                derivation_nonce: 0,
                pq_lock: true,
                pop_cose_sign1: pop.into(),
            }),
            add_bond_uqtn: 20 * MICRO_QTN,
            add_liquid_uqtn: 0,
            add_gas: 100,
        })?;
        chain.produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])?;
        (
            chain.chain_id.clone(),
            chain.fast_consensus.pk.digest(),
            chain.height,
        )
    };

    let client = LocalClient {
        addr,
        chain_id: &chain_id,
        trust: SimplexVerifierTrust {
            pinned_validator_set_digest: Some(&pin),
            ..Default::default()
        },
    };
    // This isolated account starts at nonce zero and has a single writer.
    let submit = |nonce, request: RecordRequest| -> Result<(), String> {
        request.access_set(owner)?;
        let tx = sign_passkey_tx_for_chain(
            &chain_id,
            owner,
            CREDENTIAL,
            nonce,
            SystemPrimitivePayload::Records {
                request: Box::new(request),
            },
            Some(&sk),
            None,
        );
        let response = client.submit(&tx)?;
        if response["status"] != "finalized" {
            return Err("expected synchronous standalone finality".into());
        }
        Ok(())
    };

    let install = create(owner);
    let query = AppQuery {
        owner: install.target.ns_owner.clone(),
        slug: TABLE.into(),
        key: None,
    };
    submit(1, install)?;
    let view = client.read(&query, start + 1)?;
    let target = checked_ref(owner, &view.collection.ok_or("collection absent")?)?;
    println!(
        "Pinned self:{owner}/{TABLE} instance={} policy={}",
        target.expected_instance_id, target.expected_policy_seq
    );

    let first = b"release one";
    let second = b"release two";
    submit(2, publish(&target, 0, first))?;
    let (height, seq) = verify_download(&client, &target, view.height + 1, 1, first)?;
    println!("Verified stable at sequence {seq}, height {height}");

    // The rejected transaction leaves the next nonce available.
    let error = submit(3, publish(&target, 0, second)).expect_err("stale write accepted");
    if !error.contains("record write conflict") {
        return Err(error);
    }
    println!("Rejected stale write");
    // Re-read before deciding whether this update still applies.
    let (height, current) = verify_download(&client, &target, height, seq, first)?;
    if current != seq {
        return Err("another release needs review".into());
    }
    submit(3, publish(&target, current, second))?;
    let (height, seq) = verify_download(&client, &target, height + 1, seq + 1, second)?;
    println!("Verified stable at sequence {seq}, height {height}");
    assert_eq!(
        verify_download(&client, &target, height, seq, first),
        Err(WRONG_FILE.into())
    );
    println!("Rejected old file");
    Ok(())
}
