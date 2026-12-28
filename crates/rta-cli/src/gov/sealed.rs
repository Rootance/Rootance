//! Proof-pinned sealed voting. The sender and the two storage operators
//! sign the very same bytes. Publishing those bytes never re-encrypts a vote.
use super::*;
use rta_core::{
    chain_kernel::SignedPasskeyTx,
    light_client::{SimplexStateProof, StateProofEnvelope},
    state_delta::{
        decode_state_db_entry, BeaconNamespaceEntry, DecodedStateEntry, PublicTimelockKeyRecord,
    },
};

pub(super) fn proposal(args: &[String], cmd: Cmd) -> Result<Cmd, String> {
    let Cmd::SubmitGovernanceProposal {
        proposal_id,
        action,
        deposit_gas,
    } = cmd
    else {
        return Ok(cmd);
    };
    let reservation = SealRequest {
        master: digest(&required(args, "--master-key-id")?)?.into(),
        end_secs: number(args, "--unlock-utc")?,
        slots: number(args, "--slots")?
            .try_into()
            .map_err(|_| "invalid slots")?,
        reveal_period_ms: get_opt_checked(args, "--reveal-ms")?
            .map(|s| s.parse().map_err(|_| "invalid period"))
            .transpose()?
            .unwrap_or(86_400_000),
    };
    let max_slots = if matches!(action.as_ref(), GovernanceAction::System { .. }) {
        MAX_RESERVED_REVEALS
    } else {
        MAX_TEAM_SEALED_PROPOSAL_VOTES
    };
    if !reservation.end_secs.is_multiple_of(600)
        || !(1..=max_slots).contains(&reservation.slots)
        || !(86_400_000..=172_800_000).contains(&reservation.reveal_period_ms)
    {
        return Err("invalid G3 window or reservation".into());
    }
    if let GovernanceAction::System { system_action } = action.as_ref() {
        if !matches!(
            system_action.class(),
            ProtocolClass::Upgrade | ProtocolClass::Authority
        ) {
            return Err("only Class 2 and 3 may be sealed".into());
        }
    }
    Ok(Cmd::SubmitSealedGovernanceProposal {
        proposal_id,
        action,
        deposit_gas,
        reservation,
    })
}
fn master(args: &[String]) -> Result<ValidatedTkdMpk, String> {
    required(args, "--mpk")?;
    ValidatedTkdMpk::try_new(load_tkd_mpk(args, "")?)
}
fn store(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f =
        fs::File::create_new(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| e.to_string())
}
pub(super) fn vote(
    args: &[String],
    ns: &NamespaceOwner,
    p: &GovernanceProposal,
    view: &VerifiedAppView,
) -> Result<Cmd, String> {
    let seal = p.seal()?;
    if seal.chain != required(args, "--chain-id")?
        || p.status != GOV_VOTING
        || view.timestamp_ms >= p.deadline_ms
        || seal.committed >= seal.request.slots
    {
        return Err("G3 voting unavailable".into());
    }
    required(args, "--out")?;
    let projection: RecordTxProjection = read(args, "--projection")?;
    let [a, b] = projection.co_signers.as_slice() else {
        return Err("provide two ordered mirror claims".into());
    };
    let voter = KeyFile::load(&required(args, "--key")?)?.account_id()?;
    let mut opening = BallotOpening {
        voter,
        role: vote_role(args)?,
        choice: choice(&required(args, "--choice")?)?,
        salt: os_seeded_rng().random::<[u8; 32]>().into(),
    };
    let payload = p.encrypt_vote(ns, &opening, &master(args)?, [a.account, b.account]);
    opening.salt.as_mut_slice().zeroize();
    let (ticket, bytes) = payload?;
    store(Path::new(&required(args, "--ciphertext")?), &bytes)?;
    Ok(Cmd::CastSealedGovernanceVote {
        proposal: p.reference()?,
        role: opening.role,
        ticket,
    })
}

fn prepared(args: &[String]) -> Result<SignedPasskeyTx, String> {
    let tx: SignedPasskeyTx = read(args, "--tx")?;
    if tx.chain_id != required(args, "--chain-id")?
        || tx.signing_digest() != digest(&required(args, "--expect-digest")?)?
        || tx.record_witness.is_some()
    {
        return Err("unreviewed G3 transaction".into());
    }
    Ok(tx)
}

fn ticket(
    args: &[String],
    tx: &SignedPasskeyTx,
    live: bool,
) -> Result<(MirrorTicket, SealRequest), String> {
    let SystemPrimitivePayload::Records { request } = &tx.payload else {
        return Err("not record request".into());
    };
    let RecordAction::GovernanceV1 { command } = &request.action else {
        return Err("not governance".into());
    };
    let Cmd::CastSealedGovernanceVote {
        proposal, ticket, ..
    } = command.as_ref()
    else {
        return Err("expected a sealed vote".into());
    };
    request.access_set(tx.sender)?;
    let t = &request.target;
    let slug = if t.ns_owner.is_gov() && t.collection_slug == "config" {
        "proposals".into()
    } else {
        ModuleRole::Proposals.slug(
            t.collection_slug
                .strip_suffix("-config")
                .ok_or("invalid config")?,
        )?
    };
    let proof: AppProof = read(args, "--proposal-proof")?;
    let trust = load_cli_simplex_trust_bundle(args)?;
    let v = proof.verify(
        &AppQuery {
            owner: t.ns_owner.clone(),
            slug,
            key: Some(proposal.proposal_id.to_be_bytes().to_vec().into()),
        },
        &tx.chain_id,
        &trust.verifier(),
    )?;
    let p = GovernanceProposal::decode(v.formal.as_ref().ok_or("missing proposal")?)?;
    let s = p.seal()?;
    if v.height < number(args, "--min-height")?
        || s.chain != tx.chain_id
        || p.reference()? != *proposal
        || p.config_instance != t.expected_instance_id
        || p.config_version != t.expected_policy_seq
        || v.collection
            .as_ref()
            .and_then(|c| c.module.as_ref())
            .is_none_or(|b| {
                b.role != ModuleRole::Proposals || b.config_instance != p.config_instance
            })
        || !request
            .projection
            .co_signers
            .iter()
            .map(|a| a.account)
            .eq(ticket.mirrors)
        || !request.projection.raw_signers.is_empty()
        || !request.projection.read_deps.is_empty()
        || live
            && (v.timestamp_ms >= p.deadline_ms
                || p.status != GOV_VOTING
                || s.committed >= s.request.slots)
    {
        return Err("stale or mismatched G3 vote".into());
    }
    ticket.check(s, tx.sender)?;
    Ok((ticket.clone(), s.request))
}

fn mirror(args: &[String], tx: &SignedPasskeyTx, write: bool) -> Result<(), String> {
    let (ticket, r) = ticket(args, tx, write)?;
    let dir = required(args, "--mirror-dir")?;
    let path = Path::new(&dir).join(ticket.locator());
    if write {
        let bytes = fs::read(required(args, "--ciphertext")?).map_err(|e| e.to_string())?;
        ticket.envelope(&bytes, &tx.chain_id, r)?;
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        if !path.try_exists().map_err(|e| e.to_string())? {
            store(&path, &bytes)?;
        }
        fs::File::open(&dir)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
    }
    let restored = fs::read(&path).map_err(|e| format!("mirror {}: {e}", path.display()))?;
    ticket.envelope(&restored, &tx.chain_id, r)?;
    Ok(())
}
pub(super) fn before_approval(args: &[String], tx: &SignedPasskeyTx) -> Result<(), String> {
    mirror(args, tx, true)
}
pub(super) fn finish(args: &[String], url: &str, sub: &str) -> Result<(), String> {
    let mut tx = prepared(args)?;
    if sub == "audit-mirror" {
        mirror(args, &tx, false)?;
        println!("G3 mirror copy verified");
        return Ok(());
    }
    ticket(args, &tx, true)?;
    let files = required(args, "--approvals")?;
    let co_signatures = files
        .split(',')
        .map(|p| fs::read(p).map(Into::into).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    if co_signatures.len() != 2 {
        return Err("two mirror approvals required".into());
    }
    tx.record_witness = Some(RecordAuthWitnessBundle {
        co_signatures,
        ..Default::default()
    });
    submit_prepared_tx_with_format(url, &tx, cli_wire_format(args)?)
}
/// Reads the reply of `GET /chain/state/proof/{archive_key}`.
fn archive_proof(args: &[String]) -> Result<SimplexStateProof, String> {
    match read(args, "--archive-proof")? {
        StateProofEnvelope::Simplex(proof) => Ok(proof),
        StateProofEnvelope::Standalone(_) => {
            Err("G3 archive proof must come from a Simplex validator".into())
        }
    }
}
fn archive(
    args: &[String],
    p: &GovernanceProposal,
    view: &VerifiedAppView,
) -> Result<Option<PublicTimelockKeyRecord>, String> {
    let seal = p.seal()?;
    let proof = archive_proof(args)?;
    let h = &proof.target_header;
    if h.chain_id != seal.chain
        || seal.chain != required(args, "--chain-id")?
        || h.height != view.height
        || h.timestamp_unix_ms != view.timestamp_ms
        || *h.state_root != view.state_root
    {
        return Err("mixed G3 archive root".into());
    }
    let k = seal.request.archive_key();
    let (raw, _, pinned) = proof.verify(
        &k,
        &load_cli_simplex_trust_bundle(args)?.verifier(),
        |key, root, qmdb| qmdb.verify(key, root),
    )?;
    if !pinned {
        return Err("unpinned archive".into());
    }
    let Some(bytes) = raw else { return Ok(None) };
    let DecodedStateEntry::BeaconEntry(BeaconNamespaceEntry::PublicTimelockKey { timelock_key }) =
        decode_state_db_entry(&k, &bytes)?
    else {
        return Err("wrong archive type".into());
    };
    Ok(Some(timelock_key))
}
pub(super) fn request(
    args: &[String],
    p: &GovernanceProposal,
    v: &VerifiedAppView,
) -> Result<Cmd, String> {
    let s = p.seal()?;
    if s.pulse_paid
        || !p.reserves_capacity()
        || v.timestamp_ms < p.deadline_ms
        || v.timestamp_ms
            >= p.deadline_ms
                .checked_add(86_400_000)
                .ok_or("G3 wait overflow")?
        || KeyFile::load(&required(args, "--key")?)?.account_id()? != p.proposer
        || archive(args, p, v)?.is_some()
    {
        return Err("no payable G3 pulse".into());
    }
    Ok(Cmd::RequestGovernancePulse {
        proposal: p.reference()?,
        reservation: s.request,
    })
}
pub(super) fn reveal(
    args: &[String],
    ns: &NamespaceOwner,
    name: &str,
    p: &GovernanceProposal,
    v: &VerifiedAppView,
) -> Result<Cmd, String> {
    let s = p.seal()?;
    let record = archive(args, p, v)?.ok_or("waiting for UTC archive")?;
    let open = s
        .archive_open(&record, v.height, v.timestamp_ms)?
        .ok_or("G3 archive too late")?;
    if !p.reserves_capacity() || v.timestamp_ms >= s.window(open)?.0 {
        return Err("G3 reveal closed".into());
    }
    let voter = parse_account_id(&required(args, "--voter")?)?;
    let role = vote_role(args)?;
    let slug = if ns.is_gov() {
        "ballots".into()
    } else {
        ModuleRole::Ballots.slug(name)?
    };
    let ballot: AppProof = read(args, "--ballot-proof")?;
    let proof = ballot.verify(
        &AppQuery {
            owner: ns.clone(),
            slug,
            key: Some(governance_ballot_key(p.id, voter, role).into()),
        },
        &s.chain,
        &load_cli_simplex_trust_bundle(args)?.verifier(),
    )?;
    same_root(v, &proof)?;
    if proof.staged.is_some()
        || proof
            .collection
            .as_ref()
            .and_then(|c| c.module.as_ref())
            .is_none_or(|b| {
                b.role != ModuleRole::Ballots
                    || b.config_instance != p.config_instance
                    || b.instance_slug != name
            })
    {
        return Err("invalid ballot binding".into());
    }
    let GovernanceBallot::Sealed {
        ticket,
        opening: None,
        voter: id,
        role: r,
        ..
    } = GovernanceBallot::decode(proof.formal.as_ref().ok_or("ballot absent")?)?
    else {
        return Err("no pending sealed vote".into());
    };
    ticket.check(s, voter)?;
    let opening = if has_flag(args, "--auto-decrypt-from-beacon") {
        let bytes = fs::read(required(args, "--ciphertext")?).map_err(|e| e.to_string())?;
        ticket.open(ns, p, &master(args)?, &record, &bytes)?
    } else {
        read(args, "--opening")?
    };
    if id != voter
        || r != role
        || opening.voter != voter
        || opening.role != role
        || p.opening_digest(ns, &opening)? != ticket.commitment
    {
        return Err("G3 commitment mismatch".into());
    }
    Ok(Cmd::RevealGovernanceVote {
        proposal: p.reference()?,
        opening,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn records_g3_cli_bounds_the_window_and_rejects_ambiguous_inputs() {
        let cmd = Cmd::SubmitGovernanceProposal {
            proposal_id: 4,
            action: Box::new(GovernanceAction::Signaling {
                memo_digest: [1; 32].into(),
            }),
            deposit_gas: 50,
        };
        let id = "ab".repeat(32);
        let mut args = [
            "--master-key-id",
            &id,
            "--unlock-utc",
            "1800000000",
            "--slots",
            "100",
        ]
        .map(String::from)
        .to_vec();
        let Cmd::SubmitSealedGovernanceProposal { reservation, .. } =
            proposal(&args, cmd.clone()).unwrap()
        else {
            panic!()
        };
        assert_eq!(reservation.end_secs, 1_800_000_000);
        assert_eq!(reservation.reveal_period_ms, 86_400_000);
        args[5] = "4097".into();
        assert!(proposal(&args, cmd.clone()).is_err());
        args[5] = "1".into();
        args[3] = "1800000001".into();
        assert!(proposal(&args, cmd).is_err());
        for flags in [
            ["gov", "vote", "--sealed=true"],
            ["gov", "reveal", "--allow-unpinned"],
            ["gov", "execute", "--sealed"],
        ] {
            assert!(run(&flags.map(String::from), "").is_err());
        }
    }
    #[test]
    fn records_g3_cli_reads_the_archive_proof_the_gateway_serves() {
        use rta_core::light_client::{QmdbStateProof, SimplexProofAuthCbor};
        let proof = SimplexStateProof {
            state_key: [1; 32].into(),
            proof: QmdbStateProof::Exclusion {
                proof_bytes: vec![2].into(),
            },
            target_header: crate::tests::first_header(),
            auth: SimplexProofAuthCbor::Landmark {
                landmark_id: 1,
                landmark_tree_size: 1,
                inclusion_proof: vec![].into(),
            },
        };
        let served = StateProofEnvelope::Simplex(proof.clone());
        for fmt in [WireFormat::Cbor, WireFormat::Json] {
            let path = env::temp_dir().join(format!(
                "qtn-g3-archive-{}.{}",
                std::process::id(),
                fmt.file_extension()
            ));
            fs::write(&path, fmt.encode(&served).unwrap()).unwrap();
            let args = ["--archive-proof".into(), path.display().to_string()];
            assert_eq!(archive_proof(&args).unwrap(), proof);
            fs::remove_file(&path).unwrap();
        }
    }
    #[test]
    fn records_g3_cli_never_overwrites_a_stored_copy() {
        let path = env::temp_dir().join(format!(
            "qtn-g3-mirror-{}-{}",
            std::process::id(),
            os_seeded_rng().random::<u64>()
        ));
        store(&path, b"copy").unwrap();
        assert!(store(&path, b"different").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"copy");
        fs::remove_file(&path).unwrap();
    }
}
