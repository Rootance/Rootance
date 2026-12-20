//! G1 signs the exact generation and, for votes and closure, the reviewed
//! action digest. All supplied state proofs must describe the same anchor.
use super::*;
use qtn_core::qvsp::*;
use GovernanceCommand as Cmd;

fn required(args: &[String], name: &str) -> Result<String, String> {
    get_opt_checked(args, name)?.ok_or_else(|| format!("missing {name}"))
}
fn number(args: &[String], name: &str) -> Result<u64, String> {
    required(args, name)?
        .parse()
        .map_err(|_| format!("invalid {name}"))
}
fn digest(s: &str) -> Result<[u8; 32], String> {
    hex::decode(s)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| "expected 32-byte hex digest".into())
}
fn read<T: serde::de::DeserializeOwned + Serialize>(
    args: &[String],
    flag: &str,
) -> Result<T, String> {
    let wire = fs::read(required(args, flag)?).map_err(|e| e.to_string())?;
    let v: T = cbor2::from_slice(&wire).map_err(|e| e.to_string())?;
    if cbor2::to_canonical_vec(&v).map_err(|e| e.to_string())? != wire {
        return Err(format!("expected canonical CBOR for {flag}"));
    }
    Ok(v)
}
fn same_root(a: &VerifiedAppView, b: &VerifiedAppView) -> Result<(), String> {
    if (a.height, a.timestamp_ms, a.state_root) != (b.height, b.timestamp_ms, b.state_root) {
        return Err("governance proofs must use one finalized height and root".into());
    }
    Ok(())
}
fn ref_for(s: &AppCollectionSpec) -> CollectionRef {
    CollectionRef {
        ns_owner: s.ns_owner.clone(),
        collection_slug: s.collection_slug.clone(),
        expected_instance_id: s.instance_id,
        expected_policy_seq: s.policy_seq,
    }
}
fn choice(s: &str) -> Result<VoteChoice, String> {
    match s {
        "yes" => Ok(VoteChoice::Yes),
        "no" => Ok(VoteChoice::No),
        "abstain" => Ok(VoteChoice::Abstain),
        "no-with-veto" => Ok(VoteChoice::NoWithVeto),
        _ => Err("expected yes, no, abstain or no-with-veto".into()),
    }
}
fn sample(owner: AccountId) -> GovernanceModuleConfig {
    GovernanceModuleConfig {
        weight_source: VoteWeightSource::FixedAccountWeights {
            weights: BTreeMap::from([(owner, 1)]),
        },
        permissions_mask: GOV_SIGNAL,
        allowed_target_collections: vec![],
        max_spend_per_proposal_uqtn: 0,
        proposer_guard: VerifyGuard::owner(owner),
        security_veto_guard: Some(VerifyGuard::owner(owner)),
        quorum_bps: 5000,
        pass_threshold_bps: 6670,
        veto_threshold_bps: 3340,
        voting_period_ms: 86_400_000,
        timelock_delay_ms: 3_600_000,
        min_proposal_deposit_gas: 10,
        allow_sealed_ballots: false,
    }
}
fn vote_role(args: &[String]) -> Result<VoteRole, String> {
    let role = get_opt_checked(args, "--role")?;
    match (
        role.as_deref().unwrap_or("member"),
        get_opt_checked(args, "--validator")?,
    ) {
        ("member", None) => Ok(VoteRole::Member),
        ("validator", None) => Ok(VoteRole::Validator),
        ("delegator", Some(v)) => Ok(VoteRole::Delegator {
            validator: parse_account_id(&v)?,
        }),
        _ => Err(
            "use --role member, validator, or delegator --validator <snapshot-validator>".into(),
        ),
    }
}

pub(super) fn run(args: &[String], url: &str) -> Result<(), String> {
    if args.iter().any(|x| {
        matches!(
            x.split('=').next(),
            Some("--sealed" | "--allow-unpinned" | "--auto-decrypt-from-beacon")
        )
    }) {
        return Err("G1 requires transparent ballots and pinned proofs".into());
    }
    let sub = args.get(1).ok_or("missing gov command")?.as_str();
    let owner = parse_account_id(
        required(args, "--ns")?
            .strip_prefix("self:")
            .ok_or("G1 requires self:<team>")?,
    )?;
    if owner.is_system_reserved() {
        return Err("reserved team".into());
    }
    if sub == "sample-config" {
        let data = cbor2::to_canonical_vec(&sample(owner)).map_err(|e| e.to_string())?;
        return fs::File::create_new(required(args, "--out")?)
            .and_then(|mut f| f.write_all(&data))
            .map_err(|e| e.to_string());
    }
    let chain = required(args, "--chain-id")?;
    let name = required(args, "--instance")?;
    let ns = NamespaceOwner::Account {
        owner_account: owner,
    };
    let slug = if sub == "create-roster" {
        name.clone()
    } else {
        ModuleRole::Config.slug(&name)?
    };
    let mut target = CollectionRef {
        ns_owner: ns.clone(),
        collection_slug: slug.clone(),
        expected_instance_id: 0,
        expected_policy_seq: 0,
    };
    let command = match sub {
        "install" => Cmd::InstallAppModule {
            config: Box::new(read(args, "--config")?),
            vault_bond_gas: number(args, "--vault-bond")?,
        },
        "create-roster" => Cmd::CreateMemberCollection {
            weight_attr_slot: number(args, "--slot")?
                .try_into()
                .map_err(|_| "invalid slot")?,
            vault_bond_gas: number(args, "--vault-bond")?,
        },
        "inspect" | "propose" | "vote" | "execute" | "veto" | "uninstall" | "prune" | "member"
        | "vault" => {
            let pins = load_cli_simplex_trust_bundle(args)?;
            let verify =
                |flag: &str, slug: String, key: Vec<u8>| -> Result<VerifiedAppView, String> {
                    let proof: AppProof = read(args, flag)?;
                    let v = proof.verify(
                        &AppQuery {
                            owner: ns.clone(),
                            slug,
                            key: Some(key.into()),
                        },
                        &chain,
                        &pins.verifier(),
                    )?;
                    if v.height < number(args, "--min-height")? {
                        return Err("stale governance proof".into());
                    }
                    Ok(v)
                };
            let config = verify("--config-proof", slug, CONFIG_KEY.to_vec())?;
            let spec = config
                .collection
                .as_ref()
                .ok_or("missing config collection")?;
            if spec
                .module
                .as_ref()
                .is_none_or(|b| b.role != ModuleRole::Config || b.instance_slug != name)
            {
                return Err("invalid config binding".into());
            }
            target = ref_for(spec);
            let state =
                GovernanceState::decode(config.formal.as_ref().ok_or("missing active config")?)?;
            match sub {
                "vault" => {
                    let table = required(args, "--table")?;
                    let descriptor = match table.as_str() {
                        "config" => spec.clone(),
                        "ballots" | "members" => {
                            let (role, slug) = if table == "ballots" {
                                (ModuleRole::Ballots, ModuleRole::Ballots.slug(&name)?)
                            } else if let VoteWeightSource::AppMemberCollection {
                                collection, ..
                            } = &state.config.weight_source
                            {
                                (ModuleRole::Members, collection.collection_slug.clone())
                            } else {
                                return Err("no member table".into());
                            };
                            let proof: AppProof = read(args, "--table-proof")?;
                            let view = proof.verify(
                                &AppQuery {
                                    owner: ns.clone(),
                                    slug,
                                    key: None,
                                },
                                &chain,
                                &pins.verifier(),
                            )?;
                            same_root(&config, &view)?;
                            let found = view.collection.ok_or("missing module vault")?;
                            if found.module.as_ref().is_none_or(|b| {
                                b.role != role
                                    || b.config_instance != spec.instance_id
                                    || b.instance_slug != name
                            }) {
                                return Err("wrong module vault".into());
                            }
                            found
                        }
                        _ => return Err("expected config, ballots or members".into()),
                    };
                    let amount = number(args, "--amount")?;
                    if amount == 0 {
                        return Err("zero vault adjustment".into());
                    }
                    let withdraw = match required(args, "--operation")?.as_str() {
                        "withdraw" => true,
                        "fund" => false,
                        _ => return Err("expected fund or withdraw".into()),
                    };
                    return submit(
                        args,
                        url,
                        &chain,
                        ref_for(&descriptor),
                        QvspAction::ManageCollectionBond { amount, withdraw },
                    );
                }
                "uninstall" => Cmd::UninstallAppModule,
                "member" => {
                    let VoteWeightSource::AppMemberCollection { collection, .. } =
                        &state.config.weight_source
                    else {
                        return Err("no member collection".into());
                    };
                    let member = parse_account_id(&required(args, "--member")?)?;
                    let proof = verify(
                        "--member-proof",
                        collection.collection_slug.clone(),
                        member.as_bytes().to_vec(),
                    )?;
                    same_root(&config, &proof)?;
                    if proof.collection.as_ref().map(ref_for).as_ref() != Some(collection) {
                        return Err("wrong member collection".into());
                    }
                    let weight = match (
                        has_flag(args, "--remove"),
                        get_opt_checked(args, "--weight")?,
                    ) {
                        (true, None) => None,
                        (false, Some(n)) => Some(n.parse().map_err(|_| "invalid weight")?),
                        _ => return Err("select --weight <n> or --remove".into()),
                    };
                    Cmd::SetGovernanceMember {
                        member,
                        weight,
                        expected_seq_no: proof.formal.map_or(0, |r| r.seq_no),
                    }
                }
                "propose" => {
                    let action = match (
                        get_opt_checked(args, "--memo-sha3")?,
                        get_opt_checked(args, "--action")?,
                    ) {
                        (Some(s), None) => GovernanceAction::Signaling {
                            memo_digest: digest(&s)?.into(),
                        },
                        (None, Some(_)) => read(args, "--action")?,
                        _ => return Err("select --action <cbor> or --memo-sha3 <digest>".into()),
                    };
                    Cmd::SubmitGovernanceProposal {
                        proposal_id: state.next_proposal_id,
                        action: Box::new(action),
                        deposit_gas: number(args, "--deposit")?,
                    }
                }
                _ => {
                    let id = number(args, "--proposal")?;
                    let view = verify(
                        "--proposal-proof",
                        ModuleRole::Proposals.slug(&name)?,
                        id.to_be_bytes().to_vec(),
                    )?;
                    same_root(&config, &view)?;
                    let binding = view
                        .collection
                        .as_ref()
                        .and_then(|s| s.module.as_ref())
                        .ok_or("missing proposal binding")?;
                    let p = GovernanceProposal::decode(
                        view.formal.as_ref().ok_or("missing proposal")?,
                    )?;
                    if binding.role != ModuleRole::Proposals
                        || binding.config_instance != spec.instance_id
                        || binding.instance_slug != name
                        || p.config_instance != spec.instance_id
                        || p.id != id
                        || (!p.terminal() && p.config_version != spec.policy_seq)
                    {
                        return Err("wrong governance instance or policy".into());
                    }
                    let proposal = p.reference()?;
                    if sub == "inspect" {
                        println!(
                            "{}",
                            json!({"height":view.height,"root":hex::encode(view.state_root),"configInstance":p.config_instance,
                            "configVersion":p.config_version,"proposal":id,"actionDigest":hex::encode(*proposal.action_digest),
                            "action":p.action,"status":p.status,"denominator":p.tally.quorum_denominator,"yes":p.tally.yes,
                            "no":p.tally.no,"abstain":p.tally.abstain,"noWithVeto":p.tally.veto,"deadlineMs":p.deadline_ms,
                            "executableAfterMs":p.executable_after_unix_ms,"expiresMs":p.expires_ms,"depositGas":p.deposit_gas,"burned":p.burned})
                        );
                        return Ok(());
                    }
                    if digest(&required(args, "--expect-action")?)? != *proposal.action_digest {
                        return Err("unreviewed governance action".into());
                    }
                    match sub {
                        "vote" => Cmd::CastGovernanceVote {
                            proposal,
                            role: vote_role(args)?,
                            choice: choice(&required(args, "--choice")?)?,
                        },
                        "execute" => Cmd::ExecuteGovernanceProposal { proposal },
                        "veto" => Cmd::VetoOrCancelGovernanceProposal { proposal },
                        "prune" => {
                            let mut ballot_keys = vec![];
                            if let Some(keys) = get_opt_checked(args, "--ballot-keys")? {
                                for k in keys.split(',') {
                                    ballot_keys
                                        .push(hex::decode(k).map_err(|e| e.to_string())?.into());
                                }
                            }
                            Cmd::PruneGovernanceProposal {
                                proposal_id: id,
                                ballot_keys,
                            }
                        }
                        _ => return Err("unsupported gov command".into()),
                    }
                }
            }
        }
        _ => return Err("unsupported G1 command".into()),
    };
    submit(
        args,
        url,
        &chain,
        target,
        QvspAction::GovernanceV1 {
            command: Box::new(command),
        },
    )
}

fn submit(
    args: &[String],
    url: &str,
    chain: &str,
    target: CollectionRef,
    action: QvspAction,
) -> Result<(), String> {
    let key = KeyFile::load(&required(args, "--key")?)?;
    let sender = key.account_id()?;
    let nonce = if get_opt_checked(args, "--nonce")?.is_some() {
        number(args, "--nonce")?
    } else {
        let (remote, n) = fetch_next_nonce(url, &sender.to_string())?;
        if remote != chain {
            return Err("chain id mismatch".into());
        }
        n
    };
    let request = QvspRequest {
        target,
        action,
        projection: Default::default(),
        read_collections: vec![],
        max_debit_gas: number(args, "--max-gas")?,
    };
    request.access_set(sender)?;
    submit_signed_tx(
        url,
        chain,
        nonce,
        &key,
        SystemPrimitivePayload::Qvsp {
            request: Box::new(request),
        },
        true,
    )
}

#[test]
fn qvsp_g1_cli_pins_roles_and_rejects_unavailable_modes() {
    let a = AccountId::from_u128(4 << 64);
    let args = vec![
        "--role".into(),
        "delegator".into(),
        "--validator".into(),
        a.to_string(),
    ];
    assert_eq!(
        vote_role(&args).unwrap(),
        VoteRole::Delegator { validator: a }
    );
    assert!(vote_role(&args[..2]).is_err());
    assert!(choice("abstain").is_ok() && choice("sealed").is_err());
    for flag in ["--sealed", "--allow-unpinned", "--sealed=true"] {
        assert!(run(&["gov".into(), "vote".into(), flag.into()], "")
            .unwrap_err()
            .contains("transparent"))
    }
    let b = cbor2::to_canonical_vec(&sample(a)).unwrap();
    assert_eq!(
        cbor2::from_slice::<GovernanceModuleConfig>(&b).unwrap(),
        sample(a)
    );
    let mut view = VerifiedAppView {
        height: 1,
        timestamp_ms: 2,
        state_root: [3; 32],
        state: None,
        staged: None,
        formal: None,
        collection: None,
    };
    let next = VerifiedAppView {
        state_root: [4; 32],
        height: 1,
        timestamp_ms: 2,
        state: None,
        staged: None,
        formal: None,
        collection: None,
    };
    assert!(same_root(&view, &next).is_err());
    view.state_root = next.state_root;
    same_root(&view, &next).unwrap();
}
