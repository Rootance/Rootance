//! G1–G3 sign the exact generation and, for votes and closure, the reviewed
//! action digest. All supplied state proofs must describe the same anchor.
use super::*;
mod sealed;
use rta_core::records::*;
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
    Ok(read_canonical_wire_file(&required(args, flag)?)?.1)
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
        max_spend_per_proposal_urta: 0,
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
        ("l2", None) => Ok(VoteRole::L2Seat),
        ("member", None) => Ok(VoteRole::Member),
        ("validator", None) => Ok(VoteRole::Validator),
        ("delegator", Some(v)) => Ok(VoteRole::Delegator {
            validator: parse_account_id(&v)?,
        }),
        _ => Err(
            "use --role member, validator, l2, or delegator --validator <snapshot-validator>"
                .into(),
        ),
    }
}

fn committee_action(args: &[String]) -> Result<SystemGovAction, String> {
    use rta_core::committee::{validate_committee_membership_for_slot, ThresholdKeySlot as Slot};
    let key_slot = match required(args, "--slot")?.as_str() {
        "root" => Slot::Root,
        "ica" => Slot::Ica,
        "tkd" => Slot::Tkd,
        _ => return Err("expected --slot root, ica or tkd".into()),
    };
    let target_members = if required(args, "--members")?.ends_with(".json") {
        let raw = fs::read(required(args, "--members")?).map_err(|e| e.to_string())?;
        let pairs: Vec<(u32, String)> = serde_json::from_slice(&raw)
            .map_err(|_| "expected JSON [[node_id, account_id], ...]")?;
        let mut members = BTreeMap::new();
        for (id, account) in pairs {
            if members.insert(id, parse_account_id(&account)?).is_some() {
                return Err("duplicate member id".into());
            }
        }
        members
    } else {
        read(args, "--members")?
    };
    let new_threshold = number(args, "--threshold")?
        .try_into()
        .map_err(|_| "invalid threshold")?;
    validate_committee_membership_for_slot(key_slot, &target_members, new_threshold)?;
    Ok(SystemGovAction::AuthorizeCommitteeMandate {
        key_slot,
        target_members,
        new_threshold,
        source_epoch: number(args, "--source-epoch")?,
        mandate_ttl_ms: get_opt_checked(args, "--ttl-ms")?
            .map(|v| v.parse().map_err(|_| "invalid TTL"))
            .transpose()?
            .unwrap_or(14 * 86_400_000),
    })
}

fn system_proposal(args: &[String], sub: &str, proposal_id: u64) -> Result<Cmd, String> {
    let a = match sub {
        "propose-committee" => committee_action(args)?,
        "propose-upgrade" => SystemGovAction::ScheduleProtocolUpgrade {
            spec: read(args, "--spec")?,
            hotfix: has_flag(args, "--hotfix"),
        },
        _ => return Err("unexpected system proposal".into()),
    };
    let deposit_gas = number(args, "--deposit")?;
    if a.class().terms().0 != deposit_gas {
        return Err("wrong protocol deposit".into());
    }
    Ok(Cmd::SubmitGovernanceProposal {
        proposal_id,
        action: Box::new(GovernanceAction::System {
            system_action: Box::new(a),
        }),
        deposit_gas,
    })
}

pub(super) fn run(args: &[String], url: &str) -> Result<(), String> {
    let seal = has_flag(args, "--sealed");
    if args.iter().any(|x| {
        x.split('=').next() == Some("--allow-unpinned")
            || x.starts_with("--sealed=")
            || x.starts_with("--auto-decrypt-from-beacon=")
    }) {
        return Err("Governance requires explicit voting mode and pinned proofs".into());
    }
    let sub = match args.get(1).ok_or("missing gov command")?.as_str() {
        "complete-cred-rotation" => "complete-rotation",
        "complete-dacme-roster" => "complete-roster",
        s => s,
    };
    if seal
        && !matches!(
            sub,
            "vote" | "propose" | "propose-upgrade" | "propose-committee" | "sample-config"
        )
        || has_flag(args, "--auto-decrypt-from-beacon") && sub != "reveal"
    {
        return Err("incompatible G3 option".into());
    }
    if matches!(sub, "audit-mirror" | "submit-sealed") {
        return sealed::finish(args, url, sub);
    }
    if sub == "verify-binary" {
        let mut pins = load_cli_simplex_trust_bundle(args)?;
        if get_opt_checked(args, "--landmark")?.is_some() {
            let record: L1LandmarkRecord = read(args, "--landmark")?;
            let anchor = pins.read_landmark(&record, false)?;
            pins.trusted_landmarks.insert(anchor.landmark_id, anchor);
        }
        let proof: AppProof = read(args, "--proof")?;
        let view = proof.verify(
            &AppQuery {
                owner: NamespaceOwner::gov(),
                slug: UPGRADE.into(),
                key: Some(CONFIG_KEY.to_vec().into()),
            },
            &required(args, "--chain-id")?,
            &pins.verifier(),
        )?;
        let platform = required(args, "--platform")?;
        let bytes = fs::read(required(args, "--binary")?).map_err(|e| e.to_string())?;
        let plan =
            UpgradePlan::verify_binary(&view, &platform, &bytes, number(args, "--min-height")?)?;
        println!(
            "{}",
            json!({"verified":true,"height":view.height,"platform":platform,"upgradeId":plan.spec.upgrade_id,"version":plan.spec.target_protocol_version,"mode":plan.spec.mode,"activationHeight":plan.spec.activation_height,"minActivationMs":plan.spec.min_activation_unix_ms})
        );
        return Ok(());
    }
    if matches!(sub, "sign-approval" | "sign-pop") {
        return sign_detached(args, sub);
    }
    let protocol_only = matches!(
        sub,
        "review" | "propose-upgrade" | "propose-committee" | "complete-roster" | "restrict"
    );
    let raw = match get_opt_checked(args, "--ns")? {
        Some(v) => v,
        None if protocol_only => "sys:gov".into(),
        _ => return Err("missing --ns".into()),
    };
    if protocol_only && raw != "sys:gov" {
        return Err("expected sys:gov".into());
    }
    let system = raw == "sys:gov";
    let ns = if system {
        NamespaceOwner::gov()
    } else {
        let owner = parse_account_id(
            raw.strip_prefix("self:")
                .ok_or("expected sys:gov or self:<team>")?,
        )?;
        if owner.is_system_reserved() {
            return Err("reserved team".into());
        }
        NamespaceOwner::Account {
            owner_account: owner,
        }
    };
    if sub == "sample-config" {
        let mut config = sample(ns.account()?);
        if seal {
            config.allow_sealed_ballots = true;
            config.voting_period_ms = 2 * 86_400_000;
        }
        return save_structured(args, &config);
    }
    let chain = required(args, "--chain-id")?;
    let name = if system {
        get_opt_checked(args, "--instance")?.unwrap_or_else(|| "core".into())
    } else {
        required(args, "--instance")?
    };
    let slug = if system {
        if name != "core"
            || matches!(
                sub,
                "create-roster" | "install" | "member" | "uninstall" | "complete-rotation"
            )
        {
            return Err("expected a protocol command on sys:gov/core".into());
        }
        "config".to_owned()
    } else if sub == "create-roster" {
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
    let mut guard = None;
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
        | "vault" | "review" | "complete-roster" | "complete-rotation" | "restrict"
        | "propose-upgrade" | "propose-committee" | "reveal" | "request-pulse"
        | "report-outage" => {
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
                "restrict" if system => Cmd::EmergencyRestriction {
                    restriction: read(args, "--restriction")?,
                },
                "vault" => {
                    let table = required(args, "--table")?;
                    let descriptor = match table.as_str() {
                        "config" => spec.clone(),
                        "ballots" | "members" => {
                            let (role, slug) = if table == "ballots" {
                                (
                                    ModuleRole::Ballots,
                                    if system {
                                        "ballots".into()
                                    } else {
                                        ModuleRole::Ballots.slug(&name)?
                                    },
                                )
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
                        RecordAction::ManageCollectionBond { amount, withdraw },
                        None,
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
                "propose-upgrade" | "propose-committee" => {
                    system_proposal(args, sub, state.next_proposal_id)?
                }
                "propose" => {
                    if !system {
                        guard = Some(state.config.proposer_guard);
                    }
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
                    if system != matches!(action, GovernanceAction::System { .. }) {
                        return Err("action namespace mismatch".into());
                    }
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
                        if system {
                            "proposals".into()
                        } else {
                            ModuleRole::Proposals.slug(&name)?
                        },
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
                            "action":p.action,"grantVeto":p.grant_veto,"control":p.control,"sealed":p.sealed,"archiveStateKey":p.sealed.as_ref().map(|s|hex::encode(s.request.archive_key())),"status":p.status,"denominator":p.tally.quorum_denominator,"yes":p.tally.yes,
                            "no":p.tally.no,"abstain":p.tally.abstain,"noWithVeto":p.tally.veto,"deadlineMs":p.deadline_ms,
                            "executableAfterMs":p.executable_after_unix_ms,"expiresMs":p.expires_ms,"depositGas":p.deposit_gas,"burned":p.burned})
                        );
                        return Ok(());
                    }
                    if digest(&required(args, "--expect-action")?)? != *proposal.action_digest {
                        return Err("unreviewed governance action".into());
                    }
                    match sub {
                        "review" if system => Cmd::SubmitTrackAComplianceReview {
                            proposal,
                            endorsed: match required(args, "--decision")?.as_str() {
                                "endorse" => true,
                                "veto" => false,
                                _ => return Err("expected endorse or veto".into()),
                            },
                        },
                        "complete-roster" if system => {
                            let roster_pks: DacmeRoster = read(args, "--roster")?;
                            let GovernanceAction::System { system_action } = &p.action else {
                                return Err("missing system action".into());
                            };
                            let d = dacme_commitment(&roster_pks)?;
                            if !matches!(system_action.as_ref(),SystemGovAction::UpdateDacmeOrBeaconRoster{next_dacme_attestor_pks_digest:Some(v),..} if *v==d)
                            {
                                return Err("dACME roster digest mismatch".into());
                            }
                            Cmd::CompleteDacmeRosterUpdate {
                                proposal,
                                roster_pks,
                            }
                        }
                        "complete-rotation" if !system => {
                            let credentials: Vec<rta_core::chain_kernel::PasskeyCredential> = read(
                                args,
                                if get_opt_checked(args, "--creds")?.is_some() {
                                    "--creds"
                                } else {
                                    "--credentials"
                                },
                            )?;
                            let d = credential_commitment(&credentials)?;
                            if !matches!(p.action,GovernanceAction::AccountRotateCredentials{next_credentials_digest,..} if next_credentials_digest==d)
                            {
                                return Err("credential digest mismatch".into());
                            }
                            Cmd::CompleteGovCredentialRotation {
                                proposal,
                                credentials,
                            }
                        }
                        "vote" if seal => sealed::vote(args, &ns, &p, &view)?,
                        "vote" if p.sealed.is_some() => {
                            return Err("this proposal requires --sealed".into())
                        }
                        "request-pulse" => sealed::request(args, &p, &view)?,
                        "reveal" => sealed::reveal(args, &ns, &name, &p, &view)?,
                        "report-outage" => Cmd::ReportGovernanceMirrorOutage {
                            proposal,
                            evidence: digest(&required(args, "--evidence")?)?.into(),
                        },
                        "vote" => Cmd::CastGovernanceVote {
                            proposal,
                            role: vote_role(args)?,
                            choice: choice(&required(args, "--choice")?)?,
                        },
                        "execute" => {
                            if !system {
                                if let GovernanceAction::AppPutRecord {
                                    target_collection, ..
                                }
                                | GovernanceAction::AppStageRecord {
                                    target_collection, ..
                                } = &p.action
                                {
                                    let executor =
                                        KeyFile::load(&required(args, "--key")?)?.account_id()?;
                                    if executor != ns.account()?
                                        && !has_flag(args, "--accept-record-bond-payer")
                                    {
                                        let vault_funded = if get_opt_checked(
                                            args,
                                            "--target-proof",
                                        )?
                                        .is_some()
                                        {
                                            let proof: AppProof = read(args, "--target-proof")?;
                                            let tview = proof.verify(
                                                &AppQuery {
                                                    owner: target_collection.ns_owner.clone(),
                                                    slug: target_collection
                                                        .collection_slug
                                                        .clone(),
                                                    key: None,
                                                },
                                                &chain,
                                                &pins.verifier(),
                                            )?;
                                            same_root(&config, &tview)?;
                                            tview.collection.is_some_and(|c| {
                                                &ref_for(&c) == target_collection
                                                    && c.bond_mode
                                                        == BondAccountingMode::CollectionVault
                                            })
                                        } else {
                                            false
                                        };
                                        if !vault_funded {
                                            return Err(
                                                "non-owner executing AppPutRecord/AppStageRecord on a RecordCreatorPayer (or unverified) table pays personal storage bond and becomes bond_payer; pass --target-proof for a CollectionVault table or --accept-record-bond-payer to confirm"
                                                    .into(),
                                            );
                                        }
                                    }
                                }
                            }
                            Cmd::ExecuteGovernanceProposal { proposal }
                        }
                        "veto" => {
                            guard = if p.live_grant() {
                                p.grant_veto
                            } else {
                                state.config.security_veto_guard
                            };
                            Cmd::VetoOrCancelGovernanceProposal { proposal }
                        }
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
        _ => return Err("unsupported governance command".into()),
    };
    let command = if seal {
        sealed::proposal(args, command)?
    } else {
        command
    };
    if matches!(&command, Cmd::SubmitGovernanceProposal { action, .. }
        | Cmd::SubmitSealedGovernanceProposal { action, .. }
        if matches!(action.as_ref(), GovernanceAction::System { system_action }
            if matches!(system_action.as_ref(), SystemGovAction::ScheduleProtocolUpgrade { .. })))
    {
        eprintln!("Upgrade preparation starts at execution. Allow extra blocks for voting and faster block production or execution may fail.");
    }
    submit(
        args,
        url,
        &chain,
        target,
        RecordAction::GovernanceV1 {
            command: Box::new(command),
        },
        guard.as_ref(),
    )
}

fn check_read_slots(request: &RecordRequest, guard: &VerifyGuard) -> Result<(), String> {
    for node in &guard.nodes {
        let GuardNode::DepRecordActive {
            dep_idx,
            expected_ns_owner,
            expected_collection_slug,
            expected_instance_id,
            expected_policy_seq,
            pinned_record_key,
            ..
        } = node
        else {
            continue;
        };
        let index = usize::from(*dep_idx);
        // Guards may have alternatives with absent slots. Once supplied,
        // each reference must pin the exact requested table and key.
        let Some(col) = request.read_collections.get(index) else {
            continue;
        };
        if col.ns_owner
            != *expected_ns_owner
                .as_ref()
                .unwrap_or(&request.target.ns_owner)
            || col.collection_slug != *expected_collection_slug
            || col.expected_instance_id != *expected_instance_id
            || (*expected_policy_seq != 0 && col.expected_policy_seq != *expected_policy_seq)
        {
            return Err(format!(
                "wrong collection or stale policy in dependency {index}"
            ));
        }
        if let Some(key) = pinned_record_key {
            if request.projection.read_deps.get(index).map(|v| **v)
                != Some(col.record_key(FORMAL_SLOT, key)?)
            {
                return Err(format!("wrong record in dependency {index}"));
            }
        }
    }
    Ok(())
}

fn submit(
    args: &[String],
    url: &str,
    chain: &str,
    target: CollectionRef,
    action: RecordAction,
    guard: Option<&VerifyGuard>,
) -> Result<(), String> {
    let key = KeyFile::load(&required(args, "--key")?)?;
    let sender = key.account_id()?;
    let nonce = if get_opt_checked(args, "--nonce")?.is_some() {
        number(args, "--nonce")?
    } else {
        let (remote, n) =
            fetch_next_nonce_with_format(url, &sender.to_string(), cli_wire_format(args)?)?;
        if remote != chain {
            return Err("chain id mismatch".into());
        }
        n
    };
    let request = RecordRequest {
        target,
        action,
        projection: if get_opt_checked(args, "--projection")?.is_some() {
            read(args, "--projection")?
        } else {
            Default::default()
        },
        read_collections: if get_opt_checked(args, "--read-collections")?.is_some() {
            read(args, "--read-collections")?
        } else {
            vec![]
        },
        max_debit_gas: number(args, "--max-gas")?,
    };
    request.access_set(sender)?;
    if let Some(guard) = guard {
        check_read_slots(&request, guard)?;
    }
    let mut tx = key.sign_passkey_tx_payload(
        chain,
        nonce,
        SystemPrimitivePayload::Records {
            request: Box::new(request),
        },
    )?;
    if get_opt_checked(args, "--out")?.is_some() {
        save_structured(args, &tx)?;
        println!("{}", hex::encode(tx.signing_digest()));
        return Ok(());
    }
    if get_opt_checked(args, "--witness")?.is_some() {
        tx.record_witness = Some(read(args, "--witness")?);
    } else {
        let files = |flag| -> Result<Vec<_>, String> {
            let Some(list) = get_opt_checked(args, flag)? else {
                return Ok(vec![]);
            };
            list.split(',')
                .map(|p| fs::read(p).map(Into::into).map_err(|e| e.to_string()))
                .collect()
        };
        let co_signatures = files("--approvals")?;
        let recovery_pops = files("--pops")?;
        if !co_signatures.is_empty() || !recovery_pops.is_empty() {
            tx.record_witness = Some(RecordAuthWitnessBundle {
                co_signatures,
                raw_witnesses: vec![],
                recovery_pops,
            });
        }
    }
    submit_prepared_tx_with_format(url, &tx, cli_wire_format(args)?)
}

fn save_structured(args: &[String], val: &impl Serialize) -> Result<(), String> {
    let out_path = required(args, "--out")?;
    let fmt = resolve_output_wire_format(args, &out_path)?;
    let bytes = match fmt {
        WireFormat::Json => fmt.encode_pretty(val)?,
        WireFormat::Cbor => fmt.encode(val)?,
    };
    fs::File::create_new(out_path)
        .and_then(|mut f| f.write_all(&bytes))
        .map_err(|e| e.to_string())
}

fn save(args: &[String], bytes: &[u8]) -> Result<(), String> {
    fs::File::create_new(required(args, "--out")?)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| e.to_string())
}
fn sign_detached(args: &[String], sub: &str) -> Result<(), String> {
    let tx: rta_core::chain_kernel::SignedPasskeyTx = read(args, "--tx")?;
    let d = tx.signing_digest();
    if tx.chain_id != required(args, "--chain-id")?
        || digest(&required(args, "--expect-digest")?)? != d
        || tx.record_witness.is_some()
    {
        return Err("wrong chain or unreviewed transaction".into());
    }
    let SystemPrimitivePayload::Records { request } = &tx.payload else {
        return Err("not record request".into());
    };
    let RecordAction::GovernanceV1 { command } = &request.action else {
        return Err("not governance".into());
    };
    request.access_set(tx.sender)?;
    let key = KeyFile::load(&required(args, "--key")?)?;
    let sig = if sub == "sign-approval" {
        let id = key.account_id()?;
        if !request
            .projection
            .co_signers
            .iter()
            .any(|c| c.account == id && c.cred_id == key.cred_id)
        {
            return Err("not a requested co-signer".into());
        }
        if matches!(command.as_ref(), Cmd::CastSealedGovernanceVote { .. }) {
            sealed::before_approval(args, &tx)?;
        }
        key.sign_ml_dsa_bytes(&d, ACCOUNT_SIGNATURE_CONTEXT)?
    } else {
        let Cmd::CompleteGovCredentialRotation { credentials, .. } = command.as_ref() else {
            return Err("not key rotation".into());
        };
        let i = u8::try_from(number(args, "--index")?).map_err(|_| "invalid key index")?;
        let c = credentials.get(usize::from(i)).ok_or("invalid key index")?;
        if c.alg != rta_core::chain_kernel::CosePasskeyAlg::MlDsa65PostQuantum
            || c.public_key_bytes != key.public_key
        {
            return Err("expected the replacement ML-DSA-65 key".into());
        }
        key.sign_ml_dsa_bytes(&c.challenge(POP_CONTEXT, &d, i)?, POP_CONTEXT)?
    };
    save(args, &sig)
}

#[test]
fn records_g2_cli_separates_system_commands_and_pins_approvals() {
    assert_eq!(
        vote_role(&["--role".into(), "l2".into()]).unwrap(),
        VoteRole::L2Seat
    );
    for sub in [
        "propose-upgrade",
        "propose-committee",
        "complete-dacme-roster",
    ] {
        let args = ["gov", sub, "--ns", "self:other"].map(String::from);
        assert!(run(&args, "").unwrap_err().contains("sys:gov"));
    }
    for sub in ["install", "member", "uninstall", "complete-rotation"] {
        let args = [
            "gov",
            sub,
            "--chain-id",
            "test",
            "--ns",
            "sys:gov",
            "--instance",
            "core",
        ]
        .map(String::from);
        assert!(run(&args, "").unwrap_err().contains("protocol command"));
    }
    let args = ["gov", "verify-binary", "--allow-unpinned"].map(String::from);
    assert!(run(&args, "").unwrap_err().contains("pinned proofs"));
}

#[test]
fn records_g1_cli_pins_roles_and_rejects_unavailable_modes() {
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
    for flag in [
        "--auto-decrypt-from-beacon",
        "--allow-unpinned",
        "--sealed=true",
    ] {
        assert!(run(&["gov".into(), "vote".into(), flag.into()], "").is_err())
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

#[test]
fn records_g1_cli_propose_and_veto_pin_read_slots() {
    let sender = AccountId::from_u128(1 << 72);
    let target = CollectionRef {
        ns_owner: NamespaceOwner::Account {
            owner_account: sender,
        },
        collection_slug: "dao-config".into(),
        expected_instance_id: 8,
        expected_policy_seq: 2,
    };
    let members = CollectionRef {
        collection_slug: "members".into(),
        expected_instance_id: 2,
        ..target.clone()
    };
    let guard = VerifyGuard::new(vec![GuardNode::DepRecordActive {
        dep_idx: 0,
        expected_ns_owner: None,
        expected_collection_slug: "members".into(),
        expected_instance_id: 2,
        expected_policy_seq: 2,
        pinned_record_key: Some(sender.as_bytes().to_vec().into()),
        expected_schema_id: None,
    }]);
    let action = GovernanceAction::Signaling {
        memo_digest: [1; 32].into(),
    };
    let proposal = ProposalRef {
        proposal_id: 1,
        action_digest: action.digest().unwrap().into(),
    };
    for command in [
        Cmd::SubmitGovernanceProposal {
            proposal_id: 1,
            action: Box::new(action),
            deposit_gas: 10,
        },
        Cmd::VetoOrCancelGovernanceProposal { proposal },
    ] {
        let mut req = RecordRequest {
            target: target.clone(),
            action: RecordAction::GovernanceV1 {
                command: Box::new(command),
            },
            projection: RecordTxProjection {
                read_deps: vec![members.record_key(0, sender.as_bytes()).unwrap().into()],
                ..Default::default()
            },
            read_collections: vec![],
            max_debit_gas: 100,
        };
        assert!(req.access_set(sender).is_err());
        req.read_collections.push(members.clone());
        req.access_set(sender).unwrap();
        check_read_slots(&req, &guard).unwrap();
        req.read_collections[0].expected_policy_seq -= 1;
        assert!(check_read_slots(&req, &guard).is_err());
        req.read_collections.insert(0, target.clone());
        req.projection.read_deps.insert(0, [7; 32].into());
        assert!(check_read_slots(&req, &guard).is_err());
    }
}
