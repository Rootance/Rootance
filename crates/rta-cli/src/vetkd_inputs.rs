//! Validate offline selection and synchronous requests before any paid operation.
use super::*;
use rta_core::pq_vetkd::lifecycle::{public_pulse, MasterLifecycleStatus};
use rta_core::state_delta::VetKdMasterRecord;

pub(super) fn validate_app_options(args: &[String], sub: &str) -> Result<(), String> {
    let app = get_opt_checked(args, "--scope-app")?.is_some();
    let envelope = get_opt_checked(args, "--app-envelope")?.is_some();
    if get_opt_checked(args, "--app-use")?.is_some() && sub != "verify-key" {
        return Err("--app-use is only for verify-key".into());
    }
    if (app && sub != "encrypt")
        || (envelope && sub != "request-key")
        || (get_opt_checked(args, "--app-read-deps")?.is_some() && !envelope)
    {
        return Err("use --scope-app for encrypt and --app-envelope for request-key".into());
    }
    if !app && !envelope {
        return Ok(());
    }
    let count = |flag: &str| {
        args.iter()
            .filter(|a| a.split('=').next() == Some(flag))
            .count()
    };
    if [
        "--scope-account",
        "--scope-domain",
        "--scope-timelock",
        "--scope-timelock-utc",
        "--raw-scope",
        "--legacy-k0",
        "--public-tpk",
        "--scope",
    ]
    .iter()
    .any(|f| count(f) > 0)
        || [
            "--app-envelope",
            "--app-read-deps",
            "--scope-app",
            "--chain-id",
            "--mpk",
        ]
        .iter()
        .any(|f| count(f) > 1)
        || get_opt_checked(args, "--chain-id")?.is_none()
        || get_opt_checked(args, "--mpk")?.is_none()
        || (app
            && (!has_flag(args, "--envelope")
                || get_opt_checked(args, "--master-record")?.is_none()))
        || (envelope
            && (count("--suffix") + count("--identity") > 0
                || (count("--tpk") + count("--tpk-id") != 1)))
    {
        return Err("application orders need a single scope, pinned chain and MPK, an active record for encryption or a private transport key for extraction".into());
    }
    Ok(())
}

pub(super) fn app_read_deps(args: &[String]) -> Result<Vec<[u8; 32]>, String> {
    let Some(text) = get_opt_checked(args, "--app-read-deps")? else {
        return Ok(vec![]);
    };
    let mut keys = Vec::new();
    for field in text.split(',') {
        let mut key = [0; 32];
        hex::decode_to_slice(field, &mut key)
            .map_err(|_| "expected a 32-byte formal key in hex")?;
        if keys.len() == 4 || keys.contains(&key) {
            return Err("expected up to four distinct formal keys".into());
        }
        keys.push(key);
    }
    Ok(keys)
}

pub(super) fn load_record(
    args: &[String],
    mpk: &PqVetKdMasterPublicKey,
) -> Result<Option<VetKdMasterRecord>, String> {
    let Some(file) = get_opt_checked(args, "--master-record")? else {
        return Ok(None);
    };
    if has_flag(args, "--legacy-k0") || get_opt_checked(args, "--mpk")?.is_none() {
        return Err("--master-record needs a pinned --mpk and excludes --legacy-k0".into());
    }
    let record: VetKdMasterRecord = cbor2::from_slice(&fs::read(file).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if record.status != MasterLifecycleStatus::Active
        || *record.master_key_id != mpk.master_key_id()?
        || record.mpk.master_key_id()? != *record.master_key_id
    {
        return Err("master record does not match active pinned encryption key".into());
    }
    Ok(Some(record))
}

pub(super) fn utc_second(
    requested: u64,
    identity: &str,
    record: Option<&VetKdMasterRecord>,
    pulse: bool,
    needs_record: bool,
) -> Result<u64, String> {
    let effective = if pulse {
        if !identity.is_empty() && identity != DEFAULT_PUBLIC_TIMELOCK_IDENTITY {
            return Err("--public-pulse requires the public identity".into());
        }
        match record {
            Some(r) => r.purpose.align_public_pulse(requested)?,
            None if needs_record => {
                return Err("keyed --public-pulse requires --master-record or --legacy-k0".into())
            }
            None => public_pulse(requested)?,
        }
    } else {
        requested
    };
    if let Some(r) = record {
        r.purpose
            .check_scope(&VetKdIdentityScope::TimeLockUnixSec {
                unlock_unix_secs: effective,
            })?;
    }
    Ok(effective)
}

pub(super) fn registered_tpk_id(args: &[String]) -> Result<Option<[u8; 32]>, String> {
    let Some(raw) = get_opt_checked(args, "--tpk-id")? else {
        return Ok(None);
    };
    if get_opt_checked(args, "--tpk")?.is_some() || has_flag(args, "--public-tpk") {
        return Err("choose one transport key".into());
    }
    let mut tpk_id = [0u8; 32];
    hex::decode_to_slice(raw.trim(), &mut tpk_id)
        .map_err(|_| "expected a 64-char hex --tpk-id".to_string())?;
    Ok(Some(tpk_id))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn request(
    args: &[String],
    base_url: &str,
    mpk: &PqVetKdMasterPublicKey,
    scope: Option<VetKdIdentityScope>,
    identity_suffix: String,
    tpk: Option<PqTransportPublicKey>,
    registered_tpk_id: Option<[u8; 32]>,
    public: bool,
) -> Result<Vec<u8>, String> {
    let id = mpk.master_key_id()?;
    if let Some(pin) = get_opt_checked(args, "--master-key-id")? {
        if !pin.eq_ignore_ascii_case(&hex::encode(id)) {
            return Err("--master-key-id does not match the input MPK".into());
        }
    }
    if let Some(scope) = scope {
        let transport = if public {
            TransportKeyRef::PublicDeterministic
        } else if let Some(tpk_id) = registered_tpk_id {
            TransportKeyRef::Registered {
                tpk_id: tpk_id.into(),
            }
        } else {
            TransportKeyRef::Inline {
                tpk: tpk.ok_or("missing inline --tpk or --tpk-id")?,
            }
        };
        serde_json::to_vec(&KeyedVetKdDeriveHttpRequest {
            master_key_id: hex::encode(id),
            identity_suffix,
            scope,
            transport,
        })
    } else {
        // Preserve the original implicit account namespace. Its legacy JWS
        // has no master field and the direct endpoint provisions only K0.
        if public || registered_tpk_id.is_some() {
            return Err("--public-tpk and --tpk-id require an explicit typed scope".into());
        }
        if get_opt_checked(args, "--mpk")?.is_some()
            && load_vetkd_mpk(&[], base_url)?.master_key_id()? != id
        {
            return Err("implicit gateway identity requires its genesis MPK".into());
        }
        serde_json::to_vec(&VetKdDeriveHttpRequest {
            identity_suffix,
            scope: None,
            ciphertext: None,
            transport_public_key: tpk.ok_or("implicit gateway derive requires inline --tpk")?,
        })
    }
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rta_core::pq_vetkd::{
        lifecycle::{MasterBudget, Purpose},
        run_pq_vetkd_dkg_with_ids,
    };
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn registered_transport_option_rejects_missing_and_conflicting_values() {
        let id = hex::encode([7u8; 32]);
        assert_eq!(registered_tpk_id(&[]).unwrap(), None);
        assert_eq!(
            registered_tpk_id(&["--tpk-id".into(), id.clone()]).unwrap(),
            Some([7; 32])
        );
        for args in [
            vec!["--tpk-id".into()],
            vec!["--tpk-id=".into()],
            vec!["--tpk-id".into(), "ab".into()],
            vec![
                "--tpk-id".into(),
                id.clone(),
                "--tpk".into(),
                "tpk.cbor".into(),
            ],
            vec!["--tpk-id".into(), id, "--public-tpk".into()],
        ] {
            assert!(registered_tpk_id(&args).is_err());
        }
    }

    #[test]
    fn qvsp_cli_binds_the_app_namespace_and_preserves_dependency_order() {
        let id = rta_core::chain_kernel::AccountId::from_u128(1 << 64);
        let mut args: Vec<String> =
            "--envelope --chain-id dev --mpk key --master-record record --scope-app"
                .split_whitespace()
                .map(str::to_owned)
                .collect();
        args.push(format!("self:{id}:docs:2:3"));
        validate_app_options(&args, "encrypt").unwrap();
        assert!(validate_app_options(&args, "extract-key").is_err());
        let scope = resolve_cli_vetkd_scope(&args).unwrap().unwrap();
        assert_eq!(
            scope.canonical_scope_for_chain("dev"),
            format!("chain:dev|app:self:{id}:docs:2:3")
        );
        args.push("--legacy-k0".into());
        assert!(validate_app_options(&args, "encrypt").is_err());
        let mut req: Vec<String> =
            "--chain-id dev --mpk key --app-envelope ct --tpk tpk --app-read-deps"
                .split_whitespace()
                .map(str::to_owned)
                .collect();
        let a = "02".repeat(32);
        let b = "01".repeat(32);
        req.push(format!("{a},{b}"));
        validate_app_options(&req, "request-key").unwrap();
        assert_eq!(app_read_deps(&req).unwrap(), [[2; 32], [1; 32]]);
        *req.last_mut().unwrap() = format!("{a},{a}");
        assert!(app_read_deps(&req).is_err());
        req.extend(["--suffix".to_string(), "overwrite".into()]);
        assert!(validate_app_options(&req, "request-key").is_err());
    }

    #[test]
    fn exact_utc_requires_matching_active_record_and_inline_requests_pin_k() {
        let mut rng = StdRng::seed_from_u64(612);
        let (mpk, _) =
            run_pq_vetkd_dkg_with_ids(1, 3, &[1, 2, 3, 4, 5], 1, &BTreeMap::new(), &mut rng)
                .unwrap();
        let key = mpk.master_key_id().unwrap();
        let purpose = Purpose::Utc { first_year: 2027 };
        let mut rec = VetKdMasterRecord {
            master_key_id: key.into(),
            generation: 1,
            purpose,
            status: MasterLifecycleStatus::Active,
            plan_id: [9; 32].into(),
            activated_height: 1,
            activated_epoch: 1,
            mpk: mpk.clone(),
            anchor_commitments: Default::default(),
            budget: MasterBudget::prepare(key.into(), purpose).unwrap(),
            epoch_slots_used: Default::default(),
            epoch_pool_capacity: [(1, 1)].into(),
            pair_commitments: Default::default(),
            prior_anchor_generations: Default::default(),
            retired_effective_height: None,
            authority: None,
        };
        let path = env::temp_dir().join(format!("qtn-utc-record-{}.cbor", std::process::id()));
        let args = [
            "--mpk",
            "mpk.cbor",
            "--master-record",
            path.to_str().unwrap(),
        ]
        .map(String::from);
        let load = |r: &VetKdMasterRecord| {
            fs::write(&path, cbor2::to_canonical_vec(r).unwrap()).unwrap();
            load_record(&args, &mpk)
        };
        let r = load(&rec).unwrap();
        let range = purpose.range().unwrap().unwrap();
        for time in [range.start, range.end - 1] {
            assert_eq!(
                utc_second(time, "public", r.as_ref(), false, true).unwrap(),
                time
            );
        }
        for time in [range.start - 1, range.end] {
            assert!(utc_second(time, "public", r.as_ref(), false, true).is_err());
        }
        assert!(utc_second(range.end - 1, "public", r.as_ref(), true, true).is_err());
        assert_eq!(
            utc_second(range.start + 1, "public", r.as_ref(), true, true).unwrap(),
            range.start + 600
        );
        rec.purpose = Purpose::Identity;
        assert!(utc_second(range.start, "public", Some(&rec), false, true).is_err());
        rec.status = MasterLifecycleStatus::ExtractOnly { sunset_height: 500 };
        assert!(load(&rec).is_err());
        rec.status = MasterLifecycleStatus::Active;
        rec.master_key_id = [9; 32].into();
        assert!(load(&rec).is_err());
        fs::remove_file(path).unwrap();

        let (pk, sk) = generate_transport_keypair(&mut rng);
        let (_, other) = generate_transport_keypair(&mut rng);
        rta_core::pq_vetkd::verify_transport_keypair(&pk, &sk).unwrap();
        assert!(rta_core::pq_vetkd::verify_transport_keypair(&pk, &other).is_err());
        let tpk_id = rta_core::pq_vetkd::compute_transport_key_id(&pk);
        let reg_req = request(
            &[],
            "",
            &mpk,
            Some(VetKdIdentityScope::TimeLock { unlock_height: 1 }),
            "secret".into(),
            None,
            Some(tpk_id),
            false,
        )
        .unwrap();
        let reg_keyed: KeyedVetKdDeriveHttpRequest = serde_json::from_slice(&reg_req).unwrap();
        assert_eq!(
            reg_keyed.transport,
            TransportKeyRef::Registered {
                tpk_id: tpk_id.into()
            }
        );

        let request = request(
            &[],
            "",
            &mpk,
            Some(VetKdIdentityScope::TimeLock { unlock_height: 1 }),
            "secret".into(),
            Some(pk.clone()),
            None,
            false,
        )
        .unwrap();
        let keyed: KeyedVetKdDeriveHttpRequest = serde_json::from_slice(&request).unwrap();
        assert!(keyed.clone().resolve("test", &[99; 32]).is_err());
        assert_eq!(
            keyed.resolve("test", &key).unwrap().transport_public_key,
            pk
        );
    }
}
