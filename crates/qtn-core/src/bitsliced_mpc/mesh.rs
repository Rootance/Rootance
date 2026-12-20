use super::*;

// ============================================================================
// Mutually Authenticated `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305` Peer Mesh
// ============================================================================

pub(super) struct EncryptedPeerStream {
    peer_id: NodeId,
    tx_stream: TcpStream,
    rx_stream: TcpStream,
    tx_key: Zeroizing<[u8; 32]>,
    rx_key: Zeroizing<[u8; 32]>,
    session_id: [u8; 32],
    my_id: NodeId,
}

impl EncryptedPeerStream {
    fn build_aad(
        session_id: &[u8; 32],
        sender: NodeId,
        receiver: NodeId,
        round_no: u64,
        phase: u8,
    ) -> [u8; 69] {
        let mut aad = [0u8; 69];
        aad[..20].copy_from_slice(b"QTN-PEER-AEAD-FR-V4|");
        aad[20..52].copy_from_slice(session_id);
        aad[52..56].copy_from_slice(&sender.to_be_bytes());
        aad[56..60].copy_from_slice(&receiver.to_be_bytes());
        aad[60..68].copy_from_slice(&round_no.to_be_bytes());
        aad[68] = phase;
        aad
    }

    fn build_nonce(round_no: u64, phase: u8) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0..8].copy_from_slice(&round_no.to_be_bytes());
        n[8] = phase;
        n
    }

    fn seal_frame(&self, round_no: u64, phase: u8, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let cipher = ChaCha20Poly1305::new(&Key::from(*self.tx_key));
        let nonce = Nonce::from(Self::build_nonce(round_no, phase));
        let aad = Self::build_aad(&self.session_id, self.my_id, self.peer_id, round_no, phase);
        cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| "PEER_AEAD_SEAL_FAILED".to_string())
    }

    fn open_frame(
        &self,
        round_no: u64,
        phase: u8,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let cipher = ChaCha20Poly1305::new(&Key::from(*self.rx_key));
        let nonce = Nonce::from(Self::build_nonce(round_no, phase));
        let aad = Self::build_aad(&self.session_id, self.peer_id, self.my_id, round_no, phase);
        let pt = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| format!("PEER_AEAD_OPEN_FAILED_FROM_{}", self.peer_id))?;
        Ok(Zeroizing::new(pt))
    }
}

fn write_raw_len_frame(stream: &mut TcpStream, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_PEER_FRAME_BYTES {
        return Err("PEER_FRAME_EXCEEDS_16MIB_CAP".into());
    }
    let len = (bytes.len() as u32).to_be_bytes();
    crate::tcp_write::write_all_chunked_retry(stream, &len, "peer")?;
    crate::tcp_write::write_all_chunked_retry(stream, bytes, "peer")?;
    stream.flush().map_err(|e| e.to_string())
}

fn read_raw_len_frame(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_PEER_FRAME_BYTES {
        return Err("PEER_INBOUND_FRAME_EXCEEDS_16MIB_CAP".into());
    }
    let mut buf = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
    }
    Ok(buf)
}

fn kem_handshake_signing_bytes(
    session_id: &[u8; 32],
    sender: NodeId,
    receiver: NodeId,
    ct_digest: &[u8; 32],
) -> [u8; 96] {
    let mut out = [0u8; 96];
    out[..24].copy_from_slice(b"QTN-PEER-KEM-HS-SIG-V4||");
    out[24..56].copy_from_slice(session_id);
    out[56..60].copy_from_slice(&sender.to_be_bytes());
    out[60..64].copy_from_slice(&receiver.to_be_bytes());
    out[64..96].copy_from_slice(ct_digest);
    out
}

fn derive_directional_aead_key(
    session_id: &[u8; 32],
    sender: NodeId,
    receiver: NodeId,
    k_lo: &[u8; 32],
    k_hi: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-PEER-DIRECTIONAL-AEAD-V4|");
    h.update(session_id);
    h.update(sender.to_be_bytes());
    h.update(receiver.to_be_bytes());
    h.update(k_lo);
    h.update(k_hi);
    h.finalize().into()
}

/// Validates `peer_endpoints` against locally pinned `pinned_peer_auth_pks` strictly BEFORE
/// connecting or encrypting any handshake secrets (`TS-08`: blocks coordinator MITM substitution).
pub fn verify_peer_endpoints_against_pins(
    my_id: NodeId,
    roster: &[NodeId],
    peer_endpoints: &BTreeMap<NodeId, PeerMpcEndpoint>,
    pinned_peer_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
) -> Result<(), String> {
    if pinned_peer_auth_pks.is_empty() {
        return Err("UNPINNED_REPLICA_COMMITTEE_AUTH_PKS".into());
    }
    for &peer in roster {
        let pinned_pk = pinned_peer_auth_pks
            .get(&peer)
            .ok_or_else(|| format!("UNKNOWN_PEER_IN_PINNED_COMMITTEE_{peer}"))?;
        let ep = peer_endpoints
            .get(&peer)
            .ok_or_else(|| format!("MISSING_PEER_ENDPOINT_{peer}"))?;
        if ep.node_id != peer {
            return Err(format!("PEER_ENDPOINT_NODE_ID_MISMATCH_{peer}"));
        }
        if &*ep.auth_pk != pinned_pk {
            return Err(format!("PEER_ENDPOINT_AUTH_PK_PIN_MISMATCH_{peer}"));
        }
        if peer != my_id && ep.kem_ek.len() != ML_KEM_768_EK_BYTES {
            return Err(format!("INVALID_PEER_KEM_EK_LEN_{peer}"));
        }
    }
    Ok(())
}

/// Establishes mutually authenticated `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305`
/// `TCP_NODELAY` streams across `roster`, enforcing locally pinned peer `auth_pk`s (`TS-08`).
#[allow(clippy::too_many_arguments)]
pub(super) fn establish_replica_aead_mesh(
    session_id: [u8; 32],
    key_slot_tag: u8,
    bundle_id: u64,
    my_id: NodeId,
    my_auth_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    my_kem_dk_bytes: &[u8; ML_KEM_768_DK_BYTES],
    roster: &[NodeId],
    peer_endpoints: &BTreeMap<NodeId, PeerMpcEndpoint>,
    pinned_peer_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    mailbox: &PeerStreamMailbox,
) -> Result<BTreeMap<NodeId, EncryptedPeerStream>, String> {
    verify_peer_endpoints_against_pins(my_id, roster, peer_endpoints, pinned_peer_auth_pks)?;
    let my_sk = ml_dsa_65::PrivateKey::try_from_bytes(*my_auth_sk_bytes)
        .map_err(|_| "INVALID_REPLICA_AUTH_SK".to_string())?;
    let mut rng = os_seeded_rng();
    let mut raw_streams: BTreeMap<NodeId, TcpStream> = BTreeMap::new();

    for &peer in roster {
        if peer <= my_id {
            continue;
        }
        let ep = &peer_endpoints[&peer];
        let sa: SocketAddr = ep
            .peer_addr
            .parse()
            .map_err(|e| format!("BAD_PEER_SOCKET_ADDR_{peer}: {e}"))?;
        let mut hdr = [0u8; 36];
        hdr[..32].copy_from_slice(&session_id);
        hdr[32..36].copy_from_slice(&my_id.to_be_bytes());
        let mut last_conn_err = String::new();
        let mut connected = None;
        for attempt in 0..6u64 {
            match TcpStream::connect_timeout(&sa, Duration::from_secs(10)) {
                Ok(mut s) => {
                    let _ = s.set_nodelay(true);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(45)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(45)));
                    match crate::tcp_write::write_all_chunked_retry(&mut s, &hdr, "peer")
                        .and_then(|_| s.flush().map_err(|e| e.to_string()))
                    {
                        Ok(()) => {
                            connected = Some(s);
                            break;
                        }
                        Err(e) => {
                            last_conn_err = format!("PEER_TCP_HDR_WRITE_FAILED_{peer}: {e}");
                        }
                    }
                }
                Err(e) => {
                    last_conn_err = format!("PEER_TCP_CONNECT_FAILED_{peer}: {e}");
                }
            }
            std::thread::sleep(Duration::from_millis(3 * (attempt + 1)));
        }
        let s = connected.ok_or(last_conn_err)?;
        raw_streams.insert(peer, s);
    }

    let deadline = Instant::now() + Duration::from_secs(30);
    for &peer in roster {
        if peer >= my_id {
            continue;
        }
        let (lock, cvar) = &**mailbox;
        let mut guard = lock.lock().unwrap();
        let stream = loop {
            if let Some(s) = guard.remove(&(session_id, peer)) {
                break s;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!("PEER_TCP_ACCEPT_TIMEOUT_WAITING_FOR_{peer}"));
            }
            let (g, _) = cvar.wait_timeout(guard, rem).unwrap();
            guard = g;
        };
        drop(guard);
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(45)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(45)));
        raw_streams.insert(peer, stream);
    }

    // Bind both `ML-KEM-768` encaps keys into handshake signature transcript (`TS-08`):
    let mut outbound_hs: BTreeMap<NodeId, (Zeroizing<[u8; 32]>, Vec<u8>)> = BTreeMap::new();
    for &peer in roster {
        if peer == my_id {
            continue;
        }
        let ep = &peer_endpoints[&peer];
        let mut my_half_secret = Zeroizing::new([0u8; 32]);
        let mut kem_seed = Zeroizing::new([0u8; 32]);
        rng.fill(&mut *my_half_secret);
        rng.fill(&mut *kem_seed);
        let (ct_bytes, ct_digest) = encrypt_arbitrary_payload_deterministic(
            &session_id,
            key_slot_tag,
            bundle_id,
            my_id,
            peer,
            &session_id,
            &ep.kem_ek,
            &kem_seed,
            &*my_half_secret,
        )?;
        let sig_msg = kem_handshake_signing_bytes(&session_id, my_id, peer, &ct_digest);
        let sig = my_sk
            .try_sign(&sig_msg, PEER_KEM_HANDSHAKE_SIG_CTX)
            .map_err(|_| "SIGN_PEER_KEM_HANDSHAKE_FAILED".to_string())?;
        let mut wire = Vec::with_capacity(ct_bytes.len() + SIG_BYTES);
        wire.extend_from_slice(&ct_bytes);
        wire.extend_from_slice(&sig);
        outbound_hs.insert(peer, (my_half_secret, wire));
    }

    let mut tx_streams: BTreeMap<NodeId, TcpStream> = BTreeMap::new();
    for (&peer, s) in &raw_streams {
        tx_streams.insert(
            peer,
            s.try_clone()
                .map_err(|e| format!("CLONE_PEER_TCP_STREAM_{peer}: {e}"))?,
        );
    }

    let inbound_hs: BTreeMap<NodeId, Vec<u8>> = std::thread::scope(|scope| {
        let writer = scope.spawn(|| -> Result<(), String> {
            for (&peer, (_, wire)) in &outbound_hs {
                write_raw_len_frame(tx_streams.get_mut(&peer).unwrap(), wire)?;
            }
            Ok(())
        });
        let mut recvd = BTreeMap::new();
        for (&peer, rx_s) in &mut raw_streams {
            recvd.insert(peer, read_raw_len_frame(rx_s)?);
        }
        writer
            .join()
            .map_err(|_| "PEER_HS_WRITER_PANICKED".to_string())??;
        Ok::<_, String>(recvd)
    })?;

    let expected_ct_len = ML_KEM_768_CT_BYTES + 32 + 16;
    let mut mesh = BTreeMap::new();
    for &peer in roster {
        if peer == my_id {
            continue;
        }
        let wire = &inbound_hs[&peer];
        if wire.len() != expected_ct_len + SIG_BYTES {
            return Err(format!("INVALID_PEER_KEM_HS_WIRE_LEN_FROM_{peer}"));
        }
        let ct_part = &wire[..expected_ct_len];
        let sig_arr: [u8; SIG_BYTES] = wire[expected_ct_len..].try_into().unwrap();
        let ct_digest: [u8; 32] = Sha3_256::digest(ct_part).into();
        let pinned_pk_bytes = &pinned_peer_auth_pks[&peer];
        let peer_pk = ml_dsa_65::PublicKey::try_from_bytes(*pinned_pk_bytes)
            .map_err(|_| format!("INVALID_PINNED_PEER_AUTH_PK_{peer}"))?;
        let sig_msg = kem_handshake_signing_bytes(&session_id, peer, my_id, &ct_digest);
        if !peer_pk.verify(&sig_msg, &sig_arr, PEER_KEM_HANDSHAKE_SIG_CTX) {
            return Err(format!("PEER_KEM_HS_SIGNATURE_REJECTED_FROM_{peer}"));
        }
        let peer_half_vec = decrypt_arbitrary_payload(
            &session_id,
            key_slot_tag,
            bundle_id,
            peer,
            my_id,
            &session_id,
            &ct_digest,
            32,
            my_kem_dk_bytes,
            ct_part,
        )?;
        let mut peer_half = Zeroizing::new([0u8; 32]);
        peer_half.copy_from_slice(&peer_half_vec);
        let (my_half, _) = outbound_hs.remove(&peer).unwrap();
        let (k_lo, k_hi) = if my_id < peer {
            (&*my_half, &*peer_half)
        } else {
            (&*peer_half, &*my_half)
        };
        let tx_key = Zeroizing::new(derive_directional_aead_key(
            &session_id,
            my_id,
            peer,
            k_lo,
            k_hi,
        ));
        let rx_key = Zeroizing::new(derive_directional_aead_key(
            &session_id,
            peer,
            my_id,
            k_lo,
            k_hi,
        ));
        mesh.insert(
            peer,
            EncryptedPeerStream {
                peer_id: peer,
                tx_stream: tx_streams.remove(&peer).unwrap(),
                rx_stream: raw_streams.remove(&peer).unwrap(),
                tx_key,
                rx_key,
                session_id,
                my_id,
            },
        );
    }
    Ok(mesh)
}

pub(super) fn exchange_encrypted_mesh_round(
    my_id: NodeId,
    roster: &[NodeId],
    round_no: u64,
    phase: u8,
    mut per_peer: BTreeMap<NodeId, Vec<u8>>,
    mesh: &mut BTreeMap<NodeId, EncryptedPeerStream>,
) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String> {
    let mut out_map = BTreeMap::new();
    if let Some(self_bytes) = per_peer.remove(&my_id) {
        out_map.insert(my_id, Zeroizing::new(self_bytes));
    }
    let mut sealed: Vec<(NodeId, Vec<u8>)> = Vec::with_capacity(per_peer.len());
    for &peer in roster {
        if peer == my_id {
            continue;
        }
        let mut pt = per_peer.remove(&peer).unwrap_or_default();
        let ct = mesh[&peer].seal_frame(round_no, phase, &pt)?;
        pt.zeroize();
        sealed.push((peer, ct));
    }

    let mut tx_clones: Vec<(NodeId, TcpStream, Vec<u8>)> = Vec::with_capacity(sealed.len());
    for (peer, ct) in sealed {
        let s = mesh[&peer]
            .tx_stream
            .try_clone()
            .map_err(|e| format!("PEER_TX_CLONE_ERR: {e}"))?;
        tx_clones.push((peer, s, ct));
    }
    let raw_in: Vec<(NodeId, Vec<u8>)> = std::thread::scope(|scope| {
        let writer = scope.spawn(move || -> Result<(), String> {
            for (_peer, mut s, ct) in tx_clones {
                write_raw_len_frame(&mut s, &ct)?;
            }
            Ok(())
        });
        let mut recvd = Vec::with_capacity(roster.len().saturating_sub(1));
        for &peer in roster {
            if peer == my_id {
                continue;
            }
            let ct = read_raw_len_frame(&mut mesh.get_mut(&peer).unwrap().rx_stream)?;
            recvd.push((peer, ct));
        }
        writer
            .join()
            .map_err(|_| "PEER_ROUND_WRITER_PANICKED".to_string())??;
        Ok::<_, String>(recvd)
    })?;

    for (peer, ct) in raw_in {
        let pt = mesh[&peer].open_frame(round_no, phase, &ct)?;
        out_map.insert(peer, pt);
    }
    Ok(out_map)
}
