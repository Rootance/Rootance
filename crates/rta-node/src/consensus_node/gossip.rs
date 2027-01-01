//! Certificate dissemination: the pull-based `AnnouncedCertificateRelay`.
//!
//! At 64 validators, a `43-of-64` FIPS 204 `ML-DSA-65` Simplex certificate is `~142 KiB`. Even
//! pushing whole certificates to only 8 random peers costs `8 * 142 KiB * 2 = ~2.27 MiB/block`
//! per validator (`~145 MiB/block` cluster-wide), even though individual votes already arrive on
//! `CH_CONSENSUS_VOTES`!
//!
//! [`start_announced_certificate_relay`] replaces blind whole-certificate push with an
//! announced-list pull relay:
//! 1. **~100 B `Announce` (`0x80`)**: Broadcasts `(subject_bytes, signers_bytes, list_digest)` to
//!    all peers instead of `142 KiB` of signatures (`> 1,400x` bandwidth reduction in the common
//!    case where peers already hold the constituent votes).
//! 2. **0-pull local vote reconstruction + 25 ms grace**: Taps outbound and inbound votes on
//!    `CH_CONSENSUS_VOTES` (enforcing `sender == signer`, caching up to 32 recent votes per
//!    validator, and replaying early peer votes up to 7 views ahead once the local view advances).
//!    If all `signers` are already cached locally and match `list_digest` byte-for-byte, the
//!    certificate is reconstructed immediately with **0 pull bytes**; otherwise the relay waits
//!    `25 ms` for in-flight votes before asking.
//! 3. **16-byte secret-salted 8-byte signature fingerprints (`0x81` `Ask`)**: Each pull request
//!    generates a fresh random 16-byte salt and sends an 8-byte `SHA3-256` fingerprint for every
//!    signature the requester claims to hold, preventing a Byzantine voter from poisoning a peer's
//!    vote cache with a different signature and stalling `list_digest` reconstruction. An ask
//!    unanswered for `120 ms` makes the relay ask more announcers, but its answer is still accepted.
//! 4. **100 ms responder hold + `(a - f)` credit pricing (`0x82` `Fill` / `0x83` `Refuse`)**:
//!    Responders hold pull replies for up to `100 ms` after first announcing (unless sole known
//!    holder) and charge `missing_bytes * (announcers - f)` against the requester's credit balance.
//!    When `announcers <= f` (sole honest holder rescue), answering is **completely free (`0`
//!    credit)**; when `announcers > f`, broadcast-pull spammers rapidly exhaust credit while honest
//!    zero-vote followers rotating single asks across peers remain 100% funded.
//! 5. **Strict `list_digest` verification & `SkipPolicy::Enabled` liveness attribution**:
//!    Reconstructed certificates are verified against `list_digest` before delivery to Simplex (and
//!    any announcer whose own `Fill` contradicts its announced `list_digest` is blocked via
//!    [`RelayBlocker`]). When an active peer announces a certificate we already hold, the relay
//!    periodically attributes a held certificate delivery to that peer so Commonware's
//!    `SkipPolicy::Enabled` continues recognizing the peer as active despite 0 bytes being pulled.

use super::*;
use crate::mldsa_scheme::MlDsa65Signature;
use bytes::{Buf, BufMut};
use commonware_actor::Unreliable;
use commonware_codec::{types::lazy::Lazy, Copying, Encode, Read, ReadExt};
use commonware_consensus::{
    simplex::types::{
        Certificate as SimplexCertificate, Finalization, Notarization, Nullification,
        Vote as SimplexVote,
    },
    Epochable as _, Viewable as _,
};
use commonware_cryptography::certificate::Signers;
use commonware_p2p::{BlockedSubscription, CheckedSender, LimitedSender, Message as P2pMessage};
use commonware_runtime::IoBufs;
use commonware_utils::ordered::Set;
use futures::{channel::mpsc, FutureExt as _, SinkExt as _};
use rand::{seq::SliceRandom, Rng as _};
use rta_core::ring::SIG_BYTES;
use sha3::Sha3_256;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::SystemTime,
};

/// Wire frame discriminants on `CH_CONSENSUS_CERTS` (disjoint from `SimplexCertificate` tags `0..=2`).
pub const TAG_CERT_ANNOUNCE: u8 = 0x80;
pub const TAG_CERT_ASK: u8 = 0x81;
pub const TAG_CERT_FILL: u8 = 0x82;
pub const TAG_CERT_REFUSE: u8 = 0x83;

/// Maximum encoded subject bytes (`1` tag + `Round` + `View` + `32 B` payload <= 64 B; cap at 128 B).
const MAX_SUBJECT_BYTES: usize = 128;
/// Maximum encoded `Signers` bitmap bytes (`<= 512` validators => `<= 72 B`; cap at 256 B).
const MAX_SIGNERS_BYTES: usize = 256;
/// Recent votes retained per validator in the local vote-signature cache.
const VOTES_KEPT_PER_VALIDATOR: usize = 32;
/// How many views ahead of `own_view + 1` early peer votes are buffered for replay.
const EARLY_VOTE_VIEWS_AHEAD: u64 = 7;
/// Minimum certificates retained in `kept` regardless of age.
const KEEP_LEAST_CERTS: usize = 16;
/// Maximum certificates retained in `kept`.
const KEEP_MOST_CERTS: usize = 64;
/// Minimum retention duration for certificates beyond `KEEP_LEAST_CERTS`.
const KEEP_CERT_DURATION: Duration = Duration::from_secs(2);
/// Grace window after an announcement before sending the first `Ask`, allowing in-flight votes to arrive.
const ASK_GRACE_DURATION: Duration = Duration::from_millis(25);
/// Initial and minimum time after which an unanswered `Ask` is overdue and additional announcers
/// are asked. Its answer is still accepted, since a long round trip makes every answer this late.
const ASK_RETRY_DURATION: Duration = Duration::from_millis(120);
/// Upper bound on RTT-adapted or exponentially backed-off retry intervals.
const ASK_MAX_RETRY_DURATION: Duration = Duration::from_millis(1_000);
/// Responder hold after first announcing a certificate before answering `Ask`s when other holders exist.
const ANSWER_HOLD_DURATION: Duration = Duration::from_millis(100);
/// Internal relay maintenance / timer tick interval.
const RELAY_TICK_INTERVAL: Duration = Duration::from_millis(20);
/// Cooldown between `SkipPolicy::Enabled` liveness-attribution deliveries per peer.
const LIVENESS_HEARD_COOLDOWN: Duration = Duration::from_secs(1);
/// Maximum deferred `Ask`s queued per peer during the `100 ms` responder hold window.
const MAX_DEFERRED_ASKS_PER_PEER: usize = 4;
/// Maximum distinct `Offer`s tracked concurrently for a single `(epoch, view, kind)` slot.
const MAX_OFFERS_PER_SLOT: usize = 8;
/// Maximum offers started by one peer, so that it cannot take the places of all others.
const MAX_OFFERS_PER_PEER: usize = 8;
/// Maximum total wanted certificate slots tracked concurrently.
const MAX_WANTED_SLOTS: usize = 32;
/// Age at which an offer that nobody could fill is given up.
const OFFER_EXPIRY_DURATION: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CertKind {
    Notarize = 0,
    Nullify = 1,
    Finalize = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct SlotKey {
    epoch: u64,
    view: u64,
    kind: CertKind,
}

/// Computes the canonical 32-byte `list_digest` committing to a certificate's subject, signer
/// bitmap, and exact ordered sequence of signature bytes.
pub fn compute_cert_list_digest(
    subject_bytes: &[u8],
    signers_bytes: &[u8],
    signatures: &[[u8; SIG_BYTES]],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"rta-cert-relay/list-v1|");
    h.update((subject_bytes.len() as u32).to_be_bytes());
    h.update(subject_bytes);
    h.update((signers_bytes.len() as u32).to_be_bytes());
    h.update(signers_bytes);
    h.update((signatures.len() as u32).to_be_bytes());
    for sig in signatures {
        let part_digest: [u8; 32] = Sha3_256::digest(sig).into();
        h.update(part_digest);
    }
    h.finalize().into()
}

/// Computes an 8-byte per-ask salted fingerprint over a candidate `ML-DSA-65` signature.
pub fn salted_part_tag(salt: &[u8; 16], sig: &[u8; SIG_BYTES]) -> [u8; 8] {
    let mut h = Sha3_256::new();
    h.update(b"rta-cert-relay/tag-v1|");
    h.update(salt);
    h.update(sig);
    let full: [u8; 32] = h.finalize().into();
    let mut out = [0u8; 8];
    out.copy_from_slice(&full[..8]);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayControlFrame {
    Announce {
        subject_bytes: Vec<u8>,
        signers_bytes: Vec<u8>,
        list_digest: [u8; 32],
    },
    Ask {
        list_digest: [u8; 32],
        salt: [u8; 16],
        signer_count: u16,
        have_bitmap: Vec<u8>,
        have_tags: Vec<[u8; 8]>,
    },
    Fill {
        list_digest: [u8; 32],
        entries: Vec<(u16, Box<[u8; SIG_BYTES]>)>,
    },
    Refuse {
        list_digest: [u8; 32],
    },
}

impl RelayControlFrame {
    pub fn encode_frame(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Announce {
                subject_bytes,
                signers_bytes,
                list_digest,
            } => {
                out.push(TAG_CERT_ANNOUNCE);
                out.put_u16(subject_bytes.len() as u16);
                out.put_slice(subject_bytes);
                out.put_u16(signers_bytes.len() as u16);
                out.put_slice(signers_bytes);
                out.put_slice(list_digest);
            }
            Self::Ask {
                list_digest,
                salt,
                signer_count,
                have_bitmap,
                have_tags,
            } => {
                out.push(TAG_CERT_ASK);
                out.put_slice(list_digest);
                out.put_slice(salt);
                out.put_u16(*signer_count);
                out.put_u16(have_bitmap.len() as u16);
                out.put_slice(have_bitmap);
                out.put_u16(have_tags.len() as u16);
                for t in have_tags {
                    out.put_slice(t);
                }
            }
            Self::Fill {
                list_digest,
                entries,
            } => {
                out.push(TAG_CERT_FILL);
                out.put_slice(list_digest);
                out.put_u16(entries.len() as u16);
                for (idx, sig) in entries {
                    out.put_u16(*idx);
                    out.put_slice(sig.as_slice());
                }
            }
            Self::Refuse { list_digest } => {
                out.push(TAG_CERT_REFUSE);
                out.put_slice(list_digest);
            }
        }
        out
    }

    pub fn decode_frame(mut raw: &[u8], max_participants: usize) -> Result<Self, &'static str> {
        if raw.is_empty() {
            return Err("empty relay frame");
        }
        let tag = raw.get_u8();
        match tag {
            TAG_CERT_ANNOUNCE => {
                if raw.remaining() < 2 {
                    return Err("truncated announce subject len");
                }
                let subj_len = raw.get_u16() as usize;
                if subj_len == 0 || subj_len > MAX_SUBJECT_BYTES || raw.remaining() < subj_len + 2 {
                    return Err("invalid announce subject len");
                }
                let subject_bytes = raw[..subj_len].to_vec();
                raw.advance(subj_len);
                let sigs_len = raw.get_u16() as usize;
                if sigs_len == 0 || sigs_len > MAX_SIGNERS_BYTES || raw.remaining() != sigs_len + 32
                {
                    return Err("invalid announce signers len");
                }
                let signers_bytes = raw[..sigs_len].to_vec();
                raw.advance(sigs_len);
                let mut list_digest = [0u8; 32];
                raw.copy_to_slice(&mut list_digest);
                Ok(Self::Announce {
                    subject_bytes,
                    signers_bytes,
                    list_digest,
                })
            }
            TAG_CERT_ASK => {
                if raw.remaining() < 32 + 16 + 6 {
                    return Err("truncated ask header");
                }
                let mut list_digest = [0u8; 32];
                raw.copy_to_slice(&mut list_digest);
                let mut salt = [0u8; 16];
                raw.copy_to_slice(&mut salt);
                let signer_count = raw.get_u16();
                if signer_count == 0 || (signer_count as usize) > max_participants {
                    return Err("invalid ask signer_count");
                }
                let expected_bmap_len = (signer_count as usize).div_ceil(8);
                let bmap_len = raw.get_u16() as usize;
                if bmap_len != expected_bmap_len || raw.remaining() < bmap_len + 2 {
                    return Err("invalid ask bitmap len");
                }
                let have_bitmap = raw[..bmap_len].to_vec();
                raw.advance(bmap_len);
                let ones: usize = (0..signer_count as usize)
                    .filter(|i| (have_bitmap[i / 8] >> (i % 8)) & 1 == 1)
                    .count();
                // Reject unused trailing bits set in the last byte.
                for extra_bit in (signer_count as usize)..(bmap_len * 8) {
                    if (have_bitmap[extra_bit / 8] >> (extra_bit % 8)) & 1 != 0 {
                        return Err("non-zero padding bit in ask bitmap");
                    }
                }
                let tags_len = raw.get_u16() as usize;
                if tags_len != ones || raw.remaining() != tags_len * 8 {
                    return Err("ask tags_len mismatch");
                }
                let mut have_tags = Vec::with_capacity(tags_len);
                for _ in 0..tags_len {
                    let mut t = [0u8; 8];
                    raw.copy_to_slice(&mut t);
                    have_tags.push(t);
                }
                Ok(Self::Ask {
                    list_digest,
                    salt,
                    signer_count,
                    have_bitmap,
                    have_tags,
                })
            }
            TAG_CERT_FILL => {
                if raw.remaining() < 32 + 2 {
                    return Err("truncated fill header");
                }
                let mut list_digest = [0u8; 32];
                raw.copy_to_slice(&mut list_digest);
                let count = raw.get_u16() as usize;
                if count > max_participants || raw.remaining() != count * (2 + SIG_BYTES) {
                    return Err("invalid fill count or payload size");
                }
                let mut entries = Vec::with_capacity(count);
                let mut prev_idx: Option<u16> = None;
                for _ in 0..count {
                    let idx = raw.get_u16();
                    if (idx as usize) >= max_participants
                        || prev_idx.is_some_and(|p| idx <= p)
                    {
                        return Err("non-monotonic or out-of-range fill index");
                    }
                    prev_idx = Some(idx);
                    let mut sig = Box::new([0u8; SIG_BYTES]);
                    raw.copy_to_slice(sig.as_mut_slice());
                    entries.push((idx, sig));
                }
                Ok(Self::Fill {
                    list_digest,
                    entries,
                })
            }
            TAG_CERT_REFUSE => {
                if raw.remaining() != 32 {
                    return Err("invalid refuse frame length");
                }
                let mut list_digest = [0u8; 32];
                raw.copy_to_slice(&mut list_digest);
                Ok(Self::Refuse { list_digest })
            }
            _ => Err("unknown relay frame tag"),
        }
    }
}

struct ParsedVote {
    slot: SlotKey,
    signer_idx: usize,
    subject_bytes: Vec<u8>,
    sig: Box<[u8; SIG_BYTES]>,
}

fn encode_tagged_subject(tag: u8, body: &impl Encode) -> Vec<u8> {
    let encoded = body.encode();
    let mut out = Vec::with_capacity(1 + encoded.len());
    out.push(tag);
    out.extend_from_slice(encoded.as_ref());
    out
}

fn parse_vote(raw: &[u8], participants_len: usize) -> Option<ParsedVote> {
    let mut reader = Copying(raw);
    let vote = SimplexVote::<MlDsa65SimplexScheme, Sha256Digest>::read(&mut reader).ok()?;
    if reader.remaining() != 0 {
        return None;
    }
    let (slot, signer, subject_bytes, lazy_sig) = match vote {
        SimplexVote::Notarize(n) => (
            SlotKey {
                epoch: n.epoch().get(),
                view: n.view().get(),
                kind: CertKind::Notarize,
            },
            n.attestation.signer,
            encode_tagged_subject(0, &n.proposal),
            n.attestation.signature,
        ),
        SimplexVote::Nullify(n) => (
            SlotKey {
                epoch: n.epoch().get(),
                view: n.view().get(),
                kind: CertKind::Nullify,
            },
            n.attestation.signer,
            encode_tagged_subject(1, &n.round),
            n.attestation.signature,
        ),
        SimplexVote::Finalize(f) => (
            SlotKey {
                epoch: f.epoch().get(),
                view: f.view().get(),
                kind: CertKind::Finalize,
            },
            f.attestation.signer,
            encode_tagged_subject(2, &f.proposal),
            f.attestation.signature,
        ),
    };
    let signer_idx = usize::from(signer);
    if signer_idx >= participants_len {
        return None;
    }
    let sig = lazy_sig.get()?;
    Some(ParsedVote {
        slot,
        signer_idx,
        subject_bytes,
        sig: Box::new(*sig.as_array()),
    })
}

struct ParsedSubject {
    slot: SlotKey,
    decoded: DecodedSubject,
}

#[derive(Clone)]
enum DecodedSubject {
    Notarize(Proposal<Sha256Digest>),
    Nullify(Round),
    Finalize(Proposal<Sha256Digest>),
}

fn parse_subject_bytes(raw: &[u8]) -> Option<ParsedSubject> {
    let (&tag, rest) = raw.split_first()?;
    let mut reader = Copying(rest);
    match tag {
        0 => {
            let proposal = Proposal::<Sha256Digest>::read(&mut reader).ok()?;
            if reader.remaining() != 0 {
                return None;
            }
            Some(ParsedSubject {
                slot: SlotKey {
                    epoch: proposal.epoch().get(),
                    view: proposal.view().get(),
                    kind: CertKind::Notarize,
                },
                decoded: DecodedSubject::Notarize(proposal),
            })
        }
        1 => {
            let round = Round::read(&mut reader).ok()?;
            if reader.remaining() != 0 {
                return None;
            }
            Some(ParsedSubject {
                slot: SlotKey {
                    epoch: round.epoch().get(),
                    view: round.view().get(),
                    kind: CertKind::Nullify,
                },
                decoded: DecodedSubject::Nullify(round),
            })
        }
        2 => {
            let proposal = Proposal::<Sha256Digest>::read(&mut reader).ok()?;
            if reader.remaining() != 0 {
                return None;
            }
            Some(ParsedSubject {
                slot: SlotKey {
                    epoch: proposal.epoch().get(),
                    view: proposal.view().get(),
                    kind: CertKind::Finalize,
                },
                decoded: DecodedSubject::Finalize(proposal),
            })
        }
        _ => None,
    }
}

fn parse_signers_bytes(
    raw: &[u8],
    participants_len: usize,
    quorum: usize,
) -> Option<(Signers, Vec<usize>)> {
    let mut reader = Copying(raw);
    let signers = Signers::read_cfg(&mut reader, &participants_len).ok()?;
    if reader.remaining() != 0
        || signers.len() != participants_len
        || signers.count() < quorum
    {
        return None;
    }
    let indices: Vec<usize> = signers.iter().map(usize::from).collect();
    Some((signers, indices))
}

struct ParsedCertificate {
    slot: SlotKey,
    decoded_subject: DecodedSubject,
    signers: Signers,
    subject_bytes: Vec<u8>,
    signers_bytes: Vec<u8>,
    signer_indices: Vec<usize>,
    signatures: Vec<[u8; SIG_BYTES]>,
    list_digest: [u8; 32],
}

fn parse_certificate(raw: &[u8], participants_len: usize, quorum: usize) -> Option<ParsedCertificate> {
    let mut reader = Copying(raw);
    let cert =
        SimplexCertificate::<MlDsa65SimplexScheme, Sha256Digest>::read_cfg(&mut reader, &participants_len)
            .ok()?;
    if reader.remaining() != 0 {
        return None;
    }
    let (slot, decoded_subject, subject_bytes, inner) = match cert {
        SimplexCertificate::Notarization(n) => {
            let subject_bytes = encode_tagged_subject(0, &n.proposal);
            (
                SlotKey {
                    epoch: n.epoch().get(),
                    view: n.view().get(),
                    kind: CertKind::Notarize,
                },
                DecodedSubject::Notarize(n.proposal),
                subject_bytes,
                n.certificate,
            )
        }
        SimplexCertificate::Nullification(n) => {
            let subject_bytes = encode_tagged_subject(1, &n.round);
            (
                SlotKey {
                    epoch: n.epoch().get(),
                    view: n.view().get(),
                    kind: CertKind::Nullify,
                },
                DecodedSubject::Nullify(n.round),
                subject_bytes,
                n.certificate,
            )
        }
        SimplexCertificate::Finalization(f) => {
            let subject_bytes = encode_tagged_subject(2, &f.proposal);
            (
                SlotKey {
                    epoch: f.epoch().get(),
                    view: f.view().get(),
                    kind: CertKind::Finalize,
                },
                DecodedSubject::Finalize(f.proposal),
                subject_bytes,
                f.certificate,
            )
        }
    };
    if inner.signers.len() != participants_len || inner.signers.count() < quorum {
        return None;
    }
    let signers_bytes = inner.signers.encode().to_vec();
    let signer_indices: Vec<usize> = inner.signers.iter().map(usize::from).collect();
    let mut signatures = Vec::with_capacity(inner.signatures.len());
    for lazy in &inner.signatures {
        signatures.push(*lazy.get()?.as_array());
    }
    let list_digest = compute_cert_list_digest(&subject_bytes, &signers_bytes, &signatures);
    Some(ParsedCertificate {
        slot,
        decoded_subject,
        signers: inner.signers,
        subject_bytes,
        signers_bytes,
        signer_indices,
        signatures,
        list_digest,
    })
}

fn verify_certificate_parts(
    scheme: &MlDsa65SimplexScheme,
    rng: &mut ChaCha20Rng,
    decoded_subject: &DecodedSubject,
    signers: &Signers,
    signatures: &[[u8; SIG_BYTES]],
    strategy: &impl Strategy,
) -> bool {
    use commonware_cryptography::certificate::Verifier as _;
    let ml_cert = MlDsa65Certificate {
        signers: signers.clone(),
        signatures: signatures
            .iter()
            .map(|s| Lazy::from(MlDsa65Signature::from_bytes(*s)))
            .collect(),
    };
    let subject = match decoded_subject {
        DecodedSubject::Notarize(proposal) => SimplexSubject::Notarize { proposal },
        DecodedSubject::Nullify(round) => SimplexSubject::Nullify { round: *round },
        DecodedSubject::Finalize(proposal) => SimplexSubject::Finalize { proposal },
    };
    scheme.verify_certificate(rng, subject, &ml_cert, strategy)
}

fn encode_assembled_certificate(
    decoded_subject: &DecodedSubject,
    signers: Signers,
    signatures: &[[u8; SIG_BYTES]],
) -> IoBuf {
    let ml_cert = MlDsa65Certificate {
        signers,
        signatures: signatures
            .iter()
            .map(|s| Lazy::from(MlDsa65Signature::from_bytes(*s)))
            .collect(),
    };
    let cert = match decoded_subject.clone() {
        DecodedSubject::Notarize(proposal) => SimplexCertificate::<MlDsa65SimplexScheme, Sha256Digest>::Notarization(
            Notarization {
                proposal,
                certificate: ml_cert,
            },
        ),
        DecodedSubject::Nullify(round) => SimplexCertificate::<MlDsa65SimplexScheme, Sha256Digest>::Nullification(
            Nullification {
                round,
                certificate: ml_cert,
            },
        ),
        DecodedSubject::Finalize(proposal) => SimplexCertificate::<MlDsa65SimplexScheme, Sha256Digest>::Finalization(
            Finalization {
                proposal,
                certificate: ml_cert,
            },
        ),
    };
    cert.encode().into()
}

/// Wraps an inner [`Blocker`] so consensus-detected misbehavior immediately evicts the peer from
/// [`AnnouncedCertificateRelay`]'s open asks and announcer sets as well as disconnecting P2P.
#[derive(Clone)]
pub struct RelayBlocker<B> {
    inner: B,
    blocked_set: Arc<Mutex<BTreeSet<MlDsa65PublicKey>>>,
    notify_tx: mpsc::UnboundedSender<MlDsa65PublicKey>,
}

impl<B: Blocker<Name = MlDsa65PublicKey>> RelayBlocker<B> {
    fn new(
        inner: B,
        blocked_set: Arc<Mutex<BTreeSet<MlDsa65PublicKey>>>,
        notify_tx: mpsc::UnboundedSender<MlDsa65PublicKey>,
    ) -> Self {
        Self {
            inner,
            blocked_set,
            notify_tx,
        }
    }
}

impl<B: Blocker<Name = MlDsa65PublicKey>> Blocker for RelayBlocker<B> {
    type Name = MlDsa65PublicKey;

    fn block(&mut self, peer: Self::Name) -> Feedback {
        self.blocked_set
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(peer.clone());
        let _ = self.notify_tx.unbounded_send(peer.clone());
        self.inner.block(peer)
    }

    fn blocked(&mut self) -> BlockedSubscription<Self::Name> {
        self.inner.blocked()
    }
}

/// Taps outbound votes sent by local `simplex::Engine` without adding a task hop on the hot path.
#[derive(Clone)]
pub struct RelayVoteSender<S> {
    inner: S,
    tap_tx: mpsc::UnboundedSender<IoBuf>,
}

pub struct RelayCheckedVoteSender<C> {
    inner: C,
    tap_tx: mpsc::UnboundedSender<IoBuf>,
}

impl<S: LimitedSender<Name = MlDsa65PublicKey>> LimitedSender for RelayVoteSender<S> {
    type Name = MlDsa65PublicKey;
    type Checked<'a>
        = RelayCheckedVoteSender<S::Checked<'a>>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<MlDsa65PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let checked = self.inner.check(recipients)?;
        Ok(RelayCheckedVoteSender {
            inner: checked,
            tap_tx: self.tap_tx.clone(),
        })
    }
}

impl<C: CheckedSender<Name = MlDsa65PublicKey>> CheckedSender for RelayCheckedVoteSender<C> {
    type Name = MlDsa65PublicKey;

    fn recipients(&self) -> Vec<MlDsa65PublicKey> {
        self.inner.recipients()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let buf: IoBuf = message.into().coalesce();
        let _ = self.tap_tx.unbounded_send(buf.clone());
        self.inner.send(buf, priority)
    }
}

#[derive(Clone)]
pub struct RelayCertSender {
    peers: Vec<MlDsa65PublicKey>,
    out_tx: mpsc::UnboundedSender<(Recipients<MlDsa65PublicKey>, IoBuf, bool)>,
}

pub struct RelayCheckedCertSender {
    resolved: Vec<MlDsa65PublicKey>,
    orig: Recipients<MlDsa65PublicKey>,
    out_tx: mpsc::UnboundedSender<(Recipients<MlDsa65PublicKey>, IoBuf, bool)>,
}

impl LimitedSender for RelayCertSender {
    type Name = MlDsa65PublicKey;
    type Checked<'a> = RelayCheckedCertSender;

    fn check(
        &mut self,
        recipients: Recipients<MlDsa65PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let resolved = match &recipients {
            Recipients::All => self.peers.clone(),
            Recipients::AllBut(excluded) => self
                .peers
                .iter()
                .filter(|pk| *pk != excluded)
                .cloned()
                .collect(),
            Recipients::Some(list) => list.clone(),
            Recipients::One(pk) => vec![pk.clone()],
        };
        Ok(RelayCheckedCertSender {
            resolved,
            orig: recipients,
            out_tx: self.out_tx.clone(),
        })
    }
}

impl CheckedSender for RelayCheckedCertSender {
    type Name = MlDsa65PublicKey;

    fn recipients(&self) -> Vec<MlDsa65PublicKey> {
        self.resolved.clone()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let buf: IoBuf = message.into().coalesce();
        match self.out_tx.unbounded_send((self.orig, buf, priority)) {
            Ok(()) => Unreliable::new(Feedback::Ok),
            Err(_) => Unreliable::new(Feedback::Closed),
        }
    }
}

#[derive(Debug)]
pub struct RelayChannelClosed;

impl fmt::Display for RelayChannelClosed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("announced certificate relay channel closed")
    }
}

impl std::error::Error for RelayChannelClosed {}

pub struct RelayReceiver {
    rx: mpsc::Receiver<P2pMessage<MlDsa65PublicKey>>,
    cap: NonZeroUsize,
}

impl fmt::Debug for RelayReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayReceiver")
            .field("capacity", &self.cap)
            .finish()
    }
}

impl P2pReceiver for RelayReceiver {
    type Error = RelayChannelClosed;
    type Name = MlDsa65PublicKey;

    async fn recv(&mut self) -> Result<P2pMessage<Self::Name>, Self::Error> {
        self.rx.next().await.ok_or(RelayChannelClosed)
    }

    fn capacity(&self) -> NonZeroUsize {
        self.cap
    }
}

struct CachedVoteSig {
    subject_bytes: Vec<u8>,
    sig: Box<[u8; SIG_BYTES]>,
}

struct HeldCert {
    signer_indices: Vec<usize>,
    signatures: Vec<[u8; SIG_BYTES]>,
    raw_bytes: IoBuf,
    list_digest: [u8; 32],
    first_announced: SystemTime,
    announcers: BTreeSet<usize>,
}

struct InFlightAsk {
    sent_at: SystemTime,
    /// Unanswered for [`ASK_RETRY_DURATION`]: others are asked, but the answer is still accepted.
    overdue: bool,
}

struct WantedOffer {
    slot: SlotKey,
    decoded_subject: DecodedSubject,
    subject_bytes: Vec<u8>,
    signers: Signers,
    signers_bytes: Vec<u8>,
    signer_indices: Vec<usize>,
    list_digest: [u8; 32],
    first_seen: SystemTime,
    first_announcer: MlDsa65PublicKey,
    announcers: Vec<usize>,
    /// Announcers that refused or were overdue in the current pass over all of them.
    refused_by: BTreeSet<usize>,
    /// Signatures our asks said we hold, by position in the certificate. Once named they never
    /// change, so they complete the answer to any of our asks, also to an earlier one.
    claimed: BTreeMap<usize, Box<[u8; SIG_BYTES]>>,
    in_flight: BTreeMap<usize, InFlightAsk>,
    widen_width: usize,
    /// Full passes over `announcers` that ended in `Refuse` or `overdue`.
    passes: u32,
    /// Current retry interval before open asks on this offer are marked `overdue`.
    retry_duration: Duration,
    next_action_at: SystemTime,
}

impl WantedOffer {
    /// Asks that are not overdue, which count against `widen_width`.
    fn open_asks(&self) -> usize {
        self.in_flight.values().filter(|ask| !ask.overdue).count()
    }

    /// Earliest deadline at which a currently non-overdue ask on this offer becomes overdue.
    fn earliest_open_deadline(&self) -> Option<SystemTime> {
        self.in_flight
            .values()
            .filter(|ask| !ask.overdue)
            .map(|ask| ask.sent_at + self.retry_duration)
            .min()
    }

    /// Announcers still to be asked in the current pass.
    fn unasked(&self) -> Vec<usize> {
        let open = |idx| self.in_flight.get(idx).is_some_and(|ask| !ask.overdue);
        self.announcers
            .iter()
            .filter(|idx| !open(idx) && !self.refused_by.contains(idx))
            .copied()
            .collect()
    }
}

/// Higher return tuple means MORE expendable when `MAX_WANTED_SLOTS` is full:
/// 1. Stale past views (`slot.view < own_view`) are evicted first;
/// 2. Offers without `> faults` honest-guaranteed corroboration are evicted before quorum-backed ones;
/// 3. Offers with fewer unblocked announcers are evicted first;
/// 4. Offers further ahead of `own_view` (`u64::MAX` spam) are evicted before near/current views;
/// 5. Lower- finality kinds (`Notarize` before `Finalize`) are evicted first on an exact tie.
fn offer_eviction_rank(
    own_view: u64,
    faults: usize,
    slot: SlotKey,
    unblocked_announcers: usize,
) -> (bool, bool, Reverse<usize>, u64, Reverse<CertKind>) {
    (
        slot.view < own_view,
        unblocked_announcers <= faults,
        Reverse(unblocked_announcers),
        slot.view.saturating_sub(own_view),
        Reverse(slot.kind),
    )
}

struct DeferredAsk {
    due_at: SystemTime,
    list_digest: [u8; 32],
    salt: [u8; 16],
    signer_count: u16,
    have_bitmap: Vec<u8>,
    have_tags: Vec<[u8; 8]>,
}

struct PeerRelayState {
    pk: MlDsa65PublicKey,
    credit_bytes: usize,
    retry_interval: Duration,
    heard_cooldown_until: Option<SystemTime>,
    stall_rescue_until: Option<SystemTime>,
    deferred_asks: VecDeque<DeferredAsk>,
}

enum LocalReconstruct {
    Pending,
    Valid(Vec<[u8; SIG_BYTES]>, IoBuf),
    InvalidListDigest,
}

struct RelayCore<ST> {
    epoch: u64,
    scheme: MlDsa65SimplexScheme,
    strategy: ST,
    participants: Set<MlDsa65PublicKey>,
    own_idx: Option<usize>,
    quorum: usize,
    faults: usize,
    max_credit_bytes: usize,
    replenish_credit_bytes: usize,
    own_view: u64,
    rng: ChaCha20Rng,
    blocked: Arc<Mutex<BTreeSet<MlDsa65PublicKey>>>,
    peers: Vec<PeerRelayState>,
    peer_index_by_pk: BTreeMap<MlDsa65PublicKey, usize>,
    /// Per-validator ring buffer of recent verified/sender-authenticated vote signatures.
    voter_cache: Vec<VecDeque<CachedVoteSig>>,
    /// Early peer votes (`own_view + 1 < view <= own_view + 1 + EARLY_VOTE_VIEWS_AHEAD`) keyed by
    /// `view -> (voter_idx, kind) -> (sender_pk, raw_vote_bytes)`.
    early_votes: BTreeMap<u64, BTreeMap<(usize, CertKind), (MlDsa65PublicKey, IoBuf)>>,
    /// Bounded queue of certificates we hold and can serve `Fill`s for.
    kept: VecDeque<HeldCert>,
    /// Highest covered `CertKind` per `(epoch, view)` (`Finalize`/`Nullify` supersede `Notarize`).
    covered_slots: BTreeMap<(u64, u64), BTreeSet<CertKind>>,
    /// Active pull targets keyed by `(SlotKey, list_digest)`.
    wanted: BTreeMap<(SlotKey, [u8; 32]), WantedOffer>,
    /// Anti-starvation round-robin cursor across peers.
    turn_cursor: usize,
}

impl<ST: Strategy> RelayCore<ST> {
    fn new(
        scheme: &MlDsa65SimplexScheme,
        strategy: ST,
        epoch: u64,
        rng: ChaCha20Rng,
        blocked: Arc<Mutex<BTreeSet<MlDsa65PublicKey>>>,
    ) -> Self {
        let participants = scheme.participants().clone();
        let n = participants.len();
        let faults = n.saturating_sub(1) / 3;
        let quorum = n.saturating_sub(faults);
        let own_pk = scheme.signing_key().map(|sk| sk.public_key());
        let own_idx = own_pk
            .as_ref()
            .and_then(|pk| participants.iter().position(|p| p == pk));
        let cert_max_bytes = (quorum.max(1) * SIG_BYTES) + 256;
        let initial_credit = n.max(16).saturating_mul(cert_max_bytes);
        let max_credit_bytes = (2 * n.max(16)).saturating_mul(cert_max_bytes);
        let replenish_credit_bytes = 2 * cert_max_bytes;

        let mut peers = Vec::with_capacity(n);
        let mut peer_index_by_pk = BTreeMap::new();
        for (idx, pk) in participants.iter().enumerate() {
            peer_index_by_pk.insert(pk.clone(), idx);
            peers.push(PeerRelayState {
                pk: pk.clone(),
                credit_bytes: initial_credit,
                retry_interval: ASK_RETRY_DURATION,
                heard_cooldown_until: None,
                stall_rescue_until: None,
                deferred_asks: VecDeque::new(),
            });
        }
        Self {
            epoch,
            scheme: scheme.clone(),
            strategy,
            participants,
            own_idx,
            quorum,
            faults,
            max_credit_bytes,
            replenish_credit_bytes,
            own_view: 0,
            rng,
            blocked,
            peers,
            peer_index_by_pk,
            voter_cache: (0..n)
                .map(|_| VecDeque::with_capacity(VOTES_KEPT_PER_VALIDATOR))
                .collect(),
            early_votes: BTreeMap::new(),
            kept: VecDeque::new(),
            covered_slots: BTreeMap::new(),
            wanted: BTreeMap::new(),
            turn_cursor: 0,
        }
    }

    fn is_blocked(&self, pk: &MlDsa65PublicKey) -> bool {
        self.blocked
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(pk)
    }

    fn unblocked_announcer_count(&self, announcers: &[usize]) -> usize {
        let guard = self.blocked.lock().unwrap_or_else(|p| p.into_inner());
        announcers
            .iter()
            .filter(|&&idx| !guard.contains(&self.peers[idx].pk))
            .count()
    }

    /// Updates a peer's pull retry interval from a verified `Ask -> Fill` round-trip sample (`1.5x`
    /// RTT fast-rise / integer-EWMA decay, clamped to `[120 ms, 1_000 ms]`).
    fn observe_verified_fill_rtt(&mut self, peer_idx: usize, rtt: Duration) {
        let min_ms = ASK_RETRY_DURATION.as_millis() as u64;
        let max_ms = ASK_MAX_RETRY_DURATION.as_millis() as u64;
        let sample_ms = (rtt.as_millis() as u64).min(max_ms * 2);
        let target_ms = (sample_ms.saturating_mul(3) / 2).clamp(min_ms, max_ms);
        let prev_ms = self.peers[peer_idx].retry_interval.as_millis() as u64;
        let next_ms = if target_ms >= prev_ms {
            target_ms
        } else {
            ((prev_ms * 3 + target_ms) / 4).clamp(min_ms, max_ms)
        };
        self.peers[peer_idx].retry_interval = Duration::from_millis(next_ms);
    }

    /// Wakes any parked sibling offers in `(epoch, view)` once their grace window has elapsed so
    /// single-flight failover happens immediately after a refusal, block, or forged offer drop.
    fn wake_parked_view_offers(&mut self, epoch: u64, view: u64, except: Option<(SlotKey, [u8; 32])>, now: SystemTime) {
        for (&k, other) in &mut self.wanted {
            if k.0.epoch == epoch && k.0.view == view && Some(k) != except {
                let grace_end = (other.first_seen + ASK_GRACE_DURATION).max(now);
                if other.next_action_at > grace_end {
                    other.next_action_at = grace_end;
                }
            }
        }
    }

    fn slot_is_covered_map(
        covered_slots: &BTreeMap<(u64, u64), BTreeSet<CertKind>>,
        slot: SlotKey,
    ) -> bool {
        let Some(kinds) = covered_slots.get(&(slot.epoch, slot.view)) else {
            return false;
        };
        if kinds.contains(&slot.kind) {
            return true;
        }
        // Once a view is finalized or nullified, pulling its notarization is redundant unless
        // resolver explicitly asks on CH_CONSENSUS_RESOLVER.
        slot.kind == CertKind::Notarize
            && (kinds.contains(&CertKind::Finalize) || kinds.contains(&CertKind::Nullify))
    }

    fn slot_is_covered(&self, slot: SlotKey) -> bool {
        Self::slot_is_covered_map(&self.covered_slots, slot)
    }

    fn mark_slot_covered(&mut self, slot: SlotKey) {
        self.covered_slots
            .entry((slot.epoch, slot.view))
            .or_default()
            .insert(slot.kind);
        while self.covered_slots.len() > 256 {
            let oldest = *self.covered_slots.keys().next().expect("non-empty");
            self.covered_slots.remove(&oldest);
        }
        let covered = &self.covered_slots;
        self.wanted
            .retain(|(s, _), _| !Self::slot_is_covered_map(covered, *s));
    }

    fn cache_vote_sig(&mut self, voter_idx: usize, subject_bytes: Vec<u8>, sig: Box<[u8; SIG_BYTES]>) {
        if voter_idx >= self.voter_cache.len() {
            return;
        }
        let q = &mut self.voter_cache[voter_idx];
        if let Some(existing) = q.iter_mut().find(|e| e.subject_bytes == subject_bytes) {
            existing.sig = sig;
            return;
        }
        if q.len() >= VOTES_KEPT_PER_VALIDATOR {
            q.pop_front();
        }
        q.push_back(CachedVoteSig { subject_bytes, sig });
    }

    fn lookup_cached_sig(&self, voter_idx: usize, subject_bytes: &[u8]) -> Option<&[u8; SIG_BYTES]> {
        self.voter_cache
            .get(voter_idx)?
            .iter()
            .find(|e| e.subject_bytes == subject_bytes)
            .map(|e| e.sig.as_ref())
    }

    fn advance_own_view(&mut self, view: u64) -> Vec<P2pMessage<MlDsa65PublicKey>> {
        if view <= self.own_view {
            return Vec::new();
        }
        self.own_view = view;
        let mut replay = Vec::new();
        let cutoff_low = self.own_view;
        let cutoff_high = self.own_view.saturating_add(1);
        let stale_views: Vec<u64> = self
            .early_votes
            .keys()
            .copied()
            .filter(|v| *v < cutoff_low)
            .collect();
        for v in stale_views {
            self.early_votes.remove(&v);
        }
        for v in cutoff_low..=cutoff_high {
            if let Some(by_voter) = self.early_votes.remove(&v) {
                for (_, msg) in by_voter {
                    replay.push(msg);
                }
            }
        }
        replay
    }

    fn store_held_cert(&mut self, now: SystemTime, parsed: ParsedCertificate, raw_bytes: IoBuf, initial_announcer: Option<usize>) {
        self.mark_slot_covered(parsed.slot);
        for (&voter_idx, sig) in parsed.signer_indices.iter().zip(parsed.signatures.iter()) {
            self.cache_vote_sig(voter_idx, parsed.subject_bytes.clone(), Box::new(*sig));
        }
        if let Some(existing) = self.kept.iter_mut().find(|c| c.list_digest == parsed.list_digest) {
            if let Some(idx) = initial_announcer {
                existing.announcers.insert(idx);
            }
            return;
        }
        // Replenish every peer's pull credit by 2 certificate-equivalents on each newly certified view/kind.
        for peer in &mut self.peers {
            peer.credit_bytes = peer
                .credit_bytes
                .saturating_add(self.replenish_credit_bytes)
                .min(self.max_credit_bytes);
        }
        let mut announcers = BTreeSet::new();
        if let Some(own) = self.own_idx {
            announcers.insert(own);
        }
        if let Some(idx) = initial_announcer {
            announcers.insert(idx);
        }
        self.kept.push_back(HeldCert {
            signer_indices: parsed.signer_indices,
            signatures: parsed.signatures,
            raw_bytes,
            list_digest: parsed.list_digest,
            first_announced: now,
            announcers,
        });
        while self.kept.len() > KEEP_MOST_CERTS {
            self.kept.pop_front();
        }
        while self.kept.len() > KEEP_LEAST_CERTS {
            let expire = self
                .kept
                .front()
                .and_then(|front| now.duration_since(front.first_announced).ok())
                .is_some_and(|age| age >= KEEP_CERT_DURATION);
            if expire {
                self.kept.pop_front();
            } else {
                break;
            }
        }
    }

    fn try_reconstruct_from_local_votes(&mut self, offer: &WantedOffer) -> LocalReconstruct {
        let mut sigs = Vec::with_capacity(offer.signer_indices.len());
        for &voter_idx in &offer.signer_indices {
            let Some(sig) = self.lookup_cached_sig(voter_idx, &offer.subject_bytes) else {
                return LocalReconstruct::Pending;
            };
            sigs.push(*sig);
        }
        let actual = compute_cert_list_digest(&offer.subject_bytes, &offer.signers_bytes, &sigs);
        if actual != offer.list_digest {
            return LocalReconstruct::Pending;
        }
        if !verify_certificate_parts(
            &self.scheme,
            &mut self.rng,
            &offer.decoded_subject,
            &offer.signers,
            &sigs,
            &self.strategy,
        ) {
            return LocalReconstruct::InvalidListDigest;
        }
        let raw = encode_assembled_certificate(&offer.decoded_subject, offer.signers.clone(), &sigs);
        LocalReconstruct::Valid(sigs, raw)
    }

    /// Builds an `Ask` naming the signatures we hold: those that earlier asks for the same offer
    /// named, and what has been cached since for the remaining positions.
    fn build_ask_for_key(&mut self, key: &(SlotKey, [u8; 32])) -> RelayControlFrame {
        let mut salt = [0u8; 16];
        self.rng.fill_bytes(&mut salt);
        let offer = self.wanted.get(key).expect("checked");
        let signer_count = offer.signer_indices.len();
        let newly_held: Vec<_> = offer
            .signer_indices
            .iter()
            .enumerate()
            .filter(|(pos, _)| !offer.claimed.contains_key(pos))
            .filter_map(|(pos, &voter_idx)| {
                let sig = self.lookup_cached_sig(voter_idx, &offer.subject_bytes)?;
                Some((pos, Box::new(*sig)))
            })
            .collect();
        let offer = self.wanted.get_mut(key).expect("checked");
        offer.claimed.extend(newly_held);
        let mut have_bitmap = vec![0u8; signer_count.div_ceil(8)];
        let mut have_tags = Vec::with_capacity(offer.claimed.len());
        for (&pos, sig) in &offer.claimed {
            have_bitmap[pos / 8] |= 1u8 << (pos % 8);
            have_tags.push(salted_part_tag(&salt, sig));
        }
        RelayControlFrame::Ask {
            list_digest: offer.list_digest,
            salt,
            signer_count: signer_count as u16,
            have_bitmap,
            have_tags,
        }
    }

    fn evaluate_deferred_ask(
        &mut self,
        now: SystemTime,
        peer_idx: usize,
        ask: DeferredAsk,
    ) -> RelayControlFrame {
        let Some(held_pos) = self
            .kept
            .iter()
            .position(|c| c.list_digest == ask.list_digest)
        else {
            return RelayControlFrame::Refuse {
                list_digest: ask.list_digest,
            };
        };
        let signer_count = self.kept[held_pos].signer_indices.len();
        if ask.signer_count as usize != signer_count
            || ask.have_bitmap.len() != signer_count.div_ceil(8)
        {
            return RelayControlFrame::Refuse {
                list_digest: ask.list_digest,
            };
        }
        let mut tag_iter = ask.have_tags.iter();
        let mut entries = Vec::new();
        for pos in 0..signer_count {
            let has_bit = (ask.have_bitmap[pos / 8] >> (pos % 8)) & 1 == 1;
            let held_sig = &self.kept[held_pos].signatures[pos];
            if has_bit {
                let Some(peer_tag) = tag_iter.next() else {
                    return RelayControlFrame::Refuse {
                        list_digest: ask.list_digest,
                    };
                };
                if &salted_part_tag(&ask.salt, held_sig) != peer_tag {
                    entries.push((pos as u16, Box::new(*held_sig)));
                }
            } else {
                entries.push((pos as u16, Box::new(*held_sig)));
            }
        }
        let missing_bytes = entries.len().saturating_mul(SIG_BYTES);
        // Count known announcers excluding the requester `peer_idx`.
        let active_holders = self.kept[held_pos]
            .announcers
            .iter()
            .filter(|&&idx| idx != peer_idx)
            .count()
            .max(1);
        let price_factor = active_holders.saturating_sub(self.faults);
        let cost = missing_bytes.saturating_mul(price_factor);

        let allow = if cost == 0 || self.peers[peer_idx].credit_bytes >= cost {
            self.peers[peer_idx].credit_bytes =
                self.peers[peer_idx].credit_bytes.saturating_sub(cost);
            true
        } else {
            // Probabilistic anti-stall rescue (`2 / price_factor`, rate-limited to 1/s per peer).
            let can_rescue = self.peers[peer_idx]
                .stall_rescue_until
                .is_none_or(|until| now >= until);
            if can_rescue && (self.rng.next_u32() as usize) % price_factor.max(2) < 2 {
                self.peers[peer_idx].stall_rescue_until = Some(now + LIVENESS_HEARD_COOLDOWN);
                true
            } else {
                false
            }
        };
        if allow {
            RelayControlFrame::Fill {
                list_digest: ask.list_digest,
                entries,
            }
        } else {
            RelayControlFrame::Refuse {
                list_digest: ask.list_digest,
            }
        }
    }
}

/// Attempts 0-pull local reconstruction for `offer`:
/// - `Valid`: stores the verified certificate in `kept`, updates `heard_cooldown_until` when
///   `mark_announcer_heard` is set, broadcasts `Announce`, delivers the certificate to Simplex, and
///   returns `true`.
/// - `InvalidListDigest`: blocks every peer that announced the invalid `list_digest` and returns `true`.
/// - `Pending`: parks `(key, offer)` back into `core.wanted` and returns `false`.
#[allow(clippy::too_many_arguments)]
async fn finish_or_park_local_offer<ST, B, SC>(
    core: &mut RelayCore<ST>,
    now: SystemTime,
    key: (SlotKey, [u8; 32]),
    offer: WantedOffer,
    mark_announcer_heard: bool,
    actor_blocker: &mut RelayBlocker<B>,
    certs_net_tx: &mut SC,
    certs_out: &mut mpsc::Sender<P2pMessage<MlDsa65PublicKey>>,
) -> bool
where
    ST: Strategy,
    B: Blocker<Name = MlDsa65PublicKey>,
    SC: P2pSender<Name = MlDsa65PublicKey>,
{
    match core.try_reconstruct_from_local_votes(&offer) {
        LocalReconstruct::Valid(sigs, raw_cert) => {
            let announcer_pk = offer.first_announcer.clone();
            let announcer_idx = core.peer_index_by_pk.get(&announcer_pk).copied();
            let parsed_cert = ParsedCertificate {
                slot: offer.slot,
                decoded_subject: offer.decoded_subject,
                signers: offer.signers,
                subject_bytes: offer.subject_bytes,
                signers_bytes: offer.signers_bytes,
                signer_indices: offer.signer_indices,
                signatures: sigs,
                list_digest: offer.list_digest,
            };
            let announce_frame = RelayControlFrame::Announce {
                subject_bytes: parsed_cert.subject_bytes.clone(),
                signers_bytes: parsed_cert.signers_bytes.clone(),
                list_digest: parsed_cert.list_digest,
            };
            core.store_held_cert(now, parsed_cert, raw_cert.clone(), announcer_idx);
            if mark_announcer_heard {
                if let Some(idx) = announcer_idx {
                    core.peers[idx].heard_cooldown_until = Some(now + LIVENESS_HEARD_COOLDOWN);
                }
            }
            let _ = certs_net_tx.send(
                Recipients::All,
                IoBuf::from(announce_frame.encode_frame()),
                true,
            );
            let _ = certs_out.send((announcer_pk, raw_cert)).await;
            true
        }
        LocalReconstruct::InvalidListDigest => {
            for idx in offer.announcers {
                if let Some(peer) = core.peers.get(idx) {
                    let _ = actor_blocker.block(peer.pk.clone());
                }
            }
            true
        }
        LocalReconstruct::Pending => {
            core.wanted.insert(key, offer);
            false
        }
    }
}

/// Spawns the pull-based [`AnnouncedCertificateRelay`] actor between `simplex::Engine` and the
/// underlying `CH_CONSENSUS_VOTES` / `CH_CONSENSUS_CERTS` P2P channels.
#[allow(clippy::type_complexity)]
pub(super) fn start_announced_certificate_relay<E, ST, B, SV, RV, SC, RC>(
    context: &mut E,
    scheme: &MlDsa65SimplexScheme,
    strategy: ST,
    epoch: u64,
    votes: (SV, RV),
    certs: (SC, RC),
    blocker: B,
) -> (
    (RelayVoteSender<SV>, RelayReceiver),
    (RelayCertSender, RelayReceiver),
    RelayBlocker<B>,
)
where
    E: Clock + CryptoRng + Spawner,
    ST: Strategy,
    B: Blocker<Name = MlDsa65PublicKey>,
    SV: P2pSender<Name = MlDsa65PublicKey>,
    RV: P2pReceiver<Name = MlDsa65PublicKey>,
    SC: P2pSender<Name = MlDsa65PublicKey>,
    RC: P2pReceiver<Name = MlDsa65PublicKey>,
{
    let (votes_net_tx, mut votes_net_rx) = votes;
    let (mut certs_net_tx, mut certs_net_rx) = certs;

    let vote_cap = NonZeroUsize::new(votes_net_rx.capacity().get().max(512)).unwrap();
    let cert_cap = NonZeroUsize::new(certs_net_rx.capacity().get().max(256)).unwrap();

    let (own_vote_tap_tx, mut own_vote_tap_rx) = mpsc::unbounded::<IoBuf>();
    let (own_cert_out_tx, mut own_cert_out_rx) =
        mpsc::unbounded::<(Recipients<MlDsa65PublicKey>, IoBuf, bool)>();
    let (votes_to_engine_tx, votes_to_engine_rx) = mpsc::channel(vote_cap.get());
    let (certs_to_engine_tx, certs_to_engine_rx) = mpsc::channel(cert_cap.get());

    let blocked_set = Arc::new(Mutex::new(BTreeSet::new()));
    let (block_notify_tx, mut block_notify_rx) = mpsc::unbounded::<MlDsa65PublicKey>();
    let mut actor_blocker = RelayBlocker::new(
        blocker,
        Arc::clone(&blocked_set),
        block_notify_tx,
    );
    let engine_blocker = actor_blocker.clone();
    let mut p2p_blocked_rx = actor_blocker.blocked();

    let own_pk = scheme.signing_key().map(|sk| sk.public_key());
    let peers: Vec<MlDsa65PublicKey> = scheme
        .participants()
        .iter()
        .filter(|pk| Some(*pk) != own_pk.as_ref())
        .cloned()
        .collect();

    let rng = ChaCha20Rng::from_rng(context);
    let mut core = RelayCore::new(scheme, strategy, epoch, rng, blocked_set);

    enum RelayEvent<Blk, VE, CE> {
        BlockNotify(Option<MlDsa65PublicKey>),
        P2pBlocked(Option<Blk>),
        OwnVote(Option<IoBuf>),
        OutboundCert(Option<(Recipients<MlDsa65PublicKey>, IoBuf, bool)>),
        NetVote(Result<P2pMessage<MlDsa65PublicKey>, VE>),
        NetCert(Result<P2pMessage<MlDsa65PublicKey>, CE>),
        Tick,
    }

    context.child("cert_relay").spawn(move |ctx| async move {
        let mut votes_out = votes_to_engine_tx;
        let mut certs_out = certs_to_engine_tx;
        let mut p2p_blocked = BTreeSet::new();
        // Deterministic round-robin tie-break between inbound votes and certificates: avoids
        // `futures::select!`'s OS-seeded RNG (which breaks single-seed `deterministic::Runner`
        // `Auditor::state()` reproducibility) while preventing either network channel from
        // starving the other under simultaneous traffic.
        let mut prefer_cert_first = false;

        loop {
            let mut tick = std::pin::pin!(ctx.sleep(RELAY_TICK_INTERVAL).fuse());
            let mut net_vote_fut = std::pin::pin!(votes_net_rx.recv().fuse());
            let mut net_cert_fut = std::pin::pin!(certs_net_rx.recv().fuse());
            let event = if prefer_cert_first {
                futures::select_biased! {
                    blocked_peer = block_notify_rx.next() => RelayEvent::BlockNotify(blocked_peer),
                    blocked_now = p2p_blocked_rx.next() => RelayEvent::P2pBlocked(blocked_now),
                    tapped = own_vote_tap_rx.next() => RelayEvent::OwnVote(tapped),
                    outbound_cert = own_cert_out_rx.next() => RelayEvent::OutboundCert(outbound_cert),
                    net_cert = net_cert_fut => RelayEvent::NetCert(net_cert),
                    net_vote = net_vote_fut => RelayEvent::NetVote(net_vote),
                    _ = tick => RelayEvent::Tick,
                }
            } else {
                futures::select_biased! {
                    blocked_peer = block_notify_rx.next() => RelayEvent::BlockNotify(blocked_peer),
                    blocked_now = p2p_blocked_rx.next() => RelayEvent::P2pBlocked(blocked_now),
                    tapped = own_vote_tap_rx.next() => RelayEvent::OwnVote(tapped),
                    outbound_cert = own_cert_out_rx.next() => RelayEvent::OutboundCert(outbound_cert),
                    net_vote = net_vote_fut => RelayEvent::NetVote(net_vote),
                    net_cert = net_cert_fut => RelayEvent::NetCert(net_cert),
                    _ = tick => RelayEvent::Tick,
                }
            };
            prefer_cert_first = !prefer_cert_first;

            match event {
                RelayEvent::BlockNotify(blocked_peer) => {
                    let Some(peer_pk) = blocked_peer else { break; };
                    if let Some(&peer_idx) = core.peer_index_by_pk.get(&peer_pk) {
                        core.peers[peer_idx].deferred_asks.clear();
                        let now = ctx.current();
                        let mut affected_views = BTreeSet::new();
                        // Offers that nobody else announced go with the blocked peer.
                        core.wanted.retain(|k, offer| {
                            offer.announcers.retain(|&idx| idx != peer_idx);
                            if offer.in_flight.remove(&peer_idx).is_some() {
                                offer.next_action_at = now;
                                affected_views.insert((k.0.epoch, k.0.view));
                            }
                            if offer.announcers.is_empty() {
                                affected_views.insert((k.0.epoch, k.0.view));
                                false
                            } else {
                                true
                            }
                        });
                        for (ep, vw) in affected_views {
                            core.wake_parked_view_offers(ep, vw, None, now);
                        }
                    }
                }
                RelayEvent::P2pBlocked(blocked_now) => {
                    // P2P lifts a block after its `block_duration`: listen to the peer again. One
                    // that P2P has not reported as blocked yet stays blocked, while peers newly
                    // blocked by other P2P channels are mirrored here immediately.
                    if let Some(blocked_now) = blocked_now {
                        let blocked_now: BTreeSet<_> = blocked_now.iter().cloned().collect();
                        let newly_blocked: Vec<_> =
                            blocked_now.difference(&p2p_blocked).cloned().collect();
                        {
                            let mut guard =
                                core.blocked.lock().unwrap_or_else(|p| p.into_inner());
                            guard.retain(|pk| blocked_now.contains(pk) || !p2p_blocked.contains(pk));
                            guard.extend(blocked_now.iter().cloned());
                        }
                        let now = ctx.current();
                        let mut affected_views = BTreeSet::new();
                        for peer_pk in newly_blocked {
                            if let Some(&peer_idx) = core.peer_index_by_pk.get(&peer_pk) {
                                core.peers[peer_idx].deferred_asks.clear();
                                core.wanted.retain(|k, offer| {
                                    offer.announcers.retain(|&idx| idx != peer_idx);
                                    if offer.in_flight.remove(&peer_idx).is_some() {
                                        offer.next_action_at = now;
                                        affected_views.insert((k.0.epoch, k.0.view));
                                    }
                                    if offer.announcers.is_empty() {
                                        affected_views.insert((k.0.epoch, k.0.view));
                                        false
                                    } else {
                                        true
                                    }
                                });
                            }
                        }
                        for (ep, vw) in affected_views {
                            core.wake_parked_view_offers(ep, vw, None, now);
                        }
                        p2p_blocked = blocked_now;
                    }
                }
                RelayEvent::OwnVote(tapped) => {
                    let Some(raw_vote) = tapped else { break; };
                    if let Some(parsed) = parse_vote(raw_vote.as_ref(), core.participants.len()) {
                        if parsed.slot.epoch == core.epoch {
                            if Some(parsed.signer_idx) == core.own_idx {
                                core.cache_vote_sig(parsed.signer_idx, parsed.subject_bytes, parsed.sig);
                            }
                            for msg in core.advance_own_view(parsed.slot.view) {
                                let _ = votes_out.send(msg).await;
                            }
                        }
                    }
                }
                RelayEvent::OutboundCert(outbound_cert) => {
                    let Some((recipients, raw_cert, priority)) = outbound_cert else { break; };
                    match recipients {
                        Recipients::One(_) | Recipients::Some(_) => {
                            let _ = certs_net_tx.send(recipients, raw_cert, priority);
                        }
                        Recipients::All | Recipients::AllBut(_) => {
                            let now = ctx.current();
                            if let Some(parsed) = parse_certificate(raw_cert.as_ref(), core.participants.len(), core.quorum) {
                                let frame = RelayControlFrame::Announce {
                                    subject_bytes: parsed.subject_bytes.clone(),
                                    signers_bytes: parsed.signers_bytes.clone(),
                                    list_digest: parsed.list_digest,
                                };
                                for msg in core.advance_own_view(parsed.slot.view) {
                                    let _ = votes_out.send(msg).await;
                                }
                                core.store_held_cert(now, parsed, raw_cert, None);
                                let _ = certs_net_tx.send(
                                    recipients,
                                    IoBuf::from(frame.encode_frame()),
                                    priority,
                                );
                            } else {
                                let _ = certs_net_tx.send(recipients, raw_cert, priority);
                            }
                        }
                    }
                }
                RelayEvent::NetVote(net_vote) => {
                    let Ok((sender, raw_vote)) = net_vote else { break; };
                    'handle_vote: {
                        if core.is_blocked(&sender) {
                            break 'handle_vote;
                        }
                        if let Some(parsed) = parse_vote(raw_vote.as_ref(), core.participants.len()) {
                            // Only cache or buffer votes when `sender` matches the vote's `signer` index.
                            if parsed.slot.epoch == core.epoch
                                && core.participants.get(parsed.signer_idx) == Some(&sender)
                            {
                                core.cache_vote_sig(
                                    parsed.signer_idx,
                                    parsed.subject_bytes,
                                    parsed.sig,
                                );
                                if parsed.slot.view > core.own_view.saturating_add(1)
                                    && parsed.slot.view
                                        <= core
                                            .own_view
                                            .saturating_add(1 + EARLY_VOTE_VIEWS_AHEAD)
                                {
                                    core.early_votes
                                        .entry(parsed.slot.view)
                                        .or_default()
                                        .insert(
                                            (parsed.signer_idx, parsed.slot.kind),
                                            (sender.clone(), raw_vote.clone()),
                                        );
                                }
                                // Check if this newly arrived vote completes any wanted certificate!
                                let now = ctx.current();
                                let slot_keys: Vec<(SlotKey, [u8; 32])> = core
                                    .wanted
                                    .keys()
                                    .filter(|(s, _)| *s == parsed.slot)
                                    .copied()
                                    .collect();
                                for key in slot_keys {
                                    let Some(offer) = core.wanted.remove(&key) else {
                                        continue;
                                    };
                                    let _ = finish_or_park_local_offer(
                                        &mut core,
                                        now,
                                        key,
                                        offer,
                                        false,
                                        &mut actor_blocker,
                                        &mut certs_net_tx,
                                        &mut certs_out,
                                    )
                                    .await;
                                }
                            }
                        }
                        let _ = votes_out.send((sender, raw_vote)).await;
                    }
                }
                RelayEvent::NetCert(net_cert) => {
                    let Ok((sender, raw_msg)) = net_cert else { break; };
                    'handle_cert: {
                        if core.is_blocked(&sender) {
                            break 'handle_cert;
                        }
                        let Some(&sender_idx) = core.peer_index_by_pk.get(&sender) else {
                            // Unknown peer on validator consensus channel.
                            let _ = actor_blocker.block(sender);
                            break 'handle_cert;
                        };
                        let bytes = raw_msg.as_ref();
                        let Some(&first_tag) = bytes.first() else {
                            let _ = actor_blocker.block(sender);
                            break 'handle_cert;
                        };
                        if first_tag < TAG_CERT_ANNOUNCE {
                            // Direct raw SimplexCertificate (tags 0, 1, 2): verify before caching
                            // so a forged certificate can never poison `covered_slots`, `kept`,
                            // or `voter_cache` (invalid certs still reach batcher to block sender).
                            // One for a covered slot is of no use here, so it is only passed on.
                            let now = ctx.current();
                            if let Some(parsed) =
                                parse_certificate(bytes, core.participants.len(), core.quorum)
                            {
                                if parsed.slot.epoch == core.epoch
                                    && !core.slot_is_covered(parsed.slot)
                                    && verify_certificate_parts(
                                        &core.scheme,
                                        &mut core.rng,
                                        &parsed.decoded_subject,
                                        &parsed.signers,
                                        &parsed.signatures,
                                        &core.strategy,
                                    )
                                {
                                    core.store_held_cert(
                                        now,
                                        parsed,
                                        raw_msg.clone(),
                                        Some(sender_idx),
                                    );
                                }
                            }
                            let _ = certs_out.send((sender, raw_msg)).await;
                            break 'handle_cert;
                        }

                        let Ok(frame) =
                            RelayControlFrame::decode_frame(bytes, core.participants.len())
                        else {
                            let _ = actor_blocker.block(sender);
                            break 'handle_cert;
                        };
                        let now = ctx.current();
                        match frame {
                            RelayControlFrame::Announce {
                                subject_bytes,
                                signers_bytes,
                                list_digest,
                            } => {
                                let (Some(parsed_subj), Some((signers, signer_indices))) = (
                                    parse_subject_bytes(&subject_bytes),
                                    parse_signers_bytes(
                                        &signers_bytes,
                                        core.participants.len(),
                                        core.quorum,
                                    ),
                                ) else {
                                    let _ = actor_blocker.block(sender);
                                    break 'handle_cert;
                                };
                                if parsed_subj.slot.epoch != core.epoch {
                                    break 'handle_cert;
                                }
                                let mut matched_raw = None;
                                if let Some(held) =
                                    core.kept.iter_mut().find(|c| c.list_digest == list_digest)
                                {
                                    held.announcers.insert(sender_idx);
                                    matched_raw = Some(held.raw_bytes.clone());
                                }
                                if core.slot_is_covered(parsed_subj.slot) {
                                    // Preserve `SkipPolicy::Enabled` liveness tracking for active
                                    // announcers using an already-verified held certificate.
                                    let due = core.peers[sender_idx]
                                        .heard_cooldown_until
                                        .is_none_or(|until| now >= until);
                                    if due {
                                        let ping_cert = matched_raw
                                            .or_else(|| core.kept.back().map(|c| c.raw_bytes.clone()));
                                        if let Some(raw_bytes) = ping_cert {
                                            core.peers[sender_idx].heard_cooldown_until =
                                                Some(now + LIVENESS_HEARD_COOLDOWN);
                                            let _ = certs_out.send((sender, raw_bytes)).await;
                                        }
                                    }
                                    break 'handle_cert;
                                }
                                let key = (parsed_subj.slot, list_digest);
                                if core.wanted.contains_key(&key) {
                                    if let Some(existing) = core.wanted.get_mut(&key) {
                                        if !existing.announcers.contains(&sender_idx) {
                                            existing.announcers.push(sender_idx);
                                        }
                                    }
                                    // If corroboration just crossed `> faults`, wake the offer as
                                    // soon as its grace window ends so it can preempt uncorroborated asks.
                                    let quorum_corroborated =
                                        core.unblocked_announcer_count(&core.wanted[&key].announcers)
                                            > core.faults;
                                    if quorum_corroborated {
                                        if let Some(existing) = core.wanted.get_mut(&key) {
                                            let grace_end =
                                                (existing.first_seen + ASK_GRACE_DURATION).max(now);
                                            if existing.open_asks() == 0
                                                && existing.next_action_at > grace_end
                                            {
                                                existing.next_action_at = grace_end;
                                            }
                                        }
                                    }
                                    break 'handle_cert;
                                }
                                // One offer per slot is enough from the same peer. Only uncorroborated
                                // solo offers (`announcers == [sender_idx]`) count against `sender`'s
                                // `MAX_OFFERS_PER_PEER` cap so a peer that raced `first_announcer` on
                                // an honest multi-peer offer can never evict it by spamming future views.
                                let mut same_slot_count = 0;
                                let mut solo_from_sender = Vec::new();
                                for (k, offer) in &core.wanted {
                                    if k.0 == parsed_subj.slot {
                                        same_slot_count += 1;
                                        if offer.announcers.contains(&sender_idx) {
                                            break 'handle_cert;
                                        }
                                    }
                                    if offer.announcers.as_slice() == [sender_idx] {
                                        solo_from_sender.push(*k);
                                    }
                                }
                                if same_slot_count >= MAX_OFFERS_PER_SLOT {
                                    break 'handle_cert;
                                }
                                if solo_from_sender.len() >= MAX_OFFERS_PER_PEER {
                                    let incoming_rank =
                                        offer_eviction_rank(core.own_view, core.faults, parsed_subj.slot, 1);
                                    let worst_solo = *solo_from_sender
                                        .iter()
                                        .max_by_key(|k| {
                                            offer_eviction_rank(core.own_view, core.faults, k.0, 1)
                                        })
                                        .expect("non-empty");
                                    let worst_solo_rank =
                                        offer_eviction_rank(core.own_view, core.faults, worst_solo.0, 1);
                                    if incoming_rank > worst_solo_rank {
                                        // Incoming solo offer is even further in the future (or staler)
                                        // than all 8 solo offers already tracked for this peer.
                                        break 'handle_cert;
                                    }
                                    core.wanted.remove(&worst_solo);
                                }
                                if core.wanted.len() >= MAX_WANTED_SLOTS {
                                    let incoming_rank =
                                        offer_eviction_rank(core.own_view, core.faults, parsed_subj.slot, 1);
                                    let worst_existing = core
                                        .wanted
                                        .iter()
                                        .map(|(k, o)| {
                                            (
                                                *k,
                                                offer_eviction_rank(
                                                    core.own_view,
                                                    core.faults,
                                                    k.0,
                                                    core.unblocked_announcer_count(&o.announcers),
                                                ),
                                            )
                                        })
                                        .max_by_key(|(_, rank)| *rank)
                                        .expect("non-empty");
                                    if incoming_rank >= worst_existing.1 {
                                        break 'handle_cert;
                                    }
                                    core.wanted.remove(&worst_existing.0);
                                }
                                let offer = WantedOffer {
                                    slot: parsed_subj.slot,
                                    decoded_subject: parsed_subj.decoded,
                                    subject_bytes,
                                    signers,
                                    signers_bytes,
                                    signer_indices,
                                    list_digest,
                                    first_seen: now,
                                    first_announcer: sender.clone(),
                                    announcers: vec![sender_idx],
                                    refused_by: BTreeSet::new(),
                                    claimed: BTreeMap::new(),
                                    in_flight: BTreeMap::new(),
                                    widen_width: 1,
                                    passes: 0,
                                    retry_duration: core.peers[sender_idx].retry_interval,
                                    next_action_at: now + ASK_GRACE_DURATION,
                                };
                                let _ = finish_or_park_local_offer(
                                    &mut core,
                                    now,
                                    key,
                                    offer,
                                    true,
                                    &mut actor_blocker,
                                    &mut certs_net_tx,
                                    &mut certs_out,
                                )
                                .await;
                            }
                            RelayControlFrame::Ask {
                                list_digest,
                                salt,
                                signer_count,
                                have_bitmap,
                                have_tags,
                            } => {
                                let Some(held) =
                                    core.kept.iter().find(|c| c.list_digest == list_digest)
                                else {
                                    let reply = RelayControlFrame::Refuse { list_digest };
                                    let _ = certs_net_tx.send(
                                        Recipients::One(sender),
                                        IoBuf::from(reply.encode_frame()),
                                        false,
                                    );
                                    break 'handle_cert;
                                };
                                let other_holders = held
                                    .announcers
                                    .iter()
                                    .filter(|&&idx| idx != sender_idx && Some(idx) != core.own_idx)
                                    .count();
                                let due_at = if other_holders == 0 {
                                    now
                                } else {
                                    held.first_announced + ANSWER_HOLD_DURATION
                                };
                                let deferred = DeferredAsk {
                                    due_at,
                                    list_digest,
                                    salt,
                                    signer_count,
                                    have_bitmap,
                                    have_tags,
                                };
                                if now >= due_at {
                                    let reply = core.evaluate_deferred_ask(now, sender_idx, deferred);
                                    let _ = certs_net_tx.send(
                                        Recipients::One(sender),
                                        IoBuf::from(reply.encode_frame()),
                                        false,
                                    );
                                } else {
                                    let q = &mut core.peers[sender_idx].deferred_asks;
                                    if q.len() >= MAX_DEFERRED_ASKS_PER_PEER {
                                        q.pop_front();
                                    }
                                    q.push_back(deferred);
                                }
                            }
                            RelayControlFrame::Fill {
                                list_digest,
                                entries,
                            } => {
                                let matching_key = core
                                    .wanted
                                    .keys()
                                    .find(|(_, d)| *d == list_digest)
                                    .copied();
                                let Some(key) = matching_key else {
                                    break 'handle_cert;
                                };
                                let offer = core.wanted.get_mut(&key).expect("checked");
                                let Some(answered_ask) = offer.in_flight.remove(&sender_idx) else {
                                    break 'handle_cert;
                                };
                                let offer = core.wanted.get(&key).expect("checked");
                                let signer_count = offer.signer_indices.len();
                                if entries.iter().any(|(pos, _)| (*pos as usize) >= signer_count) {
                                    let _ = actor_blocker.block(sender);
                                    if let Some(o) = core.wanted.get_mut(&key) {
                                        o.announcers.retain(|&idx| idx != sender_idx);
                                        if o.announcers.is_empty() {
                                            core.wanted.remove(&key);
                                        } else {
                                            o.next_action_at = now;
                                        }
                                    }
                                    core.wake_parked_view_offers(key.0.epoch, key.0.view, Some(key), now);
                                    break 'handle_cert;
                                }
                                let mut by_pos: BTreeMap<usize, [u8; SIG_BYTES]> = offer
                                    .claimed
                                    .iter()
                                    .map(|(&pos, sig)| (pos, **sig))
                                    .collect();
                                for (pos, sig) in entries {
                                    by_pos.insert(pos as usize, *sig);
                                }
                                // Fill any remaining positions that arrived via votes while Ask was in flight.
                                for (pos, &voter_idx) in offer.signer_indices.iter().enumerate() {
                                    if !by_pos.contains_key(&pos) {
                                        if let Some(sig) =
                                            core.lookup_cached_sig(voter_idx, &offer.subject_bytes)
                                        {
                                            by_pos.insert(pos, *sig);
                                        }
                                    }
                                }
                                if by_pos.len() != signer_count {
                                    // Incomplete fill: block dishonest responder and fail over immediately.
                                    let _ = actor_blocker.block(sender);
                                    if let Some(o) = core.wanted.get_mut(&key) {
                                        o.announcers.retain(|&idx| idx != sender_idx);
                                        if o.announcers.is_empty() {
                                            core.wanted.remove(&key);
                                        } else {
                                            o.next_action_at = now;
                                        }
                                    }
                                    core.wake_parked_view_offers(key.0.epoch, key.0.view, Some(key), now);
                                    break 'handle_cert;
                                }
                                let sigs: Vec<[u8; SIG_BYTES]> =
                                    (0..signer_count).map(|pos| by_pos[&pos]).collect();
                                let actual = compute_cert_list_digest(
                                    &offer.subject_bytes,
                                    &offer.signers_bytes,
                                    &sigs,
                                );
                                if actual != list_digest {
                                    // `sender` sent a Fill whose parts do not hash to the requested
                                    // `list_digest` despite matching salted tags for all omitted parts!
                                    let _ = actor_blocker.block(sender);
                                    if let Some(o) = core.wanted.get_mut(&key) {
                                        o.announcers.retain(|&idx| idx != sender_idx);
                                        if o.announcers.is_empty() {
                                            core.wanted.remove(&key);
                                        } else {
                                            o.next_action_at = now;
                                        }
                                    }
                                    core.wake_parked_view_offers(key.0.epoch, key.0.view, Some(key), now);
                                    break 'handle_cert;
                                }
                                let offer = core.wanted.remove(&key).expect("checked");
                                if !verify_certificate_parts(
                                    &core.scheme,
                                    &mut core.rng,
                                    &offer.decoded_subject,
                                    &offer.signers,
                                    &sigs,
                                    &core.strategy,
                                ) {
                                    // `list_digest` itself commits to invalid signatures: drop this
                                    // forged offer without covering the slot and block the supplier.
                                    let _ = actor_blocker.block(sender);
                                    core.wake_parked_view_offers(key.0.epoch, key.0.view, None, now);
                                    break 'handle_cert;
                                }
                                if let Ok(rtt) = now.duration_since(answered_ask.sent_at) {
                                    core.observe_verified_fill_rtt(sender_idx, rtt);
                                }
                                let raw_cert = encode_assembled_certificate(
                                    &offer.decoded_subject,
                                    offer.signers.clone(),
                                    &sigs,
                                );
                                let parsed_cert = ParsedCertificate {
                                    slot: offer.slot,
                                    decoded_subject: offer.decoded_subject,
                                    signers: offer.signers,
                                    subject_bytes: offer.subject_bytes,
                                    signers_bytes: offer.signers_bytes,
                                    signer_indices: offer.signer_indices,
                                    signatures: sigs,
                                    list_digest,
                                };
                                let announce_frame = RelayControlFrame::Announce {
                                    subject_bytes: parsed_cert.subject_bytes.clone(),
                                    signers_bytes: parsed_cert.signers_bytes.clone(),
                                    list_digest,
                                };
                                core.store_held_cert(
                                    now,
                                    parsed_cert,
                                    raw_cert.clone(),
                                    Some(sender_idx),
                                );
                                core.peers[sender_idx].heard_cooldown_until =
                                    Some(now + LIVENESS_HEARD_COOLDOWN);
                                let _ = certs_net_tx.send(
                                    Recipients::All,
                                    IoBuf::from(announce_frame.encode_frame()),
                                    true,
                                );
                                let _ = certs_out.send((sender, raw_cert)).await;
                            }
                            RelayControlFrame::Refuse { list_digest } => {
                                let matching_key = core
                                    .wanted
                                    .keys()
                                    .find(|(_, d)| *d == list_digest)
                                    .copied();
                                if let Some(key) = matching_key {
                                    let mut pass_exhausted = false;
                                    if let Some(offer) = core.wanted.get_mut(&key) {
                                        if offer.in_flight.remove(&sender_idx).is_some() {
                                            offer.refused_by.insert(sender_idx);
                                            // Ask the next announcer at once. If there is none,
                                            // mark the pass completed so any untried sibling offer
                                            // in this view fails over immediately while this offer
                                            // waits for its retry interval.
                                            if !offer.unasked().is_empty() {
                                                offer.next_action_at = now;
                                            } else if offer.open_asks() == 0 {
                                                offer.passes = offer.passes.saturating_add(1);
                                                offer.refused_by.clear();
                                                pass_exhausted = true;
                                            }
                                        }
                                    }
                                    if pass_exhausted {
                                        core.wake_parked_view_offers(
                                            key.0.epoch,
                                            key.0.view,
                                            Some(key),
                                            now,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                RelayEvent::Tick => {}
            }

            // Flush any deferred responder Asks whose 100 ms hold window has elapsed, and dispatch
            // due outbound Asks / widening retries for wanted certificates.
            let now = ctx.current();
            for peer_idx in 0..core.peers.len() {
                let mut i = 0;
                while i < core.peers[peer_idx].deferred_asks.len() {
                    if now >= core.peers[peer_idx].deferred_asks[i].due_at {
                        let ask = core.peers[peer_idx]
                            .deferred_asks
                            .remove(i)
                            .expect("checked");
                        let target_pk = core.peers[peer_idx].pk.clone();
                        let reply = core.evaluate_deferred_ask(now, peer_idx, ask);
                        let _ = certs_net_tx.send(
                            Recipients::One(target_pk),
                            IoBuf::from(reply.encode_frame()),
                            false,
                        );
                    } else {
                        i += 1;
                    }
                }
            }

            let due_keys: Vec<(SlotKey, [u8; 32])> = core
                .wanted
                .iter()
                .filter_map(|(k, offer)| (now >= offer.next_action_at).then_some(*k))
                .collect();
            let mut due_views = BTreeSet::new();
            for key in due_keys {
                let Some(offer) = core.wanted.remove(&key) else {
                    continue;
                };
                let age = now.duration_since(offer.first_seen).unwrap_or_default();
                if core.slot_is_covered(key.0) || age > OFFER_EXPIRY_DURATION {
                    continue;
                }
                if finish_or_park_local_offer(
                    &mut core,
                    now,
                    key,
                    offer,
                    false,
                    &mut actor_blocker,
                    &mut certs_net_tx,
                    &mut certs_out,
                )
                .await
                {
                    continue;
                }

                // Mark overdue asks and widen width (`1 -> 2 -> 4`) up to 2 certs' budget.
                if let Some(offer) = core.wanted.get_mut(&key) {
                    let retry_dur = offer.retry_duration;
                    let mut newly_overdue = false;
                    for (&idx, ask) in &mut offer.in_flight {
                        let age = now.duration_since(ask.sent_at).unwrap_or_default();
                        if !ask.overdue && age >= retry_dur {
                            ask.overdue = true;
                            offer.refused_by.insert(idx);
                            newly_overdue = true;
                        }
                    }
                    if newly_overdue {
                        offer.widen_width = (offer.widen_width * 2).min(4);
                    }
                    if offer.unasked().is_empty()
                        && offer.open_asks() == 0
                        && (!offer.refused_by.is_empty() || newly_overdue)
                    {
                        // All known announcers refused or are overdue: complete pass and back off
                        // the retry interval if this pass timed out without answers.
                        offer.passes = offer.passes.saturating_add(1);
                        if newly_overdue {
                            offer.retry_duration =
                                (offer.retry_duration * 2).min(ASK_MAX_RETRY_DURATION);
                        }
                        offer.refused_by.clear();
                    }
                    due_views.insert((key.0.epoch, key.0.view));
                }
            }

            // Single-flight pull scheduling per `(epoch, view)`: keep at most one offer with
            // non-overdue (`open_asks() > 0`) requests per view so competing subsets or redundant
            // `Notarize` + `Finalize` announcements do not pull multiple full certificates at once.
            for (ep, vw) in due_views {
                let view_keys: Vec<(SlotKey, [u8; 32])> = core
                    .wanted
                    .keys()
                    .filter(|(s, _)| s.epoch == ep && s.view == vw)
                    .copied()
                    .collect();
                if view_keys.is_empty() {
                    continue;
                }

                // Inspect any offer in this view that still has non-overdue open asks.
                let mut open_holder: Option<((SlotKey, [u8; 32]), bool, SystemTime)> = None;
                for &k in &view_keys {
                    let offer = &core.wanted[&k];
                    if offer.open_asks() > 0 {
                        let quorum_backed =
                            core.unblocked_announcer_count(&offer.announcers) > core.faults;
                        let deadline = offer
                            .earliest_open_deadline()
                            .unwrap_or(now + offer.retry_duration);
                        match open_holder {
                            None => open_holder = Some((k, quorum_backed, deadline)),
                            Some((_, prev_q, prev_d)) => {
                                if (quorum_backed && !prev_q)
                                    || (quorum_backed == prev_q && deadline < prev_d)
                                {
                                    open_holder = Some((k, quorum_backed, deadline));
                                }
                            }
                        }
                    }
                }

                // Determine which single offer (if any) may send `Ask`s on this tick.
                let chosen_key: Option<(SlotKey, [u8; 32])> = if let Some((
                    active_k,
                    active_quorum_backed,
                    active_deadline,
                )) = open_holder
                {
                    let active_due_and_needs_fill = {
                        let o = &core.wanted[&active_k];
                        now >= o.next_action_at && o.open_asks() < o.widen_width
                    };
                    if active_due_and_needs_fill {
                        Some(active_k)
                    } else if !active_quorum_backed {
                        // Allow a newly `> faults`-corroborated due offer to preempt an
                        // uncorroborated (`<= faults`) open ask without waiting for timeout.
                        view_keys
                            .iter()
                            .copied()
                            .filter(|&k| {
                                let o = &core.wanted[&k];
                                now >= o.next_action_at
                                    && core.unblocked_announcer_count(&o.announcers) > core.faults
                                    && o.unasked()
                                        .iter()
                                        .any(|&idx| !core.is_blocked(&core.peers[idx].pk))
                            })
                            .max_by_key(|&k| {
                                let o = &core.wanted[&k];
                                let unblocked = core.unblocked_announcer_count(&o.announcers);
                                (
                                    Reverse(o.passes),
                                    unblocked,
                                    o.slot.kind,
                                    Reverse(o.first_seen),
                                )
                            })
                    } else {
                        None
                    }
                    .or_else(|| {
                        for &k in &view_keys {
                            if let Some(o) = core.wanted.get_mut(&k) {
                                if now >= o.next_action_at {
                                    o.next_action_at = active_deadline.max(now + RELAY_TICK_INTERVAL);
                                }
                            }
                        }
                        None
                    })
                } else {
                    // No open asks in this view: pick the highest-ranked due offer with >= 1
                    // unblocked candidate announcer.
                    let mut best: Option<(
                        (SlotKey, [u8; 32]),
                        (bool, Reverse<u32>, usize, CertKind, Reverse<SystemTime>),
                    )> = None;
                    for &k in &view_keys {
                        let is_due = now >= core.wanted[&k].next_action_at;
                        if !is_due {
                            continue;
                        }
                        let mut has_candidate = {
                            let o = &core.wanted[&k];
                            o.unasked()
                                .iter()
                                .any(|&idx| !core.is_blocked(&core.peers[idx].pk))
                        };
                        if !has_candidate && core.wanted[&k].open_asks() == 0 {
                            let reset_retry = {
                                let o = core.wanted.get_mut(&k).expect("checked");
                                if !o.refused_by.is_empty() {
                                    o.passes = o.passes.saturating_add(1);
                                    o.refused_by.clear();
                                    true
                                } else {
                                    false
                                }
                            };
                            if reset_retry {
                                let o = &core.wanted[&k];
                                has_candidate = o
                                    .unasked()
                                    .iter()
                                    .any(|&idx| !core.is_blocked(&core.peers[idx].pk));
                            }
                        }
                        if !has_candidate {
                            if let Some(o) = core.wanted.get_mut(&k) {
                                o.next_action_at = now + o.retry_duration;
                            }
                            continue;
                        }
                        let unblocked =
                            core.unblocked_announcer_count(&core.wanted[&k].announcers);
                        let o = &core.wanted[&k];
                        let score = (
                            unblocked > core.faults,
                            Reverse(o.passes),
                            unblocked,
                            o.slot.kind,
                            Reverse(o.first_seen),
                        );
                        if best.is_none_or(|(_, b_score)| score > b_score) {
                            best = Some((k, score));
                        }
                    }
                    best.map(|(k, _)| k)
                };

                let Some(key) = chosen_key else {
                    continue;
                };
                let mut candidates: Vec<usize> = core.wanted[&key]
                    .unasked()
                    .into_iter()
                    .filter(|&idx| !core.is_blocked(&core.peers[idx].pk))
                    .collect();
                if candidates.is_empty() {
                    if let Some(offer) = core.wanted.get_mut(&key) {
                        offer.next_action_at = now + offer.retry_duration;
                    }
                    continue;
                }
                candidates.shuffle(&mut core.rng);
                // Anti-starvation turn rotation: prefer a candidate matching or succeeding `turn_cursor`.
                if !core.peers.is_empty() {
                    let cursor = core.turn_cursor % core.peers.len();
                    core.turn_cursor = core.turn_cursor.wrapping_add(1);
                    if let Some(pos) = candidates.iter().position(|&idx| idx >= cursor) {
                        candidates.swap(0, pos);
                    }
                }
                let needed = {
                    let offer = core.wanted.get(&key).expect("checked");
                    offer.widen_width.saturating_sub(offer.open_asks())
                };
                let mut max_peer_retry = core.wanted[&key].retry_duration;
                for target_idx in candidates.into_iter().take(needed) {
                    max_peer_retry = max_peer_retry.max(core.peers[target_idx].retry_interval);
                    let frame = core.build_ask_for_key(&key);
                    let target_pk = core.peers[target_idx].pk.clone();
                    if let Some(offer) = core.wanted.get_mut(&key) {
                        let ask = InFlightAsk {
                            sent_at: now,
                            overdue: false,
                        };
                        offer.in_flight.insert(target_idx, ask);
                    }
                    let _ = certs_net_tx.send(
                        Recipients::One(target_pk),
                        IoBuf::from(frame.encode_frame()),
                        false,
                    );
                }
                let park_until = if let Some(offer) = core.wanted.get_mut(&key) {
                    offer.retry_duration = max_peer_retry;
                    let deadline = offer
                        .earliest_open_deadline()
                        .unwrap_or(now + offer.retry_duration);
                    offer.next_action_at = deadline;
                    deadline
                } else {
                    now + ASK_RETRY_DURATION
                };
                for &other_k in &view_keys {
                    if other_k != key {
                        if let Some(other) = core.wanted.get_mut(&other_k) {
                            if now >= other.next_action_at {
                                other.next_action_at = park_until.max(now + RELAY_TICK_INTERVAL);
                            }
                        }
                    }
                }
            }
        }
    });

    (
        (
            RelayVoteSender {
                inner: votes_net_tx,
                tap_tx: own_vote_tap_tx,
            },
            RelayReceiver {
                rx: votes_to_engine_rx,
                cap: vote_cap,
            },
        ),
        (
            RelayCertSender {
                peers,
                out_tx: own_cert_out_tx,
            },
            RelayReceiver {
                rx: certs_to_engine_rx,
                cap: cert_cap,
            },
        ),
        engine_blocker,
    )
}
