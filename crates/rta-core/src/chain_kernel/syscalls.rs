//! Queued threshold calls and public completion receipts.

use super::*;

/// Canonical Kernel Scoped Namespace Function (`sys::vetkd_full_scope`).
pub fn compute_kernel_vetkd_scope(caller_module_id: &str) -> String {
    format!("sys:vetkd::{}", caller_module_id)
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum QueuedThresholdSyscall {
    VetKdDerive {
        #[cbor(key = 13)]
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        app_guard_deps: Vec<ByteArray<32>>,
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        enqueued_height: u64,
        #[cbor(key = 3)]
        caller_account: AccountId,
        #[cbor(key = 4)]
        enforced_scope: String,
        #[cbor(key = 5)]
        identity: String,
        #[cbor(key = 6)]
        #[serde(default)]
        ciphertext: Option<PqVetKdCiphertext>,
        #[cbor(key = 7)]
        tpk: PqTransportPublicKey,
        /// Prepaid Gas. Failure returns the unspent portion to the payer.
        #[cbor(key = 11)]
        #[serde(default)]
        paid_gas: u64,
        #[cbor(key = 12)]
        execution: Option<crate::threshold::PendingSyscallEntry>,
    },
    ThresholdX509Sign {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        enqueued_height: u64,
        #[cbor(key = 3)]
        caller_account: AccountId,
        #[cbor(key = 8)]
        signer_quorum: Vec<NodeId>,
        #[cbor(key = 9)]
        serial_be: ByteBuf,
        #[cbor(key = 10)]
        tbs_der: ByteBuf,
        /// Prepaid Gas. Failure returns the unspent portion to the payer.
        #[cbor(key = 11)]
        #[serde(default)]
        paid_gas: u64,
        #[cbor(key = 12)]
        execution: Option<crate::threshold::PendingSyscallEntry>,
    },
}

impl QueuedThresholdSyscall {
    pub(super) fn digest(&self) -> Hash256 {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        match self {
            Self::VetKdDerive {
                app_guard_deps,
                call_id,
                enqueued_height,
                caller_account,
                enforced_scope,
                identity,
                ciphertext,
                tpk,
                paid_gas,
                ..
            } => {
                sha3::Digest::update(&mut h, [0xA1]);
                if !app_guard_deps.is_empty() {
                    hash_ordered_cbor(&mut h, app_guard_deps);
                }
                sha3::Digest::update(&mut h, call_id.to_be_bytes());
                sha3::Digest::update(&mut h, enqueued_height.to_be_bytes());
                sha3::Digest::update(&mut h, caller_account);
                hash_str(&mut h, enforced_scope);
                hash_str(&mut h, identity);
                match ciphertext {
                    Some(ct) => {
                        sha3::Digest::update(&mut h, [1u8]);
                        hash_vetkd_ct_and_tpk(&mut h, ct, tpk);
                    }
                    None => {
                        sha3::Digest::update(&mut h, [0u8]);
                        hash_tpk(&mut h, tpk);
                    }
                }
                sha3::Digest::update(&mut h, paid_gas.to_be_bytes());
            }
            Self::ThresholdX509Sign {
                call_id,
                enqueued_height,
                caller_account,
                signer_quorum,
                serial_be,
                tbs_der,
                paid_gas,
                ..
            } => {
                sha3::Digest::update(&mut h, [0xA2]);
                sha3::Digest::update(&mut h, call_id.to_be_bytes());
                sha3::Digest::update(&mut h, enqueued_height.to_be_bytes());
                sha3::Digest::update(&mut h, caller_account);
                sha3::Digest::update(&mut h, (signer_quorum.len() as u32).to_be_bytes());
                for &id in signer_quorum {
                    sha3::Digest::update(&mut h, id.to_be_bytes());
                }
                hash_bytes(&mut h, serial_be);
                hash_bytes(&mut h, tbs_der);
                sha3::Digest::update(&mut h, paid_gas.to_be_bytes());
            }
        }
        if let Some(e) = self.execution() {
            sha3::Digest::update(
                &mut h,
                rta_zk::threshold::hash("Pending", e).expect("fixed pending schema"),
            );
        }
        sha3::Digest::finalize(h).into()
    }

    pub fn call_id(&self) -> u64 {
        match self {
            Self::VetKdDerive { call_id, .. } | Self::ThresholdX509Sign { call_id, .. } => *call_id,
        }
    }

    pub fn enqueued_height(&self) -> u64 {
        match self {
            Self::VetKdDerive {
                enqueued_height, ..
            }
            | Self::ThresholdX509Sign {
                enqueued_height, ..
            } => *enqueued_height,
        }
    }

    pub fn caller_account(&self) -> AccountId {
        match self {
            Self::VetKdDerive { caller_account, .. }
            | Self::ThresholdX509Sign { caller_account, .. } => *caller_account,
        }
    }

    pub fn paid_gas(&self) -> u64 {
        match self {
            Self::VetKdDerive { paid_gas, .. } | Self::ThresholdX509Sign { paid_gas, .. } => {
                *paid_gas
            }
        }
    }
}

/// Committee coordinates attested by the finalized receipt, independent of MPK issuance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdDeliveryEpoch {
    #[cbor(key = 1)]
    pub master_key_id: ByteArray<32>,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub threshold: u8,
    #[cbor(key = 4)]
    pub members: u8,
    #[cbor(key = 5)]
    pub roster_root: ByteArray<32>,
}

impl VetKdDeliveryEpoch {
    pub fn validate(&self) -> Result<(), String> {
        if self.epoch == 0
            || *self.master_key_id == [0; 32]
            || !(2..=self.members.min(crate::pq_vetkd::MAX_VETKD_THRESHOLD as u8))
                .contains(&self.threshold)
            || self.members > 31
        {
            return Err("INVALID_VETKD_DELIVERY_EPOCH".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum ThresholdSyscallReceipt {
    CommitteeTestPassed {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        completed_height: u64,
        #[cbor(key = 15)]
        proof: ByteArray<32>,
    },
    Expired {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        completed_height: u64,
        #[cbor(key = 9)]
        caller_account: AccountId,
        #[cbor(key = 11)]
        refunded_gas: u64,
        #[cbor(key = 14)]
        debited_account: AccountId,
    },
    CrlPublished {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        completed_height: u64,
        #[cbor(key = 12)]
        crl: crate::orders::CrlOrder,
        #[cbor(key = 13)]
        signature: ByteBuf,
    },
    VetKdDerived {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        completed_height: u64,
        #[cbor(key = 3)]
        enforced_scope: String,
        #[cbor(key = 4)]
        identity: String,
        #[cbor(key = 5)]
        aggregated_share: AggregatedEncryptedVetKdShare,
        /// Absent on historical receipts and the direct single-host simulator.
        #[cbor(key = 16)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delivery_epoch: Option<VetKdDeliveryEpoch>,
    },
    X509CertificateIssued {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        completed_height: u64,
        #[cbor(key = 6)]
        serial_hex: String,
        #[cbor(key = 7)]
        cert_der: ByteBuf,
        #[cbor(key = 8)]
        winning_slot: usize,
    },
    /// A post-finality syscall that could not be executed (replica rejection, exhausted
    /// pre-signatures, malformed input, ...). The caller's prepaid `Gas` is refunded into its
    /// consume-only `received_gas` and block production continues (failure isolation).
    SyscallFailed {
        #[cbor(key = 14)]
        debited_account: AccountId,
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        completed_height: u64,
        #[cbor(key = 9)]
        caller_account: AccountId,
        #[cbor(key = 10)]
        error: String,
        #[cbor(key = 11)]
        refunded_gas: u64,
    },
}

/// Maximum stored length of a `SyscallFailed::error` message.
pub const MAX_SYSCALL_ERROR_BYTES: usize = 256;

pub(super) fn truncate_error(e: &str) -> String {
    if e.len() <= MAX_SYSCALL_ERROR_BYTES {
        return e.to_string();
    }
    let mut cut = MAX_SYSCALL_ERROR_BYTES;
    while !e.is_char_boundary(cut) {
        cut -= 1;
    }
    e[..cut].to_string()
}

impl ThresholdSyscallReceipt {
    pub fn call_id(&self) -> u64 {
        match self {
            Self::Expired { call_id, .. }
            | Self::CommitteeTestPassed { call_id, .. }
            | Self::CrlPublished { call_id, .. }
            | Self::VetKdDerived { call_id, .. }
            | Self::X509CertificateIssued { call_id, .. }
            | Self::SyscallFailed { call_id, .. } => *call_id,
        }
    }

    pub fn completed_height(&self) -> u64 {
        match self {
            Self::Expired {
                completed_height, ..
            }
            | Self::CommitteeTestPassed {
                completed_height, ..
            }
            | Self::CrlPublished {
                completed_height, ..
            }
            | Self::VetKdDerived {
                completed_height, ..
            }
            | Self::X509CertificateIssued {
                completed_height, ..
            }
            | Self::SyscallFailed {
                completed_height, ..
            } => *completed_height,
        }
    }

    pub(crate) fn digest(&self) -> Hash256 {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        match self {
            Self::Expired { .. } => {
                return rta_zk::threshold::hash("OrderExpired", self).expect("fixed receipt")
            }
            Self::CommitteeTestPassed { .. } => {
                return rta_zk::threshold::hash("CommitteeTestReceipt", self)
                    .expect("fixed receipt")
            }
            Self::CrlPublished { .. } => {
                return rta_zk::threshold::hash("CrlPublished", self).expect("fixed receipt")
            }
            Self::VetKdDerived {
                call_id,
                completed_height,
                enforced_scope,
                identity,
                aggregated_share,
                delivery_epoch,
            } => {
                sha3::Digest::update(&mut h, [0xB1]);
                sha3::Digest::update(&mut h, call_id.to_be_bytes());
                sha3::Digest::update(&mut h, completed_height.to_be_bytes());
                hash_str(&mut h, enforced_scope);
                hash_str(&mut h, identity);
                sha3::Digest::update(&mut h, aggregated_share.share_count.to_be_bytes());
                hash_bytes(&mut h, &aggregated_share.u_sum_packed);
                hash_bytes(&mut h, &aggregated_share.v_sum_packed);
                if let Some(ctx) = delivery_epoch {
                    sha3::Digest::update(&mut h, *ctx.master_key_id);
                    sha3::Digest::update(&mut h, ctx.epoch.to_be_bytes());
                    sha3::Digest::update(&mut h, [ctx.threshold, ctx.members]);
                    sha3::Digest::update(&mut h, *ctx.roster_root);
                }
            }
            Self::X509CertificateIssued {
                call_id,
                completed_height,
                serial_hex,
                cert_der,
                winning_slot,
            } => {
                sha3::Digest::update(&mut h, [0xB2]);
                sha3::Digest::update(&mut h, call_id.to_be_bytes());
                sha3::Digest::update(&mut h, completed_height.to_be_bytes());
                hash_str(&mut h, serial_hex);
                hash_bytes(&mut h, cert_der);
                sha3::Digest::update(&mut h, (*winning_slot as u64).to_be_bytes());
            }
            Self::SyscallFailed {
                call_id,
                completed_height,
                caller_account,
                debited_account,
                error,
                refunded_gas,
            } => {
                sha3::Digest::update(&mut h, [0xB3]);
                sha3::Digest::update(&mut h, call_id.to_be_bytes());
                sha3::Digest::update(&mut h, completed_height.to_be_bytes());
                sha3::Digest::update(&mut h, caller_account);
                sha3::Digest::update(&mut h, debited_account);
                hash_str(&mut h, error);
                sha3::Digest::update(&mut h, refunded_gas.to_be_bytes());
            }
        }
        sha3::Digest::finalize(h).into()
    }
}
