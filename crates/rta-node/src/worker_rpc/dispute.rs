//! Recheck the finalized delivery after proving, regardless of where the input was loaded.
use super::*;
use rta_core::pq_vetkd::protocol::ShareInput;

impl WorkerNetwork {
    pub(super) async fn prove_retained<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        delivery_anchor: Id,
        supplied: Option<(ShareInput, ByteBuf)>,
    ) -> Result<Reply, String> {
        if v.data.key_slot != Slot::VetKd {
            return Err("expected vetKD holder".into());
        }
        let action = action_digest("ProveRetainedDelivery", v.data.node_id, &delivery_anchor)?;
        let (head, proofs) = self.fresh_with_history(v, 0, action, Some(delivery_anchor))?;
        let (d, state, input, output) =
            head.historical_delivery(&proofs, delivery_anchor, v.data.node_id)?;
        let automatic = supplied.is_none();
        let (share_input, delta_z_packed) = match supplied {
            Some(request) => request,
            None => v.load_retained_dispute_request(&d).await?,
        };
        if share_input.digest()? != input {
            return Err("wrong historical delivery input".into());
        }
        let mpk: rta_core::pq_vetkd::PqVetKdMasterPublicKey =
            cbor2::from_slice(&state.public_key_bytes).map_err(|e| e.to_string())?;
        let contribution = v
            .prove_disputed_derivation_post_delivery(
                &d,
                &share_input,
                mpk.for_epoch(&state)?.as_ref(),
                &state.pair_versions,
                &delta_z_packed,
            )
            .await?;
        if contribution.claim()?.output_digest != output {
            return Err("wrong historical delivery output".into());
        }
        let (head, proofs) = self.fresh_with_history(v, 0, action, Some(delivery_anchor))?;
        head.historical_delivery(&proofs, delivery_anchor, v.data.node_id)?;
        if !automatic {
            return Ok(Reply::Share { contribution });
        }
        let tx_payload = rta_core::chain_kernel::SystemPrimitivePayload::SubmitVetKdDisputeProof {
            delivery_anchor,
            share_input,
            contribution,
        };
        Ok(Reply::RetainedDisputePayload {
            dispute_payload: ByteBuf::from(
                cbor2::to_canonical_vec(&tx_payload).map_err(|e| e.to_string())?,
            ),
        })
    }
}
