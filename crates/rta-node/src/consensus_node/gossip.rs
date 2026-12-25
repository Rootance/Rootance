//! Certificate forwarding.

use super::*;
use commonware_p2p::LimitedSender;
use rand::seq::SliceRandom;

/// How many validators we forward each certificate to.
///
/// Simplex has every validator forward every certificate it gets to all others. At 64 validators
/// a certificate is 142 KB, so that is 18 MB of upload per validator and block. Votes already
/// reach everyone directly, and forwarding only helps those who missed some. Whoever receives a
/// certificate forwards it too: when 43 of 64 do, a given validator misses all copies with
/// probability 0.3%, and the next certificate or a resolver request makes up for that.
pub const CERTIFICATE_FANOUT: usize = 8;

/// Sends what is meant for everyone to [`CERTIFICATE_FANOUT`] validators, drawn anew each time.
#[derive(Clone)]
pub(super) struct CertificateGossip<S> {
    inner: S,
    peers: Vec<MlDsa65PublicKey>,
    rng: ChaCha20Rng,
}

impl<S> CertificateGossip<S> {
    pub(super) fn new(inner: S, scheme: &MlDsa65SimplexScheme, rng: &mut impl CryptoRng) -> Self {
        let own = scheme.signing_key().map(|sk| sk.public_key());
        let peers = scheme.participants().iter();
        Self {
            inner,
            peers: peers.filter(|pk| Some(*pk) != own.as_ref()).cloned().collect(),
            rng: ChaCha20Rng::from_rng(rng),
        }
    }
}

impl<S: P2pSender<PublicKey = MlDsa65PublicKey>> LimitedSender for CertificateGossip<S> {
    type PublicKey = MlDsa65PublicKey;
    type Checked<'a> = S::Checked<'a>;

    fn check(
        &mut self,
        recipients: Recipients<MlDsa65PublicKey>,
    ) -> Result<Self::Checked<'_>, std::time::SystemTime> {
        let recipients = match recipients {
            Recipients::All if self.peers.len() > CERTIFICATE_FANOUT => {
                let (chosen, _) = self
                    .peers
                    .partial_shuffle(&mut self.rng, CERTIFICATE_FANOUT);
                Recipients::Some(chosen.to_vec())
            }
            other => other,
        };
        self.inner.check(recipients)
    }
}
