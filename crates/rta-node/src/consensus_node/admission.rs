//! Which peer blocks a validator executes and keeps before they are finalized, and how it asks
//! for the ones it is missing.

use super::*;

/// How far ahead of our own view a leader may be when it announces a block.
pub(super) const MAX_ANNOUNCED_VIEWS_AHEAD: u64 = 8;

/// Different blocks accepted from one leader for one view. A leader that restarts within its view
/// can announce a second one.
pub(super) const MAX_ANNOUNCED_BLOCKS_PER_VIEW: usize = 2;

/// How long a missing block may still arrive by itself before we ask for it.
pub(super) const BLOCK_FETCH_GRACE: Duration = Duration::from_millis(100);

/// Pause before asking other peers. It doubles up to [`BLOCK_FETCH_MAX_RETRY`].
const BLOCK_FETCH_RETRY: Duration = Duration::from_millis(500);
const BLOCK_FETCH_MAX_RETRY: Duration = Duration::from_secs(4);

/// How often to look again at a block that is being assembled or executed.
const BLOCK_IN_PROGRESS_POLL: Duration = Duration::from_millis(25);

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Runs work outside the task that asked for it.
#[derive(Clone)]
pub(super) struct Background {
    spawn: Arc<dyn Fn(Task) + Send + Sync>,
    sleep: Arc<dyn Fn(Duration) -> Task + Send + Sync>,
}

impl Background {
    pub(super) fn new(context: impl Spawner + Clock) -> Self {
        let context = Arc::new(context);
        let timer = Arc::clone(&context);
        Self {
            spawn: Arc::new(move |task| {
                context.child("task").spawn(move |_| task);
            }),
            sleep: Arc::new(move |duration| Box::pin(timer.sleep(duration))),
        }
    }

    pub(super) fn spawn(&self, work: impl Future<Output = ()> + Send + 'static) {
        (self.spawn)(Box::pin(work));
    }
}

/// Shared `(active_epoch, current_view)` cursor readable by [`spawn_micro_batch_actor`] without
/// contending on `Mutex<ConsensusState>`.
#[derive(Default)]
pub(super) struct ViewCursor(Mutex<(u64, u64)>);

impl ViewCursor {
    pub(super) fn set(&self, epoch: u64, view: u64) {
        *self.0.lock().unwrap() = (epoch, view);
    }

    pub(super) fn get(&self) -> (u64, u64) {
        *self.0.lock().unwrap()
    }
}

/// Deterministic `StrongBeacon`-seeded window-shuffled Simplex leader elector (`Mode = Scheduled`).
///
/// Unlike static `RoundRobin::<Sha256>::default()` (where validator `0..N-1` always propose in fixed
/// index order, allowing an adversary controlling `f` consecutive seats to stall `f` consecutive
/// views on demand and letting targeted DDoS pre-position minutes ahead across windows),
/// [`BeaconShuffledElector`] derives an independent unbiased Fisher-Yates permutation over `0..N`
/// for each `N`-view window `w = (view.saturating_sub(1)) / N` from:
/// `SHA3-256("RTA-SIMPLEX-LEADER-WINDOW-V1|" || seed || epoch_be64 || window_be64)`.
///
/// Properties:
/// - **Window fairness / bijection**: Views `1..=N` (and every subsequent `k*N + 1 ..= (k+1)*N`
///   window) visit each of the `N` validators **exactly once**.
/// - **Pipelined `Scheduled` handoff**: Because `Mode = Scheduled` depends only on the term's
///   agreed `leader_beacon_seed` (not on non-canonical `ML-DSA-65` quorum certificate bytes, which
///   would break consensus determinism under `Dynamic` mode), `ConsensusState::leader_of`,
///   `schedule_prebuild`, and `microbatch` routing stay 100% aligned with `simplex::Engine`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BeaconShuffledElectorConfig {
    seed: [u8; 32],
}

impl BeaconShuffledElectorConfig {
    /// Creates an elector configuration seeded with an explicit 32-byte `StrongBeacon` / term seed.
    pub const fn new(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    /// Reads the bound leader-election seed from `scheme`.
    pub fn from_scheme(scheme: &MlDsa65SimplexScheme) -> Self {
        Self {
            seed: scheme.leader_beacon_seed(),
        }
    }

    /// Returns the 32-byte seed driving per-window leader permutations.
    pub const fn seed(&self) -> [u8; 32] {
        self.seed
    }
}

/// Initialized [`BeaconShuffledElectorConfig`] bound to a committee size `num_participants`.
#[derive(Clone, Debug)]
pub struct BeaconShuffledElector {
    seed: [u8; 32],
    num_participants: u32,
    cached_window: Arc<Mutex<Option<((u64, u64), Arc<[u32]>)>>>,
}

#[inline]
fn uniform_u32_lemire(rng: &mut ChaCha20Rng, bound: u32) -> u32 {
    use rand::Rng as _;
    debug_assert!(bound > 0);
    let threshold = bound.wrapping_neg() % bound;
    loop {
        let r = rng.next_u32();
        let m = (r as u64) * (bound as u64);
        if (m as u32) >= threshold {
            return (m >> 32) as u32;
        }
    }
}

impl BeaconShuffledElector {
    fn window_permutation(&self, epoch: u64, window: u64) -> Arc<[u32]> {
        {
            let guard = self
                .cached_window
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(((e, w), ref perm)) = *guard {
                if e == epoch && w == window {
                    return Arc::clone(perm);
                }
            }
        }
        let n = self.num_participants as usize;
        let mut order: Vec<u32> = (0..self.num_participants).collect();
        if n > 1 {
            use rand::SeedableRng as _;
            use sha3::{Digest as _, Sha3_256};
            let mut h = Sha3_256::new();
            h.update(b"RTA-SIMPLEX-LEADER-WINDOW-V1|");
            h.update(self.seed);
            h.update(epoch.to_be_bytes());
            h.update(window.to_be_bytes());
            let rng_seed: [u8; 32] = h.finalize().into();
            let mut rng = ChaCha20Rng::from_seed(rng_seed);
            for i in (1..n).rev() {
                let j = uniform_u32_lemire(&mut rng, (i + 1) as u32) as usize;
                order.swap(i, j);
            }
        }
        let arc: Arc<[u32]> = Arc::from(order);
        *self
            .cached_window
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(((epoch, window), Arc::clone(&arc)));
        arc
    }

    /// Selects the scheduled leader participant index for `round` directly without requiring
    /// turbofish disambiguation on `<Self as Elector<S>>`.
    pub fn elect_round(&self, round: Round) -> commonware_utils::Participant {
        if self.num_participants <= 1 {
            return commonware_utils::Participant::new(0);
        }
        let n = self.num_participants as u64;
        let zero_based = round.view().get().saturating_sub(1);
        let window = zero_based / n;
        let slot = (zero_based % n) as usize;
        let perm = self.window_permutation(round.epoch().get(), window);
        commonware_utils::Participant::new(perm[slot])
    }
}

impl<S> ElectorConfig<S> for BeaconShuffledElectorConfig
where
    S: commonware_cryptography::certificate::Roster,
{
    type Elector = BeaconShuffledElector;

    fn build(self, participants: &commonware_utils::ordered::Set<S::Name>) -> Self::Elector {
        assert!(
            !participants.is_empty(),
            "BeaconShuffledElector requires at least one participant"
        );
        let num_participants =
            u32::try_from(participants.len()).expect("participant count fits in u32");
        BeaconShuffledElector {
            seed: self.seed,
            num_participants,
            cached_window: Arc::new(Mutex::new(None)),
        }
    }
}

impl<S> commonware_consensus::simplex::elector::Elector<S> for BeaconShuffledElector
where
    S: commonware_cryptography::certificate::Roster,
{
    type Mode = commonware_consensus::simplex::elector::Scheduled;

    fn terms(&self) -> commonware_consensus::simplex::elector::Terms {
        commonware_consensus::simplex::elector::Terms::rotating()
    }

    fn elect(&self, round: Round, (): ()) -> commonware_utils::Participant {
        self.elect_round(round)
    }
}

/// The leader that [`BeaconShuffledElector`] elects for `(epoch, view)`.
pub(super) fn round_robin_leader(
    scheme: &MlDsa65SimplexScheme,
    epoch: u64,
    view: u64,
) -> Option<MlDsa65PublicKey> {
    let participants = scheme.participants();
    if participants.is_empty() {
        return None;
    }
    let elector = <BeaconShuffledElectorConfig as ElectorConfig<MlDsa65SimplexScheme>>::build(
        BeaconShuffledElectorConfig::from_scheme(scheme),
        participants,
    );
    let leader = elector.elect_round(Round::new(Epoch::new(epoch), View::new(view)));
    participants.get(usize::from(leader)).cloned()
}

impl ConsensusState {
    pub(super) fn sync_view_cursor(&self) {
        self.view_cursor
            .set(self.active_simplex_epoch(), self.current_view);
    }

    /// The leader that [`BeaconShuffledElector`] elects for `(epoch, view)`.
    pub(super) fn leader_of(&self, epoch: u64, view: u64) -> Option<MlDsa65PublicKey> {
        round_robin_leader(&self.scheme, epoch, view)
    }

    /// Follows the consensus view, and drops announced blocks of past views that nobody needs.
    pub(super) fn enter_view(&mut self, epoch: u64, view: u64) {
        let active_epoch = self.active_simplex_epoch();
        if epoch != active_epoch {
            return;
        }
        if self.view_epoch != active_epoch {
            self.view_epoch = active_epoch;
            self.current_view = 0;
            self.announced_blocks.clear();
        }
        if view <= self.current_view {
            self.sync_view_cursor();
            return;
        }
        self.current_view = view;
        self.sync_view_cursor();
        // The block of the view just left may still be on its way to being certified.
        let oldest = view.saturating_sub(1);
        self.announced_blocks = self.announced_blocks.split_off(&oldest);
        let awaited = self.awaited_blocks();
        self.received_raw.retain(|d, b| {
            b.view >= oldest || self.verified_blocks.contains_key(d) || awaited.contains(d)
        });
    }

    /// Every block to take in when it arrives: the ones consensus is waiting for and all deferred
    /// finalizations, so that a reply for an older view still counts after a newer one finalized.
    fn awaited_blocks(&self) -> BTreeSet<Sha256Digest> {
        let deferred = self.deferred_finalizations.iter().map(|(_, _, d, _)| *d);
        self.blocks_needed_for(deferred)
    }

    /// The blocks to ask peers for. The newest finalization also commits every older one, so one
    /// request at a time is enough. A validator far behind defers dozens of them, and every reply
    /// is a whole block that it cannot use yet.
    fn blocks_to_fetch(&self) -> BTreeSet<Sha256Digest> {
        let newest = self
            .deferred_finalizations
            .iter()
            .max_by_key(|(epoch, view, ..)| (*epoch, *view));
        self.blocks_needed_for(newest.map(|(_, _, d, _)| *d))
    }

    /// `finalized` and the blocks of open verify and certify requests, with all unverified
    /// ancestors known so far.
    fn blocks_needed_for(
        &self,
        finalized: impl IntoIterator<Item = Sha256Digest>,
    ) -> BTreeSet<Sha256Digest> {
        let mut roots = Vec::from_iter(finalized);
        for (d, waiters) in &self.pending_verifies {
            for (ctx, _) in waiters.iter().filter(|(_, tx)| !tx.is_closed()) {
                roots.extend([*d, ctx.parent.1]);
            }
        }
        for (parent, waiters) in &self.waiting_on_parent {
            for (d, _) in waiters.iter().filter(|(_, (_, tx))| !tx.is_closed()) {
                roots.extend([*d, *parent]);
            }
        }
        for (d, waiters) in &self.pending_certifies {
            if waiters.iter().any(|(_, tx)| !tx.is_closed()) {
                roots.push(*d);
            }
        }
        for (parent, waiters) in &self.waiting_certifies_on_parent {
            for (d, _) in waiters.iter().filter(|(_, (_, tx))| !tx.is_closed()) {
                roots.extend([*d, *parent]);
            }
        }
        let mut needed = BTreeSet::new();
        for mut d in roots {
            while !self.snapshots.contains_key(&d) && needed.insert(d) {
                let Some(block) = self.received_raw.get(&d) else {
                    break;
                };
                d = Sha256Digest::from(*block.parent_digest);
            }
        }
        needed
    }

    /// The first block we do not have on the way from `digest` back to a verified one.
    fn first_missing(&self, digest: Sha256Digest) -> Option<Sha256Digest> {
        let mut d = digest;
        while !self.snapshots.contains_key(&d) {
            let Some(block) = self.received_raw.get(&d) else {
                return Some(d);
            };
            d = Sha256Digest::from(*block.parent_digest);
        }
        None
    }

    /// The missing ancestor to fetch for `digest`, if consensus needs it.
    pub(super) fn awaited_missing(&self, digest: Sha256Digest) -> Option<Sha256Digest> {
        self.first_missing(digest)
            .filter(|d| self.blocks_to_fetch().contains(d))
    }

    /// Decides whether to execute and keep a block that `sender` sent us.
    ///
    /// Blocks are unsigned, so anyone can make them up in another validator's name. We take one
    /// only if consensus is waiting for exactly this digest, or if the leader of its view
    /// announces it, within [`MAX_ANNOUNCED_VIEWS_AHEAD`] and [`MAX_ANNOUNCED_BLOCKS_PER_VIEW`].
    /// Awaited blocks have no limit: refusing one would stop this validator.
    pub(super) fn admit_block(&mut self, sender: &MlDsa65PublicKey, block: &SimplexBlock) -> bool {
        let Ok(proposer) = MlDsa65PublicKey::from_bytes(*block.proposer_pk) else {
            return false;
        };
        let digest = block.digest();
        self.within_backfill_window(block.height, &block.parent_digest)
            && block.proposer_account == self.proposer_account_for(&proposer)
            && (self.awaited_blocks().contains(&digest)
                || (&proposer == sender && self.may_announce(sender, block.epoch, block.view, digest)))
            // The digest covers only the header. Under an awaited digest, a made-up body would
            // get the honest proposal rejected.
            && block
                .verify_envelope(&self.scheme, &self.template.chain_id, false)
                .is_ok()
            && self.note_announced(block.view, digest)
    }

    /// Same as [`Self::admit_block`] for a compact proposal, which only its proposer may send.
    pub(super) fn admit_compact_proposal(
        &mut self,
        sender: &MlDsa65PublicKey,
        header: &SimplexHeader,
    ) -> bool {
        let digest = Sha256Digest::from(header.simplex_digest());
        self.scheme
            .participants()
            .get(header.proposer_validator_idx as usize)
            == Some(sender)
            && header.proposer_account == self.proposer_account_for(sender)
            && self.within_backfill_window(header.height, &header.parent_digest)
            && (self.awaited_blocks().contains(&digest)
                || self.may_announce(sender, header.epoch, header.view, digest))
            && self.note_announced(header.view, digest)
    }

    pub(super) fn within_backfill_window(&self, height: u64, parent_digest: &[u8; 32]) -> bool {
        let tip = self.canonical_chain.height;
        height > tip
            && (height <= tip.saturating_add(MAX_BACKWARD_WALK_BLOCKS)
                || self.snapshots.contains_key(&Sha256Digest::from(*parent_digest)))
    }

    fn may_announce(
        &self,
        sender: &MlDsa65PublicKey,
        epoch: u64,
        view: u64,
        digest: Sha256Digest,
    ) -> bool {
        let views = self.current_view.saturating_sub(1)
            ..=self.current_view.saturating_add(MAX_ANNOUNCED_VIEWS_AHEAD);
        epoch == self.active_simplex_epoch()
            && views.contains(&view)
            && self.leader_of(epoch, view).as_ref() == Some(sender)
            && self
                .announced_blocks
                .get(&view)
                .is_none_or(|seen| seen.len() < MAX_ANNOUNCED_BLOCKS_PER_VIEW && !seen.contains(&digest))
    }

    /// Records an admitted block, so that announcing it again changes nothing.
    fn note_announced(&mut self, view: u64, digest: Sha256Digest) -> bool {
        if view.saturating_add(1) >= self.current_view {
            let seen = self.announced_blocks.entry(view).or_default();
            if !seen.contains(&digest) {
                seen.push(digest);
            }
        }
        true
    }

    /// A block too far above our tip to walk back to means that we fell behind: returns the
    /// height to catch up from with finalized batches.
    pub(super) fn sync_if_far_behind(
        &mut self,
        height: u64,
        parent_digest: &[u8; 32],
    ) -> Option<u64> {
        if height <= self.canonical_chain.height
            || self.within_backfill_window(height, parent_digest)
        {
            return None;
        }
        self.highest_announced_height = self.highest_announced_height.max(height);
        self.next_sync_request()
    }
}

impl<S: P2pSender<Name = MlDsa65PublicKey>> SimplexAutomaton<S> {
    /// Fetches the block that `digest` is waiting for, unless it arrives by itself within `grace`.
    ///
    /// Asks `holder` first and a few other peers later: every answer is a whole block, so asking
    /// everyone brings one copy per validator. Stops once the block is here or nobody needs it.
    pub(super) fn fetch_block(
        &self,
        digest: Sha256Digest,
        holder: Option<MlDsa65PublicKey>,
        grace: Duration,
    ) {
        let (missing, mut holder) = {
            let mut st = self.state.lock().unwrap();
            let Some(missing) = st.awaited_missing(digest) else {
                return;
            };
            if self.background.is_some() && !st.fetching.insert(missing) {
                return;
            }
            let own = st.scheme.signing_key().map(|sk| sk.public_key());
            // `holder` is known to have `digest`, not its ancestors.
            (missing, holder.filter(|h| missing == digest && Some(h) != own.as_ref()))
        };
        let Some(background) = self.background.clone() else {
            let targets = match holder {
                Some(holder) => vec![holder],
                None => self.state.lock().unwrap().pick_sync_peers(None),
            };
            self.request_block(missing, targets);
            return;
        };
        let this = self.clone();
        let sleep = Arc::clone(&background.sleep);
        background.spawn(async move {
            let mut wait = grace;
            let mut retry = BLOCK_FETCH_RETRY;
            loop {
                sleep(wait).await;
                let targets = {
                    let mut st = this.state.lock().unwrap();
                    if st.awaited_missing(missing) != Some(missing) {
                        st.fetching.remove(&missing);
                        return;
                    }
                    if st.blocks_in_progress.contains(&missing) {
                        wait = BLOCK_IN_PROGRESS_POLL;
                        continue;
                    }
                    match holder.take() {
                        Some(holder) => vec![holder],
                        None => st.pick_sync_peers(None),
                    }
                };
                this.request_block(missing, targets);
                wait = retry;
                retry = (retry * 2).min(BLOCK_FETCH_MAX_RETRY);
            }
        });
    }

    fn request_block(&self, digest: Sha256Digest, targets: Vec<MlDsa65PublicKey>) {
        self.send_backfill(
            Recipients::Some(targets),
            &BackfillMessage::RequestBlock {
                digest: ByteArray::new(digest_bytes(&digest)),
            },
        );
    }
}
