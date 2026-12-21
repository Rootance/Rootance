use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ActiveCommitteeMandate {
    #[cbor(key = 1)]
    pub config_instance: u64,
    #[cbor(key = 2)]
    pub proposal_id: u64,
    #[cbor(key = 3)]
    pub slot: Slot,
    #[cbor(key = 4)]
    pub source_epoch: u64,
    #[cbor(key = 5)]
    pub target_digest: ByteArray<32>,
    #[cbor(key = 6)]
    pub expires_ms: u64,
    #[cbor(key = 7)]
    pub rotation: ByteArray<32>,
    #[cbor(key = 8)]
    pub consumed: bool,
    #[cbor(key = 9)]
    pub endorsed: bool,
}
impl ActiveCommitteeMandate {
    pub fn keys(g: G2Schedule, slot: Slot) -> Result<[Hash256; 2], String> {
        let s = g.table(MANDATES)?;
        Ok([s.key()?, s.record_key(0, &[slot.tag_byte()])?])
    }
    /// Both callers supply the same authenticated root. The signer never
    /// accepts a caller-provided decoded permission in place of these rows.
    pub fn verify(
        g: G2Schedule,
        slot: Slot,
        epoch: u64,
        members: &BTreeMap<u32, AccountId>,
        threshold: usize,
        rotation: Option<ByteArray<32>>,
        now: u64,
        descriptor: &AppValue,
        row: &AppValue,
    ) -> Result<Self, String> {
        let keys = Self::keys(g, slot)?;
        if descriptor.key()? != keys[0] || row.key()? != keys[1] {
            return Err("wrong mandate keys".into());
        }
        let (AppValue::Collection(c), AppValue::Record(r)) = (descriptor, row) else {
            return Err("missing mandate table or record".into());
        };
        g.check_table(&c.spec, u64::MAX)?;
        let m: Self = governance::decode(&r.record.body)?;
        if r.instance_id != c.spec.instance_id
            || !r.record.active_at(now)
            || r.record.updated_at_unix_ms > now
            || *r.record.schema_id != GOV_SYSTEM_SCHEMA
            || m.config_instance != g.first_instance
            || m.proposal_id == 0
            || m.slot != slot
            || m.source_epoch != epoch
            || m.expires_ms <= now
            || m.consumed
            || (slot != Slot::VetKd && !m.endorsed)
            || m.target_digest != governance_digest(&(members, threshold))?
            || *m.rotation != rotation.map_or([0; 32], |v| *v)
        {
            return Err("expired, mismatched or consumed committee mandate".into());
        }
        Ok(m)
    }
}
pub(crate) fn transition_mandate(
    g: G2Schedule,
    rows: &mut OverlayMap<'_, Hash256, AppValue>,
    pos: Position,
    slot: Slot,
    epoch: u64,
    members: &BTreeMap<u32, AccountId>,
    threshold: usize,
    rotation: ByteArray<32>,
    consume: bool,
) -> Result<(), String> {
    if *rotation == [0; 32] {
        return Err("empty rotation id".into());
    }
    let [k, r] = ActiveCommitteeMandate::keys(g, slot)?;
    let desc = rows.get(&k).ok_or("missing mandate table")?;
    let old = rows.get(&r).ok_or("missing committee mandate")?;
    let mut m = ActiveCommitteeMandate::verify(
        g,
        slot,
        epoch,
        members,
        threshold,
        consume.then_some(rotation),
        pos.timestamp_ms,
        desc,
        old,
    )?;
    m.rotation = rotation;
    m.consumed = consume;
    let (AppValue::Collection(c), AppValue::Record(record)) = (desc, old) else {
        return Err("invalid mandate".into());
    };
    let v = system_row(
        &c.spec,
        &[slot.tag_byte()],
        record
            .record
            .seq_no
            .checked_add(1)
            .ok_or("mandate version overflow")?,
        encode(&m)?,
        pos,
    )?;
    if v.bond() != old.bond() {
        return Err("mandate reserve mismatch".into());
    }
    rows.insert(r, v);
    Ok(())
}

pub(crate) fn abort_mandate(
    g: G2Schedule,
    rows: &mut OverlayMap<'_, Hash256, AppValue>,
    pos: Position,
    slot: Slot,
    rotation: ByteArray<32>,
) -> Result<(), String> {
    if *rotation == [0; 32] {
        return Ok(());
    }
    let [k, r] = ActiveCommitteeMandate::keys(g, slot)?;
    let (Some(desc), Some(old)) = (rows.get(&k), rows.get(&r)) else {
        return Ok(());
    };
    let (AppValue::Collection(c), AppValue::Record(record)) = (desc, old) else {
        return Err("invalid mandate".into());
    };
    let mut m: ActiveCommitteeMandate = governance::decode(&record.record.body)?;
    if m.rotation != rotation || m.consumed {
        return Ok(());
    }
    m.consumed = true;
    let v = system_row(
        &c.spec,
        &[slot.tag_byte()],
        record
            .record
            .seq_no
            .checked_add(1)
            .ok_or("mandate version overflow")?,
        encode(&m)?,
        pos,
    )?;
    if v.bond() != old.bond() {
        return Err("mandate reserve mismatch".into());
    }
    rows.insert(r, v);
    Ok(())
}
