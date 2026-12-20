use super::*;

pub(super) fn compact_wal_tombstones_atomic(
    path: &PathBuf,
    bundles: &BTreeSet<u64>,
    vetkd_sessions: &BTreeSet<u64>,
    vetkd_slots: &BTreeSet<(u64, u64)>,
) -> Result<(), String> {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".compact.tmp");
    let tmp_path = PathBuf::from(tmp);
    let mut buf = String::with_capacity(
        (bundles.len() + vetkd_sessions.len() + vetkd_slots.len()).saturating_mul(20),
    );
    for &bid in bundles {
        buf.push_str("B:");
        buf.push_str(&bid.to_string());
        buf.push('\n');
    }
    for &(ep, sl) in vetkd_slots {
        buf.push_str("VS:");
        buf.push_str(&ep.to_string());
        buf.push(':');
        buf.push_str(&sl.to_string());
        buf.push('\n');
    }
    for &sid in vetkd_sessions {
        buf.push_str("V:");
        buf.push_str(&sid.to_string());
        buf.push('\n');
    }
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| format!("WAL compaction open failed: {e}"))?;
        f.write_all(buf.as_bytes())
            .map_err(|e| format!("WAL compaction write failed: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("WAL compaction fsync failed: {e}"))?;
    }
    std::fs::rename(&tmp_path, path)
        .map_err(|e| format!("WAL compaction atomic rename failed: {e}"))?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let dir =
                File::open(parent).map_err(|e| format!("WAL parent dir open failed: {e}"))?;
            dir.sync_all()
                .map_err(|e| format!("WAL parent dir fsync failed: {e}"))?;
        }
    }
    Ok(())
}

/// Strictly loads and validates a replica's append-only WAL tombstones in $O(L)$ linear time,
/// compacting redundant per-slot lines atomically when line count exceeds `WAL_COMPACT_MIN_LINES` (4,096)
/// (`T10`, `V01`, `TS-09`).
///
/// Distinguishes first-boot missing files (`ErrorKind::NotFound` -> empty sets) from permission,
/// I/O, truncation (missing trailing `\n`), or record-syntax errors, which all fail closed with
/// `Err(...)` so a replica with an incomplete or corrupt tombstone table NEVER starts serving.
pub fn load_wal_tombstones(
    path: &PathBuf,
) -> Result<(BTreeSet<u64>, BTreeSet<u64>, BTreeSet<(u64, u64)>), String> {
    let raw = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((BTreeSet::new(), BTreeSet::new(), BTreeSet::new()));
        }
        Err(e) => {
            return Err(format!(
                "WAL_RECOVERY_FAILED: cannot read {}: {}",
                path.display(),
                e
            ));
        }
    };
    if raw.is_empty() {
        return Ok((BTreeSet::new(), BTreeSet::new(), BTreeSet::new()));
    }
    if !raw.ends_with(b"\n") {
        return Err(format!(
            "WAL_TRUNCATED_RECORD: {} missing trailing newline",
            path.display()
        ));
    }
    let text = std::str::from_utf8(&raw).map_err(|e| {
        format!(
            "WAL_CORRUPT_UTF8: {} contains invalid UTF-8: {}",
            path.display(),
            e
        )
    })?;

    let mut bundles = BTreeSet::new();
    let mut vetkd_sessions = BTreeSet::new();
    let mut vetkd_slots = BTreeSet::new();
    let trimmed_eof = text.strip_suffix('\n').unwrap_or(text);
    let mut raw_line_count = 0usize;
    for (idx, raw_line) in trimmed_eof.split('\n').enumerate() {
        raw_line_count += 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line_no = idx + 1;
        if let Some(rest) = line.strip_prefix("B:") {
            let parts: Vec<&str> = rest.split(':').collect();
            let valid = match parts.as_slice() {
                [bid] => bid.parse::<u64>().ok(),
                [bid, "S", slot] if slot.parse::<usize>().is_ok() => bid.parse::<u64>().ok(),
                [bid, "S", slot, "REJ"] if slot.parse::<usize>().is_ok() => bid.parse::<u64>().ok(),
                _ => None,
            };
            let Some(id) = valid else {
                return Err(format!(
                    "WAL_CORRUPT_RECORD: {}:{} malformed bundle tombstone '{}'",
                    path.display(),
                    line_no,
                    line
                ));
            };
            bundles.insert(id);
        } else if let Some(rest) = line.strip_prefix("W:") {
            let parts: Vec<&str> = rest.split(':').collect();
            let valid = match parts.as_slice() {
                [bid, "S", slot] if slot.parse::<usize>().is_ok() => bid.parse::<u64>().ok(),
                _ => None,
            };
            let Some(id) = valid else {
                return Err(format!(
                    "WAL_CORRUPT_RECORD: {}:{} malformed winner-slot tombstone '{}'",
                    path.display(),
                    line_no,
                    line
                ));
            };
            bundles.insert(id);
        } else if let Some(rest) = line.strip_prefix("VS:") {
            let Some((ep_s, sl_s)) = rest.split_once(':') else {
                return Err(format!(
                    "WAL_CORRUPT_RECORD: {}:{} malformed vetKD slot tombstone '{}'",
                    path.display(),
                    line_no,
                    line
                ));
            };
            let (Ok(ep), Ok(sl)) = (ep_s.parse::<u64>(), sl_s.parse::<u64>()) else {
                return Err(format!(
                    "WAL_CORRUPT_RECORD: {}:{} non-integer vetKD slot tombstone '{}'",
                    path.display(),
                    line_no,
                    line
                ));
            };
            vetkd_slots.insert((ep, sl));
        } else if let Some(rest) = line.strip_prefix("V:") {
            let Ok(sid) = rest.parse::<u64>() else {
                return Err(format!(
                    "WAL_CORRUPT_RECORD: {}:{} non-integer vetKD session tombstone '{}'",
                    path.display(),
                    line_no,
                    line
                ));
            };
            vetkd_sessions.insert(sid);
        } else {
            return Err(format!(
                "WAL_CORRUPT_RECORD: {}:{} unrecognized record '{}'",
                path.display(),
                line_no,
                line
            ));
        }
    }
    let deduplicated_total = bundles.len() + vetkd_sessions.len() + vetkd_slots.len();
    if raw_line_count > WAL_COMPACT_MIN_LINES && raw_line_count > deduplicated_total + 512 {
        compact_wal_tombstones_atomic(path, &bundles, &vetkd_sessions, &vetkd_slots)?;
    }
    Ok((bundles, vetkd_sessions, vetkd_slots))
}

pub(super) fn append_wal_tombstone(path: &PathBuf, entry: &str) -> Result<(), String> {
    if entry.is_empty() || entry.contains('\n') || entry.contains('\r') {
        return Err("WAL entry must be single-line non-empty ASCII".into());
    }
    #[cfg_attr(not(unix), allow(unused_variables))]
    let newly_created = match std::fs::metadata(path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(format!("WAL path {} is not a regular file", path.display()));
            }
            false
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(format!("WAL stat failed: {}", e)),
    };
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("WAL open failed: {}", e))?;
    writeln!(file, "{}", entry).map_err(|e| format!("WAL write failed: {}", e))?;
    file.sync_all()
        .map_err(|e| format!("WAL fsync failed: {}", e))?;
    #[cfg(unix)]
    if newly_created {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let dir = File::open(parent)
                    .map_err(|e| format!("WAL parent dir open failed: {}", e))?;
                dir.sync_all()
                    .map_err(|e| format!("WAL parent dir fsync failed: {}", e))?;
            }
        }
    }
    Ok(())
}

/// Hard cap on vetKD derivations a replica serves under one key share (counted from the
/// fsynced WAL tombstones, so it survives restarts). This is an OPERATIONAL limit that forces key
/// rotation; it is NOT a security proof: the ciphertext ZK proof is relaxed (it only bounds the
/// encryption randomness far above honest values) and the smudging margin has not been formally
/// analysed, so treat vetKD as experimental.
pub const MAX_VETKD_DERIVATIONS_PER_KEY: usize = 1 << 20;

/// Coordinator RPC nonces more than this far below the highest accepted nonce are rejected as
/// stale, so each replica remembers a BOUNDED set of recent nonces (the coordinator allocates
/// them monotonically; parallel broadcasts may arrive slightly out of order).
pub const RPC_NONCE_REPLAY_WINDOW: u64 = 1 << 16;
