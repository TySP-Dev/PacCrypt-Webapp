//! Slot documents and the sync merge (PLAN §5.5).
//!
//! - Collections (`vault`, `notes`, `contacts`, `history`, `inbox`):
//!   `{"items": {id: {..., "updatedAt": ms, "dev": deviceId, "deleted"?: true}}}`.
//!   Per item, the newest `updatedAt` wins (ties: the larger `dev`). Deletes are tombstones.
//! - Fields (`profile`): `{"fields": {key: {"v": value, "t": ms}}}`, newest `t` wins per field.

use serde_json::{json, Map, Value};

pub const HISTORY_CAP: usize = 500;
/// Tombstones older than this are dropped when sealing.
pub const TOMBSTONE_TTL_MS: u64 = 90 * 86_400_000;

pub fn empty(slot: &str) -> Value {
    if slot == "profile" {
        json!({ "fields": {} })
    } else {
        json!({ "items": {} })
    }
}

fn ts(v: &Value, key: &str) -> u64 {
    v.get(key).and_then(Value::as_u64).unwrap_or(0)
}

fn newer(a: &Value, b: &Value, tkey: &str) -> bool {
    let (ta, tb) = (ts(a, tkey), ts(b, tkey));
    ta > tb
        || (ta == tb
            && a.get("dev").and_then(Value::as_str).unwrap_or("")
                > b.get("dev").and_then(Value::as_str).unwrap_or(""))
}

fn merge_map(local: &mut Map<String, Value>, remote: &Map<String, Value>, tkey: &str) -> bool {
    let mut changed = false;
    for (id, r) in remote {
        match local.get(id) {
            Some(l) if !newer(r, l, tkey) => {}
            _ => {
                local.insert(id.clone(), r.clone());
                changed = true;
            }
        }
    }
    changed
}

/// Merges `remote` into `local`. Returns true if `local` changed.
pub fn merge(local: &mut Value, remote: &Value) -> bool {
    for key in ["items", "fields"] {
        let tkey = if key == "items" { "updatedAt" } else { "t" };
        if let (Some(l), Some(r)) = (
            local.get_mut(key).and_then(Value::as_object_mut),
            remote.get(key).and_then(Value::as_object),
        ) {
            return merge_map(l, r, tkey);
        }
    }
    false
}

/// Slots whose tombstones are kept for good. A deleted vault item (a revoked share's release
/// code, a login) or contact key must never come back from an old backup or a stale device.
const KEEP_TOMBSTONES: &[&str] = &["vault", "contacts"];

/// Housekeeping before sealing: drops old tombstones and caps history.
pub fn compact(slot: &str, doc: &mut Value, now: u64) {
    let Some(items) = doc.get_mut("items").and_then(Value::as_object_mut) else {
        return;
    };
    let keep = KEEP_TOMBSTONES.contains(&slot);
    items.retain(|_, v| {
        keep || !(v.get("deleted").and_then(Value::as_bool).unwrap_or(false)
            && now.saturating_sub(ts(v, "updatedAt")) > TOMBSTONE_TTL_MS)
    });
    if slot == "history" && items.len() > HISTORY_CAP {
        let mut by_age: Vec<(u64, String)> = items
            .iter()
            .map(|(k, v)| (ts(v, "updatedAt"), k.clone()))
            .collect();
        by_age.sort();
        for (_, k) in by_age.iter().take(items.len() - HISTORY_CAP) {
            items.remove(k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_item_last_writer_wins_with_tombstones() {
        let mut a = json!({"items": {
            "x": {"id": "x", "n": "a-old", "updatedAt": 1, "dev": "A"},
            "y": {"id": "y", "n": "a-new", "updatedAt": 5, "dev": "A"}
        }});
        let b = json!({"items": {
            "x": {"id": "x", "n": "b-new", "updatedAt": 3, "dev": "B"},
            "y": {"id": "y", "n": "b-old", "updatedAt": 2, "dev": "B"},
            "z": {"id": "z", "deleted": true, "updatedAt": 4, "dev": "B"}
        }});
        assert!(merge(&mut a, &b));
        assert_eq!(a["items"]["x"]["n"], "b-new");
        assert_eq!(a["items"]["y"]["n"], "a-new");
        assert_eq!(a["items"]["z"]["deleted"], true);
        // Merging again changes nothing; merge is idempotent.
        assert!(!merge(&mut a, &b));
    }

    #[test]
    fn fields_merge_and_tie_break() {
        let mut a =
            json!({"fields": {"nick": {"v": "Fox", "t": 10, "dev": "A"}, "accent": {"v": "#fff", "t": 1}}});
        let b =
            json!({"fields": {"nick": {"v": "Foxy", "t": 10, "dev": "B"}, "accent": {"v": "#000", "t": 0}}});
        merge(&mut a, &b);
        assert_eq!(a["fields"]["nick"]["v"], "Foxy");
        assert_eq!(a["fields"]["accent"]["v"], "#fff");
    }

    #[test]
    fn compaction() {
        let mut h = json!({"items": {}});
        for i in 0..(HISTORY_CAP + 20) {
            h["items"][format!("e{i}")] = json!({"updatedAt": i as u64});
        }
        h["items"]["old-tomb"] = json!({"deleted": true, "updatedAt": 0});
        compact("history", &mut h, TOMBSTONE_TTL_MS + 10);
        let items = h["items"].as_object().unwrap();
        assert_eq!(items.len(), HISTORY_CAP);
        assert!(!items.contains_key("old-tomb"));
        assert!(!items.contains_key("e0"));
        // Vault tombstones stay, so a deleted secret can't be resurrected by an old copy.
        let mut v = json!({"items": {"gone": {"deleted": true, "updatedAt": 5}}});
        compact("vault", &mut v, TOMBSTONE_TTL_MS * 10);
        let mut stale = json!({"items": {"gone": {"releaseCode": "AAAAA-BBBBB", "updatedAt": 0}}});
        merge(&mut stale, &v);
        assert_eq!(stale["items"]["gone"]["deleted"], true);
    }
}
