use std::collections::{BTreeMap, BTreeSet};

use evm_core::{EvidenceKind, EvidenceOrigin, ProtocolSnapshot};
use serde_json::{Map, Value};

use super::{
    AddressStorageLayout, SnapshotDiffError, SnapshotStorageLayouts, StorageLayoutAssessment,
    StorageLayoutCompatibility, normalize_address, snapshot_has_address,
};

#[derive(Debug, Clone)]
struct StorageEntry {
    slot: String,
    offset: usize,
    size: u64,
    label: String,
    type_id: String,
}

struct ParsedStorageLayout<'a> {
    entries: Vec<StorageEntry>,
    types: &'a Map<String, Value>,
}

pub(super) fn diff_storage_layouts(
    previous: &ProtocolSnapshot,
    current: &ProtocolSnapshot,
    inputs: &SnapshotStorageLayouts,
) -> Result<Vec<StorageLayoutAssessment>, SnapshotDiffError> {
    let before = collect_layout_inputs(&inputs.previous)?;
    let after = collect_layout_inputs(&inputs.current)?;
    let addresses: BTreeSet<_> = before.keys().chain(after.keys()).cloned().collect();
    let assessments = addresses
        .into_iter()
        .map(|address| {
            let old = before.get(&address).copied();
            let new = after.get(&address).copied();
            let evidence_refs = |snapshot: &ProtocolSnapshot,
                                 input: Option<&AddressStorageLayout>| {
                input
                    .map(|input| {
                        let refs = input.evidence_refs.clone();
                        let present = !refs.is_empty()
                            && refs.iter().all(|reference| {
                                snapshot.evidence.iter().any(|evidence| {
                                    evidence.id == *reference
                                        && evidence.origin == EvidenceOrigin::Compiler
                                        && evidence.kind == EvidenceKind::CompilerArtifact
                                })
                            });
                        (refs, present)
                    })
                    .unwrap_or_default()
            };
            let (mut old_refs, old_evidence_present) = evidence_refs(previous, old);
            let (mut new_refs, new_evidence_present) = evidence_refs(current, new);
            let old_address_observed =
                old.is_some_and(|_| snapshot_has_address(previous, &address));
            let new_address_observed =
                new.is_some_and(|_| snapshot_has_address(current, &address));
            let mut details = Vec::new();
            let compatibility = match (old, new) {
                (Some(_), Some(_)) if !old_address_observed || !new_address_observed => {
                    details.push(
                        "A compiler storage layout is associated with an address not captured in its snapshot."
                            .to_owned(),
                    );
                    StorageLayoutCompatibility::Inconclusive
                }
                (Some(old), Some(new))
                    if old_address_observed
                        && new_address_observed
                        && old_evidence_present
                        && new_evidence_present
                        && !old_refs.is_empty()
                        && !new_refs.is_empty() =>
                {
                    match compare_storage_layout_values(&old.layout, &new.layout) {
                        Some((compatibility, result_details)) => {
                            details = result_details;
                            compatibility
                        }
                        None => {
                            details.push(
                                "Storage layout data is malformed or lacks required compiler type details."
                                    .to_owned(),
                            );
                            StorageLayoutCompatibility::Inconclusive
                        }
                    }
                }
                (Some(_), Some(_)) => {
                    details.push(
                        "Compiler storage-layout evidence is missing from one or both snapshots."
                            .to_owned(),
                    );
                    StorageLayoutCompatibility::Inconclusive
                }
                (Some(_), None) => {
                    details.push("Current storage layout was not supplied.".to_owned());
                    StorageLayoutCompatibility::Inconclusive
                }
                (None, Some(_)) => {
                    details.push("Previous storage layout was not supplied.".to_owned());
                    StorageLayoutCompatibility::Inconclusive
                }
                (None, None) => unreachable!(),
            };
            old_refs.sort();
            old_refs.dedup();
            new_refs.sort();
            new_refs.dedup();
            StorageLayoutAssessment {
                address,
                compatibility,
                details,
                previous_evidence_refs: old_refs,
                current_evidence_refs: new_refs,
            }
        })
        .collect();
    Ok(assessments)
}

fn collect_layout_inputs(
    inputs: &[AddressStorageLayout],
) -> Result<BTreeMap<String, &AddressStorageLayout>, SnapshotDiffError> {
    let mut layouts = BTreeMap::new();
    for input in inputs {
        let Some(address) = normalize_address(&input.address) else {
            return Err(SnapshotDiffError::InvalidStorageLayoutAddress {
                address: input.address.clone(),
            });
        };
        if layouts.insert(address.clone(), input).is_some() {
            return Err(SnapshotDiffError::DuplicateStorageLayoutInput { address });
        }
    }
    Ok(layouts)
}

fn compare_storage_layout_values(
    previous: &Value,
    current: &Value,
) -> Option<(StorageLayoutCompatibility, Vec<String>)> {
    let previous = parse_storage_layout(previous)?;
    let current = parse_storage_layout(current)?;
    let mut details = Vec::new();

    for old in &previous.entries {
        let Some(new) = current
            .entries
            .iter()
            .find(|new| new.slot == old.slot && new.offset == old.offset)
        else {
            details.push(format!(
                "Existing storage entry {} at slot {} offset {} was removed or moved.",
                old.label, old.slot, old.offset
            ));
            continue;
        };
        if old.label != new.label {
            details.push(format!(
                "Storage entry label changed at slot {} offset {} ({} -> {}).",
                old.slot, old.offset, old.label, new.label
            ));
        }
        let old_type = canonical_storage_type(&old.type_id, previous.types, &mut BTreeSet::new())?;
        let new_type = canonical_storage_type(&new.type_id, current.types, &mut BTreeSet::new())?;
        if old.size != new.size || old_type != new_type {
            details.push(format!(
                "Storage type changed for {} at slot {} offset {}.",
                old.label, old.slot, old.offset
            ));
        }
    }

    let old_positions: BTreeSet<_> = previous
        .entries
        .iter()
        .map(|entry| (entry.slot.clone(), entry.offset))
        .collect();
    let old_end = previous
        .entries
        .iter()
        .map(storage_entry_end)
        .collect::<Option<Vec<_>>>()?
        .into_iter()
        .max_by(compare_position);
    let mut appended = Vec::new();
    for entry in &current.entries {
        if old_positions.contains(&(entry.slot.clone(), entry.offset)) {
            continue;
        }
        if old_end
            .as_ref()
            .is_some_and(|end| compare_position(&(entry.slot.clone(), entry.offset), end).is_lt())
        {
            details.push(format!(
                "New storage entry {} occupies bytes before the previous layout end.",
                entry.label
            ));
        } else {
            appended.push(entry.label.clone());
        }
    }
    if !appended.is_empty() {
        appended.sort();
        details.push(format!(
            "New storage entries are appended after prior storage: {}.",
            appended.join(", ")
        ));
    }

    let incompatible = details.iter().any(|detail| {
        detail.starts_with("Existing storage entry")
            || detail.starts_with("Storage type changed")
            || detail.starts_with("New storage entry")
    });
    if details.is_empty() {
        details.push("Storage layout is unchanged.".to_owned());
    }
    Some((
        if incompatible {
            StorageLayoutCompatibility::Incompatible
        } else {
            StorageLayoutCompatibility::Compatible
        },
        details,
    ))
}

fn parse_storage_layout(value: &Value) -> Option<ParsedStorageLayout<'_>> {
    let storage = value.get("storage")?.as_array()?;
    let types = value.get("types")?.as_object()?;
    let mut entries = Vec::with_capacity(storage.len());
    for entry in storage {
        let slot = normalize_decimal(entry.get("slot")?.as_str()?)?;
        let offset = usize::try_from(entry.get("offset")?.as_u64()?).ok()?;
        if offset >= 32 {
            return None;
        }
        let label = entry.get("label")?.as_str()?.to_owned();
        let type_id = entry.get("type")?.as_str()?.to_owned();
        let size = types
            .get(&type_id)?
            .get("numberOfBytes")?
            .as_str()?
            .parse::<u64>()
            .ok()?;
        if size == 0 {
            return None;
        }
        entries.push(StorageEntry {
            slot,
            offset,
            size,
            label,
            type_id,
        });
    }
    entries.sort_by(|left, right| {
        compare_position(
            &(left.slot.clone(), left.offset),
            &(right.slot.clone(), right.offset),
        )
    });
    for pair in entries.windows(2) {
        let end = storage_entry_end(&pair[0])?;
        if compare_position(&end, &(pair[1].slot.clone(), pair[1].offset)).is_gt() {
            return None;
        }
    }
    Some(ParsedStorageLayout { entries, types })
}

fn canonical_storage_type(
    type_id: &str,
    types: &Map<String, Value>,
    visiting: &mut BTreeSet<String>,
) -> Option<Value> {
    if !visiting.insert(type_id.to_owned()) {
        return None;
    }
    let definition = types.get(type_id)?.as_object()?;
    let mut normalized = Map::new();
    for (key, value) in definition {
        match key.as_str() {
            "key" | "value" | "base" => {
                let referenced_type = value.as_str()?;
                normalized.insert(
                    key.clone(),
                    canonical_storage_type(referenced_type, types, visiting)?,
                );
            }
            "members" => {
                let members = value.as_array()?;
                let mut normalized_members = Vec::with_capacity(members.len());
                for member in members {
                    let object = member.as_object()?;
                    let mut normalized_member = Map::new();
                    for (member_key, member_value) in object {
                        if matches!(member_key.as_str(), "astId" | "contract" | "label") {
                            continue;
                        }
                        let value = if member_key == "type" {
                            canonical_storage_type(member_value.as_str()?, types, visiting)?
                        } else {
                            member_value.clone()
                        };
                        normalized_member.insert(member_key.clone(), value);
                    }
                    normalized_members.push(Value::Object(normalized_member));
                }
                normalized.insert(key.clone(), Value::Array(normalized_members));
            }
            "label"
                if definition.contains_key("members")
                    || definition.contains_key("base")
                    || definition.contains_key("key")
                    || definition.contains_key("value") => {}
            _ => {
                normalized.insert(key.clone(), value.clone());
            }
        }
    }
    visiting.remove(type_id);
    Some(Value::Object(normalized))
}

fn storage_entry_end(entry: &StorageEntry) -> Option<(String, usize)> {
    let total_bytes = u64::try_from(entry.offset).ok()?.checked_add(entry.size)?;
    let slot_increment = total_bytes / 32;
    let byte_offset = usize::try_from(total_bytes % 32).ok()?;
    Some((add_decimal(&entry.slot, slot_increment)?, byte_offset))
}

fn compare_position(left: &(String, usize), right: &(String, usize)) -> std::cmp::Ordering {
    left.0
        .len()
        .cmp(&right.0.len())
        .then_with(|| left.0.cmp(&right.0))
        .then_with(|| left.1.cmp(&right.1))
}

fn normalize_decimal(value: &str) -> Option<String> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(value.trim_start_matches('0').to_owned())
        .filter(|value| !value.is_empty())
        .or_else(|| Some("0".to_owned()))
}

fn add_decimal(value: &str, addition: u64) -> Option<String> {
    let mut digits = value
        .bytes()
        .rev()
        .map(|byte| byte - b'0')
        .collect::<Vec<_>>();
    if digits.is_empty() || digits.iter().any(|digit| *digit > 9) {
        return None;
    }
    let mut remaining = addition;
    let mut index = 0;
    while remaining > 0 || index < digits.len() {
        if index == digits.len() {
            digits.push(0);
        }
        let add_digit = (remaining % 10) as u8;
        remaining /= 10;
        let sum = u64::from(digits[index]) + u64::from(add_digit);
        digits[index] = (sum % 10) as u8;
        remaining += sum / 10;
        index += 1;
    }
    while digits.len() > 1 && digits.last() == Some(&0) {
        digits.pop();
    }
    Some(
        digits
            .into_iter()
            .rev()
            .map(|digit| char::from(b'0' + digit))
            .collect(),
    )
}
