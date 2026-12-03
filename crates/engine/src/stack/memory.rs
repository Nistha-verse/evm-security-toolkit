use std::collections::{BTreeMap, BTreeSet};

use super::{
    AbstractValue, EvmWord, MAX_TRACKED_MEMORY_BYTES, StackIssue, StackIssueKind, StackState,
};

pub(super) fn write_memory(
    pc: usize,
    opcode: u8,
    args: &[AbstractValue],
    state: &mut StackState,
    issues: &mut BTreeSet<StackIssue>,
) {
    let Some(offset) = args.first().and_then(abstract_value_as_usize) else {
        state.memory.clear();
        state.memory_complete = false;
        issues.insert(StackIssue {
            pc,
            kind: StackIssueKind::UnknownMemoryOffset,
            required: None,
            observed: None,
        });
        return;
    };
    let width = if opcode == 0x52 { 32 } else { 1 };
    let Some(end) = offset.checked_add(width) else {
        state.memory.clear();
        state.memory_complete = false;
        issues.insert(StackIssue {
            pc,
            kind: StackIssueKind::MemoryTrackingLimit,
            required: Some(MAX_TRACKED_MEMORY_BYTES),
            observed: Some(offset),
        });
        return;
    };
    if end > MAX_TRACKED_MEMORY_BYTES {
        state.memory_complete = false;
        issues.insert(StackIssue {
            pc,
            kind: StackIssueKind::MemoryTrackingLimit,
            required: Some(MAX_TRACKED_MEMORY_BYTES),
            observed: Some(end),
        });
        return;
    }
    if opcode == 0x53 {
        state.memory.clear();
        state.memory_complete = false;
        issues.insert(StackIssue {
            pc,
            kind: StackIssueKind::UnsupportedMemoryWrite,
            required: None,
            observed: Some(offset),
        });
        return;
    }

    state.memory.retain(|stored_offset, _| {
        let stored_end = stored_offset.saturating_add(32);
        end <= *stored_offset || offset >= stored_end
    });
    if state.memory.len() >= MAX_TRACKED_MEMORY_BYTES / 32 && !state.memory.contains_key(&offset) {
        state.memory_complete = false;
        issues.insert(StackIssue {
            pc,
            kind: StackIssueKind::MemoryTrackingLimit,
            required: Some(MAX_TRACKED_MEMORY_BYTES / 32),
            observed: Some(state.memory.len() + 1),
        });
        return;
    }
    state.memory.insert(
        offset,
        args.get(1).cloned().unwrap_or(AbstractValue::Unknown),
    );
}

pub(super) fn memory_word(
    offset: usize,
    memory: &BTreeMap<usize, AbstractValue>,
    memory_complete: bool,
) -> AbstractValue {
    memory.get(&offset).cloned().unwrap_or_else(|| {
        let end = offset.saturating_add(32);
        let overlaps_tracked_word = memory.keys().any(|stored_offset| {
            let stored_end = stored_offset.saturating_add(32);
            offset < stored_end && *stored_offset < end
        });
        if memory_complete && !overlaps_tracked_word {
            AbstractValue::Constant(EvmWord::ZERO)
        } else {
            AbstractValue::Unknown
        }
    })
}

fn abstract_value_as_usize(value: &AbstractValue) -> Option<usize> {
    let AbstractValue::Constant(word) = value else {
        return None;
    };
    word_to_usize(*word)
}

pub(super) fn word_to_usize(word: EvmWord) -> Option<usize> {
    if word.bytes[..24].iter().any(|byte| *byte != 0) {
        return None;
    }
    usize::try_from(u64::from_be_bytes(word.bytes[24..].try_into().ok()?)).ok()
}
