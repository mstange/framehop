use super::super::unwind_rule::UnwindRuleX86_64;

pub fn unwind_rule_from_detected_epilogue(
    text_bytes: &[u8],
    pc_offset: usize,
) -> Option<UnwindRuleX86_64> {
    let (slice_from_start, slice_to_end) = text_bytes.split_at(pc_offset);

    let mut sp_offset_by_8 = 0;
    let mut bp_offset_by_8 = None;
    let mut bytes = slice_to_end;
    loop {
        if bytes.is_empty() {
            return None;
        }

        // Detect ret
        if bytes[0] == 0xc3 {
            break;
        }
        // Detect jmp
        if bytes[0] == 0xeb || bytes[0] == 0xe9 || bytes[0] == 0xff {
            // This could be a tail call, or just a regular jump inside the current function.
            // text_bytes covers the current function, so if the jmp has a direct target, we
            // can check: a jump to somewhere inside this function (other than its start) is
            // not a tail call.
            if let Some(target_from_jmp) = jmp_target_from_jmp(bytes) {
                let jmp_offset = (text_bytes.len() - bytes.len()) as i64;
                let target_offset = jmp_offset + target_from_jmp;
                if 0 < target_offset && target_offset < text_bytes.len() as i64 {
                    return None;
                }
            }
            // Otherwise, we use the following heuristic: Any jmp that directly follows
            // a `pop` instruction is treated as a tail call.
            if sp_offset_by_8 != 0 {
                // We have detected a pop in the previous loop iteration.
                break;
            }
            // This must be the first iteration. Look backwards.
            if let Some(potential_pop_byte) = slice_from_start.last() {
                // Get the previous byte. We have no idea how long the previous instruction
                // is, so we might be looking at a random last byte of a wider instruction.
                // Let's just pray that this is not the case.
                if potential_pop_byte & 0xf8 == 0x58 {
                    // Assuming we haven't just misinterpreted the last byte of a wider
                    // instruction, this is a `pop rXX`.
                    break;
                }
            }
            return None;
        }
        // Detect pop rbp
        if bytes[0] == 0x5d {
            bp_offset_by_8 = Some(sp_offset_by_8 as i16);
            sp_offset_by_8 += 1;
            bytes = &bytes[1..];
            continue;
        }
        // Detect pop rXX
        if (0x58..=0x5f).contains(&bytes[0]) {
            sp_offset_by_8 += 1;
            bytes = &bytes[1..];
            continue;
        }
        // Detect pop rXX with prefix
        if bytes.len() >= 2 && bytes[0] & 0xfe == 0x40 && bytes[1] & 0xf8 == 0x58 {
            sp_offset_by_8 += 1;
            bytes = &bytes[2..];
            continue;
        }
        // Unexpected instruction.
        // This probably means that we weren't in an epilogue after all.
        return None;
    }

    // We've found the return or the tail call.
    let rule = if sp_offset_by_8 == 0 {
        UnwindRuleX86_64::JustReturn
    } else {
        sp_offset_by_8 += 1; // Add one for popping the return address.
        if let Some(bp_storage_offset_from_sp_by_8) = bp_offset_by_8 {
            UnwindRuleX86_64::OffsetSpAndRestoreBp {
                sp_offset_by_8,
                bp_storage_offset_from_sp_by_8,
            }
        } else {
            UnwindRuleX86_64::OffsetSp { sp_offset_by_8 }
        }
    };
    Some(rule)
}

/// For a `jmp rel8` or `jmp rel32` at the start of `bytes`, returns the jump target
/// relative to the start of the jmp instruction.
fn jmp_target_from_jmp(bytes: &[u8]) -> Option<i64> {
    match bytes {
        [0xeb, rel8, ..] => Some(2 + i64::from(*rel8 as i8)),
        [0xe9, b0, b1, b2, b3, ..] => Some(5 + i64::from(i32::from_le_bytes([*b0, *b1, *b2, *b3]))),
        _ => None,
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_jmp_inside_function_after_0x58_byte() {
        // A jump back into the function, after an instruction whose last byte is
        // 0x58. The 0x58 is the displacement of the mov, not a `pop rax`.
        //
        // +0x140  48 8b 42 58  mov  rax, qword [rdx + 0x58]
        // +0x144  eb a9        jmp  +0xef
        let mut bytes = [0x90; 0x150];
        bytes[0x140..0x146].copy_from_slice(&[0x48, 0x8b, 0x42, 0x58, 0xeb, 0xa9]);
        assert_eq!(unwind_rule_from_detected_epilogue(&bytes, 0x144), None);
    }

    #[test]
    fn test_pop_then_jmp_inside_function() {
        // +0x10  5b              pop  rbx
        // +0x11  e9 ea ff ff ff  jmp  +0x0
        // +0x16  5b              pop  rbx
        // +0x17  eb e7           jmp  +0x0
        // +0x19  5b              pop  rbx
        // +0x1a  eb e7           jmp  +0x3
        let mut bytes = [0x90; 0x20];
        bytes[0x10..0x1c].copy_from_slice(&[
            0x5b, 0xe9, 0xea, 0xff, 0xff, 0xff, 0x5b, 0xeb, 0xe7, 0x5b, 0xeb, 0xe7,
        ]);
        // A jump to the start of the function is a tail call.
        for pc_offset in [0x10, 0x16] {
            assert_eq!(
                unwind_rule_from_detected_epilogue(&bytes, pc_offset),
                Some(UnwindRuleX86_64::OffsetSp { sp_offset_by_8: 2 })
            );
        }
        for pc_offset in [0x11, 0x17] {
            assert_eq!(
                unwind_rule_from_detected_epilogue(&bytes, pc_offset),
                Some(UnwindRuleX86_64::JustReturn)
            );
        }
        // A jump to some other place in the function is not.
        assert_eq!(unwind_rule_from_detected_epilogue(&bytes, 0x19), None);
        assert_eq!(unwind_rule_from_detected_epilogue(&bytes, 0x1a), None);
    }

    #[test]
    fn test_tail_call_outside_function() {
        // +0x0  5d              pop  rbp
        // +0x1  e9 00 10 00 00  jmp  +0x1006
        // +0x6  5d              pop  rbp
        // +0x7  eb 7f           jmp  +0x88
        let bytes = [0x5d, 0xe9, 0x00, 0x10, 0x00, 0x00, 0x5d, 0xeb, 0x7f];
        for pc_offset in [0x0, 0x6] {
            assert_eq!(
                unwind_rule_from_detected_epilogue(&bytes, pc_offset),
                Some(UnwindRuleX86_64::OffsetSpAndRestoreBp {
                    sp_offset_by_8: 2,
                    bp_storage_offset_from_sp_by_8: 0
                })
            );
        }
        for pc_offset in [0x1, 0x7] {
            assert_eq!(
                unwind_rule_from_detected_epilogue(&bytes, pc_offset),
                Some(UnwindRuleX86_64::JustReturn)
            );
        }
    }
}
