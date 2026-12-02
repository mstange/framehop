use std::path::Path;

use framehop::loongarch64::*;
use framehop::{FrameAddress, Unwinder};

use super::common::{self, collect_frames, stack_reader};

const LIBC_BASE: u64 = 0x7f00_0000_0000;

/// Debian sid's glibc 2.43 (libc6_2.43-8_loong64.deb).
fn libc_unwinder() -> UnwinderLoongArch64<Vec<u8>> {
    let mut unwinder = UnwinderLoongArch64::new();
    common::add_object(
        &mut unwinder,
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/linux/loongarch64/libc.so.6"),
        LIBC_BASE,
    );
    unwinder
}

fn ret(address: u64) -> FrameAddress {
    FrameAddress::from_return_address(address).unwrap()
}

#[test]
fn test_libc_stack() {
    // The first instruction of puts, before the prologue: the return address is in ra.
    //   called from the function at 0x28d10, which sets up a frame pointer:
    //     addi.d $sp, $sp, -80; st.d $ra, $sp, 72; st.d $fp, $sp, 64; ...
    //     addi.d $fp, $sp, 80; ...; bl ...; 0x28d58: ...
    //     CFI after 0x28d24: CFA = fp, ra at CFA - 8, fp at CFA - 16
    //   called from puts:
    //     addi.d $sp, $sp, -64; ...; st.d $ra, $sp, 56; ...; bl ...; 0x74a28: ...
    //     CFI: CFA = sp + 64, ra at CFA - 8. puts doesn't save fp.
    //   called from clone, after `jirl $ra, $a1, 0` at 0x107868, whose CFI marks
    //   ra as undefined: the thread's stack ends here.
    let fp1 = 0x1050;
    let stack = [
        (fp1 - 8, LIBC_BASE + 0x74a28),
        (fp1 - 16, 0x5555),
        (fp1 + 56, LIBC_BASE + 0x10786c),
    ];
    let mut read_stack = stack_reader(&stack);
    let unwinder = libc_unwinder();
    let regs = UnwindRegsLoongArch64::new(LIBC_BASE + 0x28d58, 0x1000, fp1);
    let (frames, result) = collect_frames(&unwinder, LIBC_BASE + 0x74a00, regs, &mut read_stack);
    assert_eq!(result, Ok(()));
    assert_eq!(
        frames,
        vec![
            FrameAddress::from_instruction_pointer(LIBC_BASE + 0x74a00),
            ret(LIBC_BASE + 0x28d58),
            ret(LIBC_BASE + 0x74a28),
            ret(LIBC_BASE + 0x10786c),
        ]
    );
}

#[test]
fn test_libc_rules() {
    let unwinder = libc_unwinder();
    let mut cache = CacheLoongArch64::new();

    // abort, after `addi.d $sp, $sp, -192; ...; st.d $ra, $sp, 184`.
    let stack = [(0x1000 + 184, LIBC_BASE + 0x74a28)];
    let mut read_stack = stack_reader(&stack);
    let mut regs = UnwindRegsLoongArch64::new(0x1234, 0x1000, 0x7777);
    let res = unwinder.unwind_frame(
        FrameAddress::from_instruction_pointer(LIBC_BASE + 0x1d6c0),
        &mut regs,
        &mut cache,
        &mut read_stack,
    );
    assert_eq!(res, Ok(Some(ret(LIBC_BASE + 0x74a28))));
    assert_eq!((regs.sp(), regs.fp()), (0x1000 + 192, 0x7777));
}

#[test]
fn test_jit_frames_into_libc() {
    // Two JIT frames, whose CFI says that they keep frame records at fp, lead to
    // the libc function at 0x28d10. Its frame pointer points at its CFA.
    let jit = 0x5000_0000;
    let fp_jit1 = 0x1000;
    let fp_jit2 = 0x1040;
    let fp_libc = 0x10a0;
    let stack = [
        (fp_jit1, fp_jit2),
        (fp_jit1 + 8, jit + 0x200),
        (fp_jit2, fp_libc),
        (fp_jit2 + 8, LIBC_BASE + 0x28d58),
        (fp_libc - 8, LIBC_BASE + 0x74a28),
        (fp_libc - 16, 0),
        (fp_libc + 56, 0),
    ];
    let mut read_stack = stack_reader(&stack);
    let mut unwinder = libc_unwinder();
    unwinder.add_module(common::jit_module_with_frame_records(
        jit..jit + 0x1000,
        gimli::LoongArch::FP,
        gimli::LoongArch::RA,
    ));
    let regs = UnwindRegsLoongArch64::new(jit + 0x300, 0xff0, fp_jit1);
    let (frames, result) = collect_frames(&unwinder, jit + 0x100, regs, &mut read_stack);
    assert_eq!(result, Ok(()));
    assert_eq!(
        frames,
        vec![
            FrameAddress::from_instruction_pointer(jit + 0x100),
            ret(jit + 0x200),
            ret(LIBC_BASE + 0x28d58),
            ret(LIBC_BASE + 0x74a28),
        ]
    );
}
