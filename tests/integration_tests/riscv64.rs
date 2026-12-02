use std::path::Path;

use framehop::riscv64::*;
use framehop::{FrameAddress, Unwinder};

use super::common::{self, collect_frames, stack_reader};

const LIBC_BASE: u64 = 0x7f00_0000_0000;

/// Debian trixie's glibc 2.41 (libc6_2.41-12+deb13u5_riscv64.deb).
fn libc_unwinder() -> UnwinderRiscv64<Vec<u8>> {
    let mut unwinder = UnwinderRiscv64::new();
    common::add_object(
        &mut unwinder,
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/linux/riscv64/libc.so.6"),
        LIBC_BASE,
    );
    unwinder
}

fn ret(address: u64) -> FrameAddress {
    FrameAddress::from_return_address(address).unwrap()
}

#[test]
fn test_libc_stack() {
    // strlen (leaf, CFA = sp)
    //   called from the function at 0x2ec9e, which sets up a frame pointer:
    //     addi sp, sp, -80; sd ra, 72(sp); sd s0, 64(sp); sd s1, 56(sp);
    //     addi s0, sp, 80 ; ...; jal strlen ; 0x2ecce: ...
    //     CFI after 0x2eca8: CFA = s0, ra at CFA - 8, s0 at CFA - 16
    //   called from puts:
    //     addi sp, sp, -48; ... sd s0, 32(sp); sd ra, 40(sp) ...; 0x60b5c
    //     CFI: CFA = sp + 48, ra at CFA - 8, s0 at CFA - 16
    //   called from clone, after `jalr a1` at 0xba274, whose CFI marks ra as
    //   undefined: the thread's stack ends here.
    let fp1 = 0x1050; // CFA of the 0x2ec9e frame
    let stack = [
        (fp1 - 8, LIBC_BASE + 0x60b5c),
        (fp1 - 16, 0x5555), // puts's s0, not a frame pointer
        (fp1 + 40, LIBC_BASE + 0xba276),
        (fp1 + 32, 0x6666),
    ];
    let mut read_stack = stack_reader(&stack);
    let unwinder = libc_unwinder();
    let regs = UnwindRegsRiscv64::new(LIBC_BASE + 0x2ecce, 0x1000, fp1);
    let (frames, result) = collect_frames(&unwinder, LIBC_BASE + 0x803b0, regs, &mut read_stack);
    assert_eq!(result, Ok(()));
    assert_eq!(
        frames,
        vec![
            FrameAddress::from_instruction_pointer(LIBC_BASE + 0x803b0),
            ret(LIBC_BASE + 0x2ecce),
            ret(LIBC_BASE + 0x60b5c),
            ret(LIBC_BASE + 0xba276),
        ]
    );
}

#[test]
fn test_libc_rules() {
    let unwinder = libc_unwinder();
    let mut cache = CacheRiscv64::new();

    // abort, after `addi sp, sp, -192; ...; sd ra, 184(sp)`: ra is saved, s0 is not.
    let stack = [(0x1000 + 184, LIBC_BASE + 0x60b5c)];
    let mut read_stack = stack_reader(&stack);
    let mut regs = UnwindRegsRiscv64::new(0x1234, 0x1000, 0x7777);
    let res = unwinder.unwind_frame(
        FrameAddress::from_instruction_pointer(LIBC_BASE + 0x27590),
        &mut regs,
        &mut cache,
        &mut read_stack,
    );
    assert_eq!(res, Ok(Some(ret(LIBC_BASE + 0x60b5c))));
    assert_eq!((regs.sp(), regs.fp()), (0x1000 + 192, 0x7777));

    // The first instruction of puts, before the prologue: the return address is in ra.
    let mut regs = UnwindRegsRiscv64::new(LIBC_BASE + 0x2ecce, 0x1000, 0x7777);
    let res = unwinder.unwind_frame(
        FrameAddress::from_instruction_pointer(LIBC_BASE + 0x60b40),
        &mut regs,
        &mut cache,
        &mut read_stack,
    );
    assert_eq!(res, Ok(Some(ret(LIBC_BASE + 0x2ecce))));
    assert_eq!((regs.sp(), regs.fp()), (0x1000, 0x7777));
}

#[test]
fn test_jit_frames_into_libc() {
    // The pc is in JIT code. Its CFI says that every function keeps a frame
    // record at fp ([fp] = caller fp, [fp + 8] = return address). Two JIT frames
    // lead to the libc function at 0x2ec9e, whose frame pointer points at its CFA.
    let jit = 0x5000_0000;
    let fp_jit1 = 0x1000;
    let fp_jit2 = 0x1040;
    let fp_libc = 0x10a0;
    let stack = [
        (fp_jit1, fp_jit2),
        (fp_jit1 + 8, jit + 0x200),
        (fp_jit2, fp_libc),
        (fp_jit2 + 8, LIBC_BASE + 0x2ecce),
        (fp_libc - 8, LIBC_BASE + 0x60b5c),
        (fp_libc - 16, 0),
        (fp_libc + 32, 0),
        (fp_libc + 40, 0),
    ];
    let mut read_stack = stack_reader(&stack);
    let regs = UnwindRegsRiscv64::new(jit + 0x300, 0xff0, fp_jit1);

    let mut unwinder = libc_unwinder();
    unwinder.add_module(common::jit_module_with_frame_records(
        jit..jit + 0x1000,
        gimli::RiscV::S0,
        gimli::RiscV::RA,
    ));
    let (frames, result) = collect_frames(&unwinder, jit + 0x100, regs, &mut read_stack);
    assert_eq!(result, Ok(()));
    assert_eq!(
        frames,
        vec![
            FrameAddress::from_instruction_pointer(jit + 0x100),
            ret(jit + 0x200),
            ret(LIBC_BASE + 0x2ecce),
            ret(LIBC_BASE + 0x60b5c),
        ]
    );

    // Outside of every module, the native frame layout is used, which doesn't
    // match these frames.
    let unwinder = libc_unwinder();
    let (frames, result) = collect_frames(&unwinder, jit + 0x100, regs, &mut read_stack);
    assert!(result.is_err());
    assert_eq!(
        frames,
        vec![FrameAddress::from_instruction_pointer(jit + 0x100)]
    );
}
