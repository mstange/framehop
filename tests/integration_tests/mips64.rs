use std::path::Path;

use framehop::mips64::*;
use framehop::{Error, FrameAddress};

use super::common::{self, collect_frames, stack_reader};

const LIBC_BASE: u64 = 0x7f00_0000_0000;

/// Debian bookworm's glibc 2.36 (libc6_2.36-9+deb12u14_mips64el.deb), built for
/// mips64r2, where calls have a delay slot and return to the call plus 8.
fn libc_unwinder() -> UnwinderMips64<Vec<u8>> {
    let mut unwinder = UnwinderMips64::new();
    common::add_object(
        &mut unwinder,
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/linux/mips64/libc.so.6"),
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
    //   called from the function at 0x69410, which sets up a frame pointer:
    //     daddiu $sp, $sp, -0xb0; ...; sd $fp, 0xa0($sp); move $fp, $sp; ...
    //     sd $ra, 0xa8($sp); ...; 0x694fc: jalr $25; (delay slot); 0x69504: ...
    //     CFI: CFA = fp + 176, ra at CFA - 8, fp at CFA - 16
    //   called from puts, after `jalr $25` at 0x9e274:
    //     CFI: CFA = sp + 80, ra at CFA - 8. puts doesn't save fp.
    //   called from __thread_start, after `jalr $25` at 0x143078, whose CFI marks
    //   ra as undefined: the thread's stack ends here.
    let fp1 = 0x1000;
    let stack = [
        (fp1 + 168, LIBC_BASE + 0x9e27c),
        (fp1 + 160, 0x5555),
        (fp1 + 176 + 72, LIBC_BASE + 0x143080),
    ];
    let mut read_stack = stack_reader(&stack);
    let unwinder = libc_unwinder();
    let regs = UnwindRegsMips64::new(LIBC_BASE + 0x69504, 0x1000, fp1);
    let (frames, result) = collect_frames(&unwinder, LIBC_BASE + 0x9e240, regs, &mut read_stack);
    assert_eq!(result, Ok(()));
    assert_eq!(
        frames,
        vec![
            FrameAddress::from_instruction_pointer(LIBC_BASE + 0x9e240),
            ret(LIBC_BASE + 0x69504),
            ret(LIBC_BASE + 0x9e27c),
            ret(LIBC_BASE + 0x143080),
        ]
    );
}

#[test]
fn test_libc_rules() {
    let unwinder = libc_unwinder();
    let mut cache = CacheMips64::new();

    // puts, after `daddiu $sp, $sp, -0x50; ...; sd $ra, 0x48($sp)`.
    let stack = [(0x1000 + 72, LIBC_BASE + 0x69504)];
    let mut read_stack = stack_reader(&stack);
    let mut regs = UnwindRegsMips64::new(0x1234, 0x1000, 0x7777);
    let res = unwinder.unwind_frame(
        FrameAddress::from_instruction_pointer(LIBC_BASE + 0x9e300),
        &mut regs,
        &mut cache,
        &mut read_stack,
    );
    assert_eq!(res, Ok(Some(ret(LIBC_BASE + 0x69504))));
    assert_eq!((regs.sp(), regs.fp()), (0x1000 + 80, 0x7777));

    // The function at 0x69410, after `move $fp, $sp` and before `sd $ra, 0xa8($sp)`.
    // The CFA is already fp + 176, and ra still holds the return address.
    let stack = [(0x1000 + 160, 0x5555)];
    let mut read_stack = stack_reader(&stack);
    let mut regs = UnwindRegsMips64::new(LIBC_BASE + 0x9e27c, 0x1000, 0x1000);
    let res = unwinder.unwind_frame(
        FrameAddress::from_instruction_pointer(LIBC_BASE + 0x69440),
        &mut regs,
        &mut cache,
        &mut read_stack,
    );
    assert_eq!(res, Ok(Some(ret(LIBC_BASE + 0x9e27c))));
    assert_eq!((regs.sp(), regs.fp()), (0x1000 + 176, 0x5555));
}

#[test]
fn test_no_frame_pointer_chasing_without_cfi() {
    // puts, after `sd $ra, 0x48($sp)`, returns into abort, which has no CFI. The
    // stack holds a caller fp and ra at fp - 16 and fp - 8, the native layout on
    // riscv64 and loongarch64. mips64 code doesn't keep them there, so unwinding
    // must stop instead of using them.
    let sp = 0x1000;
    let fp = 0x1100;
    let stack = [
        (sp + 72, LIBC_BASE + 0x4abd0),
        (fp - 16, 0x1200),
        (fp - 8, LIBC_BASE + 0x9e27c),
    ];
    let unwinder = libc_unwinder();

    let mut read_stack = stack_reader(&stack);
    let regs = UnwindRegsMips64::new(0x1234, sp, fp);
    let (frames, result) = collect_frames(&unwinder, LIBC_BASE + 0x9e300, regs, &mut read_stack);
    assert_eq!(
        frames,
        vec![
            FrameAddress::from_instruction_pointer(LIBC_BASE + 0x9e300),
            ret(LIBC_BASE + 0x4abd0),
        ]
    );
    assert_eq!(result, Err(Error::DidNotAdvance));

    // As the first frame, abort's return address is assumed to be in ra.
    let mut read_stack = stack_reader(&stack);
    let mut regs = UnwindRegsMips64::new(LIBC_BASE + 0x69504, sp, fp);
    let mut cache = CacheMips64::new();
    let res = unwinder.unwind_frame(
        FrameAddress::from_instruction_pointer(LIBC_BASE + 0x4abc4),
        &mut regs,
        &mut cache,
        &mut read_stack,
    );
    assert_eq!(res, Ok(Some(ret(LIBC_BASE + 0x69504))));
}
