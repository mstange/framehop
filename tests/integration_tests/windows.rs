use framehop::x86_64::*;
use framehop::{ExplicitModuleSectionInfo, FrameAddress, Module};

use super::common;

#[test]
fn test_failed_stack_read_is_not_cached_pe() {
    // One function at 0x1000..0x1100 whose prolog is push rbp; sub rsp, 16;
    // mov [rsp+8], r12. The saved r12 is not a pop, so no unwind rule can express it.
    let pdata = [0x1000u32, 0x1100, 0x2000]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let xdata = vec![
        1, 0x10, 4, 0, // version 1, 16 byte prolog, 4 unwind codes
        0x10, 0xc4, 1, 0, // UWOP_SAVE_NONVOL r12 at rsp + 8
        8, 0x12, // UWOP_ALLOC_SMALL 16
        4, 0x50, // UWOP_PUSH_NONVOL rbp
    ];
    let mut unwinder = UnwinderX86_64::new();
    unwinder.add_module(Module::new(
        "pe".to_string(),
        0x10000..0x20000,
        0x10000,
        ExplicitModuleSectionInfo {
            base_svma: 0,
            pdata: Some(pdata),
            xdata_svma: Some(0x2000..0x200c),
            xdata: Some(xdata),
            ..Default::default()
        },
    ));
    let mut cache = CacheX86_64::new();
    let address = FrameAddress::from_return_address(0x11021).unwrap();
    let stack = [
        (0x7008, 0xc0),   // r12
        (0x7010, 0x8000), // rbp
        (0x7018, 0xaaaa), // return address
        (0x9000, 0x9800), // what rbp points at, read as a frame record
        (0x9008, 0xbbbb),
    ];

    // The saved registers can't be read, so the frame is unwound with rbp.
    let mut regs = UnwindRegsX86_64::new(0x11020, 0x7000, 0x9000);
    let mut read_stack = common::stack_reader(&stack[3..]);
    let res = unwinder.unwind_frame(address, &mut regs, &mut cache, &mut read_stack);
    assert_eq!(res, Ok(FrameAddress::from_return_address(0xbbbb)));

    let mut regs = UnwindRegsX86_64::new(0x11020, 0x7000, 0x9000);
    let mut read_stack = common::stack_reader(&stack);
    let res = unwinder.unwind_frame(address, &mut regs, &mut cache, &mut read_stack);
    assert_eq!(res, Ok(FrameAddress::from_return_address(0xaaaa)));
    assert_eq!(regs.sp(), 0x7020);
    assert_eq!(regs.bp(), 0x8000);
}

#[test]
fn test_function_start_pe() {
    // Two functions, at 0x1000..0x1100 and 0x1200..0x1280, with a gap between them.
    let pdata = [0x1000u32, 0x1100, 0x2000, 0x1200, 0x1280, 0x2000]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let xdata = vec![1, 0, 0, 0]; // version 1, no prolog, no unwind codes
    let mut unwinder = UnwinderX86_64::new();
    unwinder.add_module(Module::new(
        "pe".to_string(),
        0x10000..0x20000,
        0x10000,
        ExplicitModuleSectionInfo {
            base_svma: 0,
            pdata: Some(pdata),
            xdata_svma: Some(0x2000..0x2004),
            xdata: Some(xdata),
            ..Default::default()
        },
    ));
    let ip = FrameAddress::from_instruction_pointer;
    assert_eq!(unwinder.function_start(ip(0x11000)), Some(0x11000));
    assert_eq!(unwinder.function_start(ip(0x110ff)), Some(0x11000));
    assert_eq!(unwinder.function_start(ip(0x11250)), Some(0x11200));
    // A return address after the last instruction of the first function.
    let return_address = FrameAddress::from_return_address(0x11100).unwrap();
    assert_eq!(unwinder.function_start(return_address), Some(0x11000));
    // Before the first function, and in the gap.
    assert_eq!(unwinder.function_start(ip(0x10fff)), None);
    assert_eq!(unwinder.function_start(ip(0x11100)), None);
}
