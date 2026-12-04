use std::{borrow::Cow, io::Read, ops::Range, path::Path};

use object::{Object, ObjectSection, ObjectSegment};

use framehop::*;

pub fn add_object<A: Arch>(unwinder: &mut Unwinder<A, Vec<u8>>, objpath: &Path, base_avma: u64) {
    let mut buf = Vec::new();
    let mut file = std::fs::File::open(objpath).unwrap();
    file.read_to_end(&mut buf).unwrap();

    let file = object::File::parse(&buf[..]).expect("Could not parse object file");

    struct Module<'a>(object::File<'a, &'a [u8]>);

    impl ModuleSectionInfo<Vec<u8>> for Module<'_> {
        fn base_svma(&self) -> u64 {
            relative_address_base(&self.0)
        }

        fn section_svma_range(&mut self, name: &[u8]) -> Option<Range<u64>> {
            let section = self.0.section_by_name_bytes(name)?;
            Some(section.address()..section.address() + section.size())
        }

        fn section_data(&mut self, name: &[u8]) -> Option<Vec<u8>> {
            match self.0.section_by_name_bytes(name) {
                Some(section) => section.data().ok().map(|data| data.to_owned()),
                None if name == b".debug_frame" => {
                    let section = self.0.section_by_name_bytes(b"__zdebug_frame")?;
                    get_uncompressed_section_data(&section).map(|d| d.into_owned())
                }
                None => None,
            }
        }

        fn segment_svma_range(&mut self, name: &[u8]) -> Option<Range<u64>> {
            let segment = self
                .0
                .segments()
                .find(|s| s.name_bytes() == Ok(Some(name)))?;
            Some(segment.address()..segment.address() + segment.size())
        }

        fn segment_data(&mut self, name: &[u8]) -> Option<Vec<u8>> {
            let segment = self
                .0
                .segments()
                .find(|s| s.name_bytes() == Ok(Some(name)))?;
            segment.data().ok().map(|data| data.to_owned())
        }
    }

    let module = framehop::Module::new(
        objpath.to_string_lossy().to_string(),
        base_avma..(base_avma + buf.len() as u64),
        base_avma,
        Module(file),
    );
    unwinder.add_module(module);
}

fn get_uncompressed_section_data<'a>(
    section: &impl object::ObjectSection<'a>,
) -> Option<Cow<'a, [u8]>> {
    let section_data = section.uncompressed_data().ok()?;

    // Make sure the data is actually decompressed.
    if section.name_bytes().ok()?.starts_with(b"__zdebug_")
        && section_data.starts_with(b"ZLIB\0\0\0\0")
    {
        // Object's built-in compressed section handling didn't detect this as a
        // compressed section. This happens on Go binaries which use compressed
        // sections like __zdebug_ranges, which is generally uncommon on macOS, so
        // object's mach-O parser doesn't handle them.
        // But we want to handle them.
        // Go stopped using zdebug sections for ELF files in https://github.com/golang/go/issues/50796
        // but still uses them for mach-O builds.
        let b = section_data.get(8..12)?;
        let uncompressed_size = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let compressed_bytes = &section_data[12..];

        let mut decompressed = Vec::with_capacity(uncompressed_size as usize);
        let mut decompress = flate2::Decompress::new(true);
        decompress
            .decompress_vec(
                compressed_bytes,
                &mut decompressed,
                flate2::FlushDecompress::Finish,
            )
            .ok()?;
        Some(Cow::Owned(decompressed))
    } else {
        Some(section_data)
    }
}

/// Relative addresses are u32 offsets which are relative to some "base address".
///
/// This function computes that base address. It is defined as follows:
///
///  - For Windows binaries, the base address is the "image base address".
///  - For mach-O binaries, the base address is the vmaddr of the __TEXT segment.
///  - For ELF binaries, the base address is zero.
///
/// Stand-alone mach-O dylibs usually have a base address of zero because their
/// __TEXT segment is at address zero.
///
/// In the following cases, the base address is usually non-zero:
///
///  - The "image base address" of Windows binaries is usually non-zero.
///  - mach-O executable files (not dylibs) usually have their __TEXT segment at
///    address 0x100000000.
///  - mach-O libraries in the dyld shared cache have a __TEXT segment at some
///    non-zero address in the cache.
pub fn relative_address_base<'data>(object_file: &impl object::Object<'data>) -> u64 {
    if let Some(text_segment) = object_file
        .segments()
        .find(|s| s.name() == Ok(Some("__TEXT")))
    {
        // This is a mach-O image. "Relative addresses" are relative to the
        // vmaddr of the __TEXT segment.
        return text_segment.address();
    }

    // For PE binaries, relative_address_base() returns the image base address.
    // Otherwise it returns zero. This gives regular ELF images a base address of zero,
    // which is what we want.
    object_file.relative_address_base()
}

/// A stack read function which maps the given addresses to values.
pub fn stack_reader(stack: &[(u64, u64)]) -> impl FnMut(u64) -> Result<u64, ()> + '_ {
    |addr| {
        stack
            .iter()
            .find(|(a, _)| *a == addr)
            .map(|(_, v)| *v)
            .ok_or(())
    }
}

/// Unwind with a new cache and return the frames, and how the walk ended.
pub fn collect_frames<A, F>(
    unwinder: &Unwinder<A, Vec<u8>>,
    pc: u64,
    regs: A::UnwindRegs,
    read_stack: &mut F,
) -> (Vec<FrameAddress>, Result<(), Error>)
where
    A: Arch,
    F: FnMut(u64) -> Result<u64, ()>,
{
    let mut cache = Cache::<A>::new();
    let mut iter = unwinder.iter_frames(pc, regs, &mut cache, read_stack);
    let mut frames = Vec::new();
    loop {
        match iter.next() {
            Ok(Some(frame)) => frames.push(frame),
            Ok(None) => return (frames, Ok(())),
            Err(err) => return (frames, Err(err)),
        }
    }
}

/// A module for JIT code at `avma_range` whose functions all keep a frame record
/// at fp: the caller's fp at fp, the return address at fp + 8, and the CFA at
/// fp + 16. This is the layout of SpiderMonkey's JIT code. The module's synthetic
/// `.eh_frame` has one FDE which covers the whole range.
pub fn jit_module_with_frame_records(
    avma_range: Range<u64>,
    fp: gimli::Register,
    ra: gimli::Register,
) -> Module<Vec<u8>> {
    use gimli::write::{
        Address, CallFrameInstruction, CommonInformationEntry, EhFrame, EndianVec,
        FrameDescriptionEntry, FrameTable,
    };

    let encoding = gimli::Encoding {
        format: gimli::Format::Dwarf32,
        version: 1,
        address_size: 8,
    };
    let len = avma_range.end - avma_range.start;
    let mut table = FrameTable::default();
    let mut cie = CommonInformationEntry::new(encoding, 1, -8, ra);
    cie.add_instruction(CallFrameInstruction::Cfa(fp, 16));
    cie.add_instruction(CallFrameInstruction::Offset(fp, -16));
    cie.add_instruction(CallFrameInstruction::Offset(ra, -8));
    let cie_id = table.add_cie(cie);
    table.add_fde(
        cie_id,
        FrameDescriptionEntry::new(Address::Constant(0), len as u32),
    );
    let mut eh_frame = EhFrame(EndianVec::new(gimli::LittleEndian));
    table.write_eh_frame(&mut eh_frame).unwrap();
    let eh_frame = eh_frame.0.into_vec();

    Module::new(
        "jit".to_string(),
        avma_range.clone(),
        avma_range.start,
        ExplicitModuleSectionInfo {
            base_svma: 0,
            text_svma: Some(0..len),
            eh_frame_svma: Some(len..len + eh_frame.len() as u64),
            eh_frame: Some(eh_frame),
            ..Default::default()
        },
    )
}

/// A module at `avma_range` whose CFA is read from the stack, at fp - 16. The return
/// address is at CFA - 8 and the caller's fp at CFA - 16. The CFA expression ends in
/// a DW_OP_nop so that it isn't turned into an unwind rule, and every step evaluates
/// the unwind information.
pub fn module_with_cfa_on_stack(
    avma_range: Range<u64>,
    fp: gimli::Register,
    ra: gimli::Register,
) -> Module<Vec<u8>> {
    use gimli::write::{
        Address, CallFrameInstruction, CommonInformationEntry, EhFrame, EndianVec, Expression,
        FrameDescriptionEntry, FrameTable,
    };

    let encoding = gimli::Encoding {
        format: gimli::Format::Dwarf32,
        version: 1,
        address_size: 8,
    };
    let len = avma_range.end - avma_range.start;
    let mut table = FrameTable::default();
    let mut cie = CommonInformationEntry::new(encoding, 1, -8, ra);
    // DW_OP_bregx fp -16; DW_OP_deref; DW_OP_nop
    let cfa = vec![0x92, fp.0 as u8, 0x70, 0x06, 0x96];
    cie.add_instruction(CallFrameInstruction::CfaExpression(Expression::raw(cfa)));
    cie.add_instruction(CallFrameInstruction::Offset(fp, -16));
    cie.add_instruction(CallFrameInstruction::Offset(ra, -8));
    let cie_id = table.add_cie(cie);
    table.add_fde(
        cie_id,
        FrameDescriptionEntry::new(Address::Constant(0), len as u32),
    );
    let mut eh_frame = EhFrame(EndianVec::new(gimli::LittleEndian));
    table.write_eh_frame(&mut eh_frame).unwrap();
    let eh_frame = eh_frame.0.into_vec();

    Module::new(
        "cfa_on_stack".to_string(),
        avma_range.clone(),
        avma_range.start,
        ExplicitModuleSectionInfo {
            base_svma: 0,
            text_svma: Some(0..len),
            eh_frame_svma: Some(len..len + eh_frame.len() as u64),
            eh_frame: Some(eh_frame),
            ..Default::default()
        },
    )
}
