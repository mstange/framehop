use core::ops::Deref;

use crate::{
    unwinder::UnwinderInternal, AllocationPolicy, Error, FrameAddress, MayAllocateDuringUnwind,
    Module, Unwinder,
};

use super::{CacheLr64, Lr64Arch, UnwindRegsLr64};

/// The unwinder for the CPU architecture `A`. Use the [`Unwinder`] trait for unwinding.
///
/// Type arguments:
///
///  - `D`: The type for unwind section data in the modules. See [`Module`].
/// -  `P`: The [`AllocationPolicy`].
pub struct UnwinderLr64<A, D, P = MayAllocateDuringUnwind>(UnwinderInternal<D, A, P>);

impl<A, D, P> Default for UnwinderLr64<A, D, P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A, D, P> Clone for UnwinderLr64<A, D, P> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<A, D, P> UnwinderLr64<A, D, P> {
    /// Create an unwinder for a process.
    pub fn new() -> Self {
        Self(UnwinderInternal::new())
    }
}

impl<A: Lr64Arch, D: Deref<Target = [u8]>, P: AllocationPolicy> Unwinder for UnwinderLr64<A, D, P> {
    type UnwindRegs = UnwindRegsLr64<A>;
    type Cache = CacheLr64<A, P>;
    type Module = Module<D>;

    fn add_module(&mut self, module: Module<D>) {
        self.0.add_module(module);
    }

    fn remove_module(&mut self, module_address_range_start: u64) {
        self.0.remove_module(module_address_range_start);
    }

    fn max_known_code_address(&self) -> u64 {
        self.0.max_known_code_address()
    }

    fn is_address_in_module(&self, address: u64) -> bool {
        self.0.is_address_in_module(address)
    }

    fn unwind_frame<F>(
        &self,
        address: FrameAddress,
        regs: &mut UnwindRegsLr64<A>,
        cache: &mut CacheLr64<A, P>,
        read_stack: &mut F,
    ) -> Result<Option<FrameAddress>, Error>
    where
        F: FnMut(u64) -> Result<u64, ()>,
    {
        self.0.unwind_frame(address, regs, &mut cache.0, read_stack)
    }

    fn unwind_frame_with_module<F>(
        module: Option<&Module<D>>,
        address: FrameAddress,
        regs: &mut UnwindRegsLr64<A>,
        cache: &mut CacheLr64<A, P>,
        read_stack: &mut F,
    ) -> Result<Option<FrameAddress>, Error>
    where
        F: FnMut(u64) -> Result<u64, ()>,
    {
        UnwinderInternal::<D, A, P>::unwind_frame_with_module(
            module,
            address,
            regs,
            &mut cache.0,
            read_stack,
        )
    }
}
