// SPDX-License-Identifier: GPL-2.0

//! VM implementations: [`RootVm`] owns guest memory, [`ForkedVm`] shares its
//! parent's memory copy-on-write. Both implement [`VmContext`].
//!
//! ```text
//! RootVm (owns memory)
//!   └── ForkedVm (COW from RootVm)
//!         └── ForkedVm (COW from parent ForkedVm)
//! ```
//!
//! The [`ParentVm`] and [`ForkableVm`] traits enable this hierarchy.

mod forked;
mod root;
mod traits;

pub use forked::{ForkedVm, ForkedVmError};
pub use root::{RootVm, RootVmError};
pub use traits::{ForkableVm, ParentVm};

#[cfg(test)]
mod tests {
    extern crate std;

    #[cfg(not(feature = "cargo"))]
    use super::super::prelude::*;
    use super::*;
    #[cfg(feature = "cargo")]
    use crate::prelude::*;

    use crate::test_mocks::{MockMachine, MockPage, MockVmcs};
    use crate::traits::NullInstructionCounter;
    use memory::{HostPhysAddr, VirtAddr};
    use std::cell::RefCell;
    use std::vec::Vec;

    const PAGE_SIZE: usize = 4096;

    /// Mock guest memory: contiguous virtual memory posing as physical pages.
    struct MockGuestMemory {
        data: Vec<u8>,
    }

    impl MockGuestMemory {
        fn new(size: usize) -> Self {
            Self {
                data: std::vec![0u8; size],
            }
        }
    }

    impl GuestMemory for MockGuestMemory {
        fn size(&self) -> usize {
            self.data.len()
        }

        fn virt_addr(&self) -> VirtAddr {
            VirtAddr::new(self.data.as_ptr() as u64)
        }

        fn page_phys_addr(&self, page_offset: usize) -> Option<HostPhysAddr> {
            if page_offset >= self.data.len() {
                return None;
            }
            // In tests, use virtual address as fake physical address
            let virt = self.data.as_ptr() as u64 + page_offset as u64;
            Some(HostPhysAddr::new(virt))
        }
    }

    /// Mock frame allocator for testing.
    struct MockFrameAllocator {
        next_addr: RefCell<u64>,
    }

    impl MockFrameAllocator {
        fn new() -> Self {
            Self {
                next_addr: RefCell::new(0x1_0000_0000), // Start at 4GB
            }
        }
    }

    #[derive(Debug)]
    struct MockAllocError;

    impl FrameAllocator for MockFrameAllocator {
        type Error = MockAllocError;
        type Frame = MockPage;

        fn allocate_frame(&mut self) -> Result<MockPage, Self::Error> {
            let page = MockPage::new();
            let addr = page.physical_address().as_u64();
            *self.next_addr.borrow_mut() = addr + PAGE_SIZE as u64;

            Ok(page)
        }

        fn frame_phys_addr(frame: &MockPage) -> HostPhysAddr {
            frame.physical_address()
        }

        fn phys_to_virt(&self, phys: HostPhysAddr) -> *mut u8 {
            // MockPage's physical_address() is its data pointer.
            phys.as_u64() as *mut u8
        }
    }

    impl CowAllocator<MockPage> for MockFrameAllocator {
        fn allocate_cow_page(&mut self) -> Result<MockPage, Self::Error> {
            Ok(MockPage::new())
        }
    }

    #[test]
    fn test_rootvm_creation() {
        let vmcs = MockVmcs::new();
        let memory = MockGuestMemory::new(0x10000);
        let machine = MockMachine;
        let mut allocator = MockFrameAllocator::new();
        let exit_handler_rip = 0xDEAD_BEEF_0000;
        let vm = RootVm::new(
            vmcs,
            memory,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
            DEFAULT_TSC_FREQUENCY,
        )
        .expect("VM creation should succeed");

        assert_eq!(vm.state.gprs.rax, 0);
        assert_eq!(vm.state.gprs.rcx, 0);
        assert_eq!(vm.memory.size(), 0x10000);
        assert_ne!(vm.state.msr_bitmap.physical_address().as_u64(), 0);
        assert_eq!(vm.state.last_instruction_count, 0);
    }

    #[test]
    fn test_rootvm_gpr_access() {
        let vmcs = MockVmcs::new();
        let memory = MockGuestMemory::new(0x1000);
        let machine = MockMachine;
        let mut allocator = MockFrameAllocator::new();
        let exit_handler_rip = 0xDEAD_BEEF_0000;
        let mut vm = RootVm::new(
            vmcs,
            memory,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
            DEFAULT_TSC_FREQUENCY,
        )
        .expect("VM creation should succeed");

        vm.state.gprs.rax = 0x1234;
        vm.state.gprs.rbx = 0x5678;

        assert_eq!(vm.state.gprs.rax, 0x1234);
        assert_eq!(vm.state.gprs.rbx, 0x5678);
    }

    #[test]
    fn test_rootvm_vmcs_access() {
        let vmcs = MockVmcs::new();
        let memory = MockGuestMemory::new(0x1000);
        let machine = MockMachine;
        let mut allocator = MockFrameAllocator::new();
        let exit_handler_rip = 0xDEAD_BEEF_0000;
        let vm = RootVm::new(
            vmcs,
            memory,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
            DEFAULT_TSC_FREQUENCY,
        )
        .expect("VM creation should succeed");

        let vmcs_ref = &vm.state.vmcs;
        vmcs_ref.set_field32(crate::VmcsField32::VmExitReason, 10);
        assert_eq!(
            vmcs_ref.get_field32(crate::VmcsField32::VmExitReason),
            Some(10)
        );
    }

    #[test]
    fn test_rootvm_guest_memory_read_write() {
        let vmcs = MockVmcs::new();
        let memory = MockGuestMemory::new(0x10000);
        let machine = MockMachine;
        let mut allocator = MockFrameAllocator::new();
        let exit_handler_rip = 0xDEAD_BEEF_0000;
        let mut vm = RootVm::new(
            vmcs,
            memory,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
            DEFAULT_TSC_FREQUENCY,
        )
        .expect("VM creation should succeed");

        let data = [0xDE, 0xAD, 0xBE, 0xEF];
        let result = vm.write_guest_memory(GuestPhysAddr::new(0x1000), &data);
        assert!(result.is_ok());

        let mut buf = [0u8; 4];
        let result = vm.read_guest_memory(GuestPhysAddr::new(0x1000), &mut buf);
        assert!(result.is_ok());
        assert_eq!(buf, data);
    }

    #[test]
    fn test_rootvm_guest_memory_out_of_range() {
        let vmcs = MockVmcs::new();
        let memory = MockGuestMemory::new(0x1000); // 4KB
        let machine = MockMachine;
        let mut allocator = MockFrameAllocator::new();
        let exit_handler_rip = 0xDEAD_BEEF_0000;
        let mut vm = RootVm::new(
            vmcs,
            memory,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
            DEFAULT_TSC_FREQUENCY,
        )
        .expect("VM creation should succeed");

        let data = [0u8; 4];
        let result = vm.write_guest_memory(GuestPhysAddr::new(0x1000), &data);
        assert!(matches!(result, Err(MemoryError::OutOfRange)));

        let mut buf = [0u8; 4];
        let result = vm.read_guest_memory(GuestPhysAddr::new(0xFFF), &mut buf);
        assert!(matches!(result, Err(MemoryError::OutOfRange)));
    }

    #[test]
    fn test_rootvm_guest_memory_boundary() {
        let vmcs = MockVmcs::new();
        let memory = MockGuestMemory::new(0x1000); // 4KB
        let machine = MockMachine;
        let mut allocator = MockFrameAllocator::new();
        let exit_handler_rip = 0xDEAD_BEEF_0000;
        let mut vm = RootVm::new(
            vmcs,
            memory,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
            DEFAULT_TSC_FREQUENCY,
        )
        .expect("VM creation should succeed");

        let data = [0x11, 0x22, 0x33, 0x44];
        let result = vm.write_guest_memory(GuestPhysAddr::new(0xFFC), &data);
        assert!(result.is_ok());

        let mut buf = [0u8; 4];
        let result = vm.read_guest_memory(GuestPhysAddr::new(0xFFC), &mut buf);
        assert!(result.is_ok());
        assert_eq!(buf, data);
    }

    #[test]
    fn test_rootvm_eptp() {
        let vmcs = MockVmcs::new();
        let memory = MockGuestMemory::new(0x1000);
        let machine = MockMachine;
        let mut allocator = MockFrameAllocator::new();
        let exit_handler_rip = 0xDEAD_BEEF_0000;
        let vm = RootVm::new(
            vmcs,
            memory,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
            DEFAULT_TSC_FREQUENCY,
        )
        .expect("VM creation should succeed");

        // EPTP should be non-zero (contains PML4 address + control bits)
        let eptp = vm.state.ept.eptp();
        assert_ne!(eptp, 0);

        // Check memory type bits (should be WB = 6)
        assert_eq!(eptp & 0x7, 6);

        // Check page walk length (should be 3 for 4-level)
        assert_eq!((eptp >> 3) & 0x7, 3);
    }

    // =========================================================================
    // ForkedVm tests
    // =========================================================================

    /// Helper to create a RootVm for forking tests.
    fn create_test_root_vm() -> (
        RootVm<MockVmcs, MockGuestMemory, NullInstructionCounter>,
        MockFrameAllocator,
    ) {
        let vmcs = MockVmcs::new();
        let memory = MockGuestMemory::new(0x10000); // 64KB
        let machine = MockMachine;
        let mut allocator = MockFrameAllocator::new();
        let exit_handler_rip = 0xDEAD_BEEF_0000;

        let vm = RootVm::new(
            vmcs,
            memory,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
            DEFAULT_TSC_FREQUENCY,
        )
        .expect("RootVm creation should succeed");

        (vm, allocator)
    }

    #[test]
    fn test_forkedvm_creation() {
        let (root, mut allocator) = create_test_root_vm();
        let machine = MockMachine;
        let exit_handler_rip = 0xDEAD_BEEF_0000;

        let forked = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &root,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
        )
        .expect("ForkedVm creation should succeed");

        assert_eq!(forked.children_count(), 0);

        assert!(forked.cow_pages.is_empty());

        assert_eq!(root.children_count(), 1);
    }

    #[test]
    fn test_forkedvm_reads_from_parent() {
        let (mut root, mut allocator) = create_test_root_vm();
        let machine = MockMachine;
        let exit_handler_rip = 0xDEAD_BEEF_0000;

        let test_data = [0xDE, 0xAD, 0xBE, 0xEF];
        root.write_guest_memory(GuestPhysAddr::new(0x1000), &test_data)
            .expect("Write to root should succeed");

        let forked = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &root,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
        )
        .expect("ForkedVm creation should succeed");

        // Read from forked - should see parent's data
        let mut buf = [0u8; 4];
        forked
            .read_guest_memory(GuestPhysAddr::new(0x1000), &mut buf)
            .expect("Read from forked should succeed");
        assert_eq!(buf, test_data);
    }

    #[test]
    fn test_forkedvm_cow_fault_creates_page() {
        let (mut root, mut allocator) = create_test_root_vm();
        let machine = MockMachine;
        let exit_handler_rip = 0xDEAD_BEEF_0000;

        let original_data = [0x11, 0x22, 0x33, 0x44];
        root.write_guest_memory(GuestPhysAddr::new(0x1000), &original_data)
            .expect("Write to root should succeed");

        let mut forked = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &root,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
        )
        .expect("ForkedVm creation should succeed");

        assert!(forked.cow_pages.is_empty());

        let result = forked.handle_cow_fault(GuestPhysAddr::new(0x1000), &mut allocator);
        assert!(result.is_some());

        assert_eq!(forked.cow_pages.len(), 1);

        // Should be able to read the data (copied from parent)
        let mut buf = [0u8; 4];
        forked
            .read_guest_memory(GuestPhysAddr::new(0x1000), &mut buf)
            .expect("Read after COW should succeed");
        assert_eq!(buf, original_data);
    }

    #[test]
    fn test_forkedvm_memory_isolation() {
        let (mut root, mut allocator) = create_test_root_vm();
        let machine = MockMachine;
        let exit_handler_rip = 0xDEAD_BEEF_0000;

        let original_data = [0xAA, 0xBB, 0xCC, 0xDD];
        root.write_guest_memory(GuestPhysAddr::new(0x2000), &original_data)
            .expect("Write to root should succeed");

        let mut forked = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &root,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
        )
        .expect("ForkedVm creation should succeed");

        // Trigger COW fault and write different data in fork
        forked
            .handle_cow_fault(GuestPhysAddr::new(0x2000), &mut allocator)
            .expect("COW fault should succeed");

        let new_data = [0x11, 0x22, 0x33, 0x44];
        forked
            .write_guest_memory(GuestPhysAddr::new(0x2000), &new_data)
            .expect("Write to forked should succeed");

        // Forked VM should see new data
        let mut fork_buf = [0u8; 4];
        forked
            .read_guest_memory(GuestPhysAddr::new(0x2000), &mut fork_buf)
            .expect("Read from forked should succeed");
        assert_eq!(fork_buf, new_data);

        // Root should still have original data
        let mut root_buf = [0u8; 4];
        root.read_guest_memory(GuestPhysAddr::new(0x2000), &mut root_buf)
            .expect("Read from root should succeed");
        assert_eq!(root_buf, original_data);
    }

    /// A root holding `[0x11; 4]` at 0x1000 and 0x2000.
    fn root_with_two_pages() -> (
        RootVm<MockVmcs, MockGuestMemory, NullInstructionCounter>,
        MockFrameAllocator,
    ) {
        let (mut root, allocator) = create_test_root_vm();
        for gpa in [0x1000, 0x2000] {
            root.write_guest_memory(GuestPhysAddr::new(gpa), &[0x11; 4])
                .expect("Write to root should succeed");
        }
        (root, allocator)
    }

    /// A fork of `root` with its own copies of 0x1000 and 0x2000. `root` must
    /// not move while the fork lives.
    fn fork_with_copied_pages(
        root: &RootVm<MockVmcs, MockGuestMemory, NullInstructionCounter>,
        allocator: &mut MockFrameAllocator,
    ) -> ForkedVm<MockVmcs, MockPage, NullInstructionCounter> {
        let mut forked = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            root,
            &MockMachine,
            allocator,
            0xDEAD_BEEF_0000,
            NullInstructionCounter,
        )
        .expect("ForkedVm creation should succeed");
        for gpa in [0x1000, 0x2000] {
            forked
                .handle_cow_fault(GuestPhysAddr::new(gpa), allocator)
                .expect("COW fault should succeed");
        }
        forked
    }

    fn read4(vm: &ForkedVm<MockVmcs, MockPage, NullInstructionCounter>, gpa: u64) -> [u8; 4] {
        let mut buf = [0u8; 4];
        vm.read_guest_memory(GuestPhysAddr::new(gpa), &mut buf)
            .expect("Read from forked should succeed");
        buf
    }

    #[test]
    fn test_forkedvm_reset_restores_parent_memory() {
        let (root, mut allocator) = root_with_two_pages();
        let mut forked = fork_with_copied_pages(&root, &mut allocator);
        forked
            .write_guest_memory(GuestPhysAddr::new(0x1000), &[0x22; 4])
            .expect("Write to forked should succeed");

        forked
            .reset_from_parent(
                &root,
                &MockMachine,
                &mut allocator,
                0xDEAD_BEEF_0000,
                NullInstructionCounter,
            )
            .expect("Reset should succeed");

        assert_eq!(read4(&forked, 0x1000), [0x11; 4]);
        // The copies stay, so the next writes to them take no fault.
        assert_eq!(forked.cow_pages.len(), 2);
        assert!(ForkableVm::can_run(&forked));
        assert_eq!(root.children_count(), 1);
    }

    #[test]
    fn test_forkedvm_reset_with_dirty_flags_copies_back_host_writes() {
        let (root, mut allocator) = root_with_two_pages();
        let mut forked = fork_with_copied_pages(&root, &mut allocator);
        forked.state.ept.enable_accessed_dirty();
        // A hypervisor write leaves the EPT dirty flag clear; the reset must
        // still copy the page back.
        forked
            .write_guest_memory(GuestPhysAddr::new(0x1000), &[0x22; 4])
            .expect("Write to forked should succeed");
        // A change no dirty flag or log saw is left alone, which shows the
        // reset copied back only flagged and logged pages.
        let page = forked.cow_pages.get(GuestPhysAddr::new(0x2000)).unwrap();
        // SAFETY: the page is this fork's own 4KB copy.
        unsafe { *(Page::virtual_address(page).as_u64() as *mut u8) = 0x33 };

        forked
            .reset_from_parent(
                &root,
                &MockMachine,
                &mut allocator,
                0xDEAD_BEEF_0000,
                NullInstructionCounter,
            )
            .expect("Reset should succeed");

        assert_eq!(read4(&forked, 0x1000), [0x11; 4]);
        assert_eq!(read4(&forked, 0x2000), [0x33, 0x11, 0x11, 0x11]);
    }

    /// Overwrite the first byte of `vm`'s own copy of `gpa` behind the EPT
    /// dirty flags' and the host-write log's back, so only a reset that copies
    /// back every page restores it.
    fn write_unseen(vm: &ForkedVm<MockVmcs, MockPage, NullInstructionCounter>, gpa: u64) {
        let page = vm.cow_pages.get(GuestPhysAddr::new(gpa)).unwrap();
        // SAFETY: the page is the fork's own 4KB copy.
        unsafe { *(Page::virtual_address(page).as_u64() as *mut u8) = 0x33 };
    }

    fn reset(
        vm: &mut ForkedVm<MockVmcs, MockPage, NullInstructionCounter>,
        root: &RootVm<MockVmcs, MockGuestMemory, NullInstructionCounter>,
        allocator: &mut MockFrameAllocator,
    ) {
        vm.reset_from_parent(
            root,
            &MockMachine,
            allocator,
            0xDEAD_BEEF_0000,
            NullInstructionCounter,
        )
        .expect("Reset should succeed");
    }

    /// Stand in for the guest writing `gpa`: change the fork's copy and set
    /// the page's EPT dirty flag, as the processor would.
    fn guest_write(
        vm: &mut ForkedVm<MockVmcs, MockPage, NullInstructionCounter>,
        allocator: &MockFrameAllocator,
        gpa: u64,
    ) {
        write_unseen(vm, gpa);
        let entry = vm
            .state
            .ept
            .leaf_mut(allocator, GuestPhysAddr::new(gpa))
            .unwrap();
        // SAFETY: EptEntry is a transparent u64; bit 9 is the dirty flag.
        unsafe { *core::ptr::from_mut(entry).cast::<u64>() |= 1 << 9 };
    }

    #[test]
    fn test_forkedvm_reset_scans_pages_copied_since_the_last_reset() {
        let (root, mut allocator) = root_with_two_pages();
        let mut forked = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &root,
            &MockMachine,
            &mut allocator,
            0xDEAD_BEEF_0000,
            NullInstructionCounter,
        )
        .expect("ForkedVm creation should succeed");
        forked
            .handle_cow_fault(GuestPhysAddr::new(0x1000), &mut allocator)
            .expect("COW fault should succeed");
        forked.state.ept.enable_accessed_dirty();
        reset(&mut forked, &root, &mut allocator);

        forked
            .handle_cow_fault(GuestPhysAddr::new(0x2000), &mut allocator)
            .expect("COW fault should succeed");
        guest_write(&mut forked, &allocator, 0x2000);
        write_unseen(&forked, 0x1000);
        reset(&mut forked, &root, &mut allocator);

        assert_eq!(read4(&forked, 0x2000), [0x11; 4]);
        // Clean and unlogged, so a dirty-only reset leaves it.
        assert_eq!(read4(&forked, 0x1000)[0], 0x33);
    }

    #[test]
    fn test_forkedvm_reset_rebuilds_its_page_list_after_the_new_page_log_overflows() {
        let pages = forked::NEW_PAGE_LOG_CAPACITY + 2;
        let mut allocator = MockFrameAllocator::new();
        let root = RootVm::<MockVmcs, MockGuestMemory, NullInstructionCounter>::new(
            MockVmcs::new(),
            MockGuestMemory::new(pages * 4096),
            &MockMachine,
            &mut allocator,
            0xDEAD_BEEF_0000,
            NullInstructionCounter,
            DEFAULT_TSC_FREQUENCY,
        )
        .expect("RootVm creation should succeed");
        let mut forked = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &root,
            &MockMachine,
            &mut allocator,
            0xDEAD_BEEF_0000,
            NullInstructionCounter,
        )
        .expect("ForkedVm creation should succeed");
        forked.state.ept.enable_accessed_dirty();
        for page in 0..pages as u64 {
            forked
                .handle_cow_fault(GuestPhysAddr::new(page * 4096), &mut allocator)
                .expect("COW fault should succeed");
        }
        let first = 0;
        let last = (pages as u64 - 1) * 4096;
        guest_write(&mut forked, &allocator, first);
        guest_write(&mut forked, &allocator, last);

        reset(&mut forked, &root, &mut allocator);
        assert_eq!(read4(&forked, first), [0; 4]);
        assert_eq!(read4(&forked, last), [0; 4]);

        // The rebuilt list still covers every page.
        guest_write(&mut forked, &allocator, last);
        reset(&mut forked, &root, &mut allocator);
        assert_eq!(read4(&forked, last), [0; 4]);
    }

    #[test]
    fn test_forkedvm_host_write_log_holds_each_page_once() {
        let (root, mut allocator) = root_with_two_pages();
        let mut forked = fork_with_copied_pages(&root, &mut allocator);
        forked
            .handle_cow_fault(GuestPhysAddr::new(0x3000), &mut allocator)
            .expect("COW fault should succeed");
        forked.state.ept.enable_accessed_dirty();
        // More writes than the log holds, to only two pages.
        for i in 0..=forked::HOST_WRITE_LOG_CAPACITY {
            let gpa = if i % 2 == 0 { 0x1000 } else { 0x2000 };
            forked
                .write_guest_memory(GuestPhysAddr::new(gpa), &[0x22; 4])
                .expect("Write to forked should succeed");
        }
        write_unseen(&forked, 0x3000);

        reset(&mut forked, &root, &mut allocator);

        assert_eq!(read4(&forked, 0x1000), [0x11; 4]);
        assert_eq!(read4(&forked, 0x2000), [0x11; 4]);
        // The log didn't overflow, so the reset didn't copy every page back.
        assert_eq!(read4(&forked, 0x3000)[0], 0x33);
    }

    #[test]
    fn test_forkedvm_reset_copies_everything_after_the_host_write_log_overflows() {
        let logged = forked::HOST_WRITE_LOG_CAPACITY + 1;
        let mut allocator = MockFrameAllocator::new();
        let root = RootVm::<MockVmcs, MockGuestMemory, NullInstructionCounter>::new(
            MockVmcs::new(),
            MockGuestMemory::new((logged + 1) * 4096),
            &MockMachine,
            &mut allocator,
            0xDEAD_BEEF_0000,
            NullInstructionCounter,
            DEFAULT_TSC_FREQUENCY,
        )
        .expect("RootVm creation should succeed");
        let mut forked = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &root,
            &MockMachine,
            &mut allocator,
            0xDEAD_BEEF_0000,
            NullInstructionCounter,
        )
        .expect("ForkedVm creation should succeed");
        forked.state.ept.enable_accessed_dirty();
        for page in 0..=logged as u64 {
            forked
                .handle_cow_fault(GuestPhysAddr::new(page * 4096), &mut allocator)
                .expect("COW fault should succeed");
        }
        for page in 0..logged as u64 {
            forked
                .write_guest_memory(GuestPhysAddr::new(page * 4096), &[0x22; 4])
                .expect("Write to forked should succeed");
        }
        let unlogged = logged as u64 * 4096;
        write_unseen(&forked, unlogged);

        reset(&mut forked, &root, &mut allocator);
        assert_eq!(read4(&forked, 0), [0; 4]);
        assert_eq!(read4(&forked, unlogged), [0; 4]);

        // The overflow is cleared, so the next reset copies only logged pages.
        forked
            .write_guest_memory(GuestPhysAddr::new(0), &[0x22; 4])
            .expect("Write to forked should succeed");
        write_unseen(&forked, unlogged);
        reset(&mut forked, &root, &mut allocator);
        assert_eq!(read4(&forked, 0), [0; 4]);
        assert_eq!(read4(&forked, unlogged)[0], 0x33);
    }

    #[test]
    fn test_forkedvm_reset_rejects_another_parent() {
        let (root, mut allocator) = root_with_two_pages();
        let mut forked = fork_with_copied_pages(&root, &mut allocator);
        let (other, _) = create_test_root_vm();

        let result = forked.reset_from_parent(
            &other,
            &MockMachine,
            &mut allocator,
            0xDEAD_BEEF_0000,
            NullInstructionCounter,
        );

        assert!(matches!(result, Err(ForkedVmError::NotParent)));
        assert!(ForkableVm::can_run(&forked));
    }

    #[test]
    fn test_forkedvm_nested_fork() {
        let (mut root, mut allocator) = create_test_root_vm();
        let machine = MockMachine;
        let exit_handler_rip = 0xDEAD_BEEF_0000;

        let root_data = [0x10, 0x20, 0x30, 0x40];
        root.write_guest_memory(GuestPhysAddr::new(0x3000), &root_data)
            .expect("Write to root should succeed");

        let mut fork1 = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &root,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
        )
        .expect("First fork should succeed");

        fork1
            .handle_cow_fault(GuestPhysAddr::new(0x3000), &mut allocator)
            .expect("COW fault in fork1 should succeed");
        let fork1_data = [0xA1, 0xB2, 0xC3, 0xD4];
        fork1
            .write_guest_memory(GuestPhysAddr::new(0x3000), &fork1_data)
            .expect("Write to fork1 should succeed");

        // Nested fork from fork1
        let fork2 = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &fork1,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
        )
        .expect("Nested fork should succeed");

        // fork2 should see fork1's modified data (via COW chain)
        let mut fork2_buf = [0u8; 4];
        fork2
            .read_guest_memory(GuestPhysAddr::new(0x3000), &mut fork2_buf)
            .expect("Read from fork2 should succeed");
        assert_eq!(fork2_buf, fork1_data);

        assert_eq!(fork1.children_count(), 1);

        assert_eq!(root.children_count(), 1);
    }

    #[test]
    fn test_forkedvm_nested_fork_unmodified_page() {
        let (mut root, mut allocator) = create_test_root_vm();
        let machine = MockMachine;
        let exit_handler_rip = 0xDEAD_BEEF_0000;

        // Write data to root at different pages
        let page1_data = [0x11, 0x11, 0x11, 0x11];
        let page2_data = [0x22, 0x22, 0x22, 0x22];
        root.write_guest_memory(GuestPhysAddr::new(0x0000), &page1_data)
            .expect("Write page1 to root");
        root.write_guest_memory(GuestPhysAddr::new(0x1000), &page2_data)
            .expect("Write page2 to root");

        // First fork - only modifies page1
        let mut fork1 = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &root,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
        )
        .expect("First fork should succeed");

        fork1
            .handle_cow_fault(GuestPhysAddr::new(0x0000), &mut allocator)
            .expect("COW fault");
        let modified = [0xFF, 0xFF, 0xFF, 0xFF];
        fork1
            .write_guest_memory(GuestPhysAddr::new(0x0000), &modified)
            .expect("Write to fork1");

        let fork2 = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &fork1,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
        )
        .expect("Nested fork should succeed");

        // fork2 reads modified page from fork1
        let mut buf = [0u8; 4];
        fork2
            .read_guest_memory(GuestPhysAddr::new(0x0000), &mut buf)
            .expect("Read");
        assert_eq!(buf, modified);

        // fork2 reads unmodified page from root (via fork1 -> root chain)
        fork2
            .read_guest_memory(GuestPhysAddr::new(0x1000), &mut buf)
            .expect("Read");
        assert_eq!(buf, page2_data);
    }

    #[test]
    fn test_forkedvm_children_count_tracking() {
        let (root, mut allocator) = create_test_root_vm();
        let machine = MockMachine;
        let exit_handler_rip = 0xDEAD_BEEF_0000;

        assert_eq!(root.children_count(), 0);

        let fork1 = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &root,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
        )
        .expect("Fork should succeed");
        assert_eq!(root.children_count(), 1);

        let fork2 = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &root,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
        )
        .expect("Fork should succeed");
        assert_eq!(root.children_count(), 2);

        drop(fork1);
        assert_eq!(root.children_count(), 1);

        drop(fork2);
        assert_eq!(root.children_count(), 0);
    }

    #[test]
    fn test_forkedvm_state_copied_from_parent() {
        let (mut root, mut allocator) = create_test_root_vm();
        let machine = MockMachine;
        let exit_handler_rip = 0xDEAD_BEEF_0000;

        root.state.gprs.rax = 0x1234567890ABCDEF;
        root.state.gprs.rbx = 0xFEDCBA0987654321;
        root.state.emulated_tsc = 12345678;

        let forked = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &root,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
        )
        .expect("Fork should succeed");

        assert_eq!(forked.state.gprs.rax, 0x1234567890ABCDEF);
        assert_eq!(forked.state.gprs.rbx, 0xFEDCBA0987654321);
        assert_eq!(forked.state.emulated_tsc, 12345678);
    }

    #[test]
    fn test_forkedvm_state_isolation() {
        let (mut root, mut allocator) = create_test_root_vm();
        let machine = MockMachine;
        let exit_handler_rip = 0xDEAD_BEEF_0000;

        root.state.gprs.rax = 100;

        let mut forked = ForkedVm::<MockVmcs, MockPage, NullInstructionCounter>::new(
            &root,
            &machine,
            &mut allocator,
            exit_handler_rip,
            NullInstructionCounter,
        )
        .expect("Fork should succeed");

        forked.state.gprs.rax = 200;

        assert_eq!(root.state.gprs.rax, 100);
        assert_eq!(forked.state.gprs.rax, 200);
    }
}
