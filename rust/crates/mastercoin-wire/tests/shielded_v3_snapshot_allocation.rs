//! Measures what `SettlementRegistryV3::from_bytes` asks the allocator for.
//!
//! An `is_err()` check cannot see an oversized allocation: where the operating system
//! overcommits memory, the old code returned a normal error after requesting 137 GB. This file
//! holds a single test because the counter is global to the process.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use mastercoin_wire::shielded_v3_settlement::SettlementRegistryV3;

struct LargestRequest;

static LARGEST: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is passed unchanged to the system allocator.
unsafe impl GlobalAlloc for LargestRequest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LARGEST.fetch_max(layout.size(), Ordering::SeqCst);
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOCATOR: LargestRequest = LargestRequest;

#[test]
fn hostile_counts_do_not_cause_large_allocations() {
    let header = SettlementRegistryV3::new().to_bytes();
    let prefix = &header[..header.len() - 4]; // everything before the record count
    let max = u32::MAX.to_be_bytes();
    let one = 1u32.to_be_bytes();
    let zero = [0u8; 4];
    let sighash = [0xaa; 32];
    let padding = [0u8; 64];

    let cases: [(&str, Vec<&[u8]>); 4] = [
        ("records", vec![&max, &padding]),
        ("nullifiers", vec![&one, &sighash, &max, &padding]),
        ("leaves", vec![&one, &sighash, &zero, &max, &padding]),
        (
            "outputs",
            vec![&one, &sighash, &zero, &zero, &max, &padding],
        ),
    ];
    for (count, parts) in cases {
        let snapshot = [prefix, parts.concat().as_slice()].concat();
        LARGEST.store(0, Ordering::SeqCst);
        let result = SettlementRegistryV3::from_bytes(&snapshot);
        let largest = LARGEST.load(Ordering::SeqCst);
        assert!(result.is_err(), "{count}");
        assert!(largest < 64 * 1024, "{count}: requested {largest} bytes");
    }
}
