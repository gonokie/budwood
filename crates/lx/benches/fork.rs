//! The cost of `fork` for an address space with many pages present, as
//! zygote's is when it forks each app, and of the copy-on-write faults that
//! follow. No VM: this measures the runtime's own work.
//!
//! Run with `cargo bench -p lx --bench fork`. Set `BUDWOOD_BENCH_PAGES` to a
//! comma-separated list of page counts (default 1024,16384,65536).

#![allow(clippy::print_stdout, reason = "the report is the benchmark's output")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use lx::layout::{PAGE_SIZE, RAM_IPA_BASE};
use lx::mem::GuestRam;
use lx::mm::{AddressSpace, Placement};
use lx::vma::{Access, Prot, VmaKind};

/// Rounds of each measurement; the report gives the median.
const ROUNDS: usize = 9;

/// An address space with `pages` pages of anonymous memory present, and
/// the address of the first.
fn populated(pages: u64) -> (AddressSpace, u64) {
    // The pages, the children's tables and room for the copies.
    let ram = GuestRam::new(RAM_IPA_BASE, 3 * pages * PAGE_SIZE + (64 << 20)).expect("guest RAM");
    let mut mm = AddressSpace::new(Arc::new(ram)).expect("a root table");
    let at = mm
        .map_anonymous(
            Placement::Hint(0),
            pages * PAGE_SIZE,
            Prot::RW,
            VmaKind::Anonymous,
        )
        .expect("room for the mapping");
    for page in 0..pages {
        mm.handle_fault(at + page * PAGE_SIZE, Access::Write)
            .expect("memory for the page");
    }
    flush(&mut mm);
    (mm, at)
}

/// Completes the flush the address space asks for, as the guest would.
fn flush(mm: &mut AddressSpace) {
    if let Some(request) = mm.take_flush_request(0) {
        mm.finish_flush(request);
    }
}

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn main() {
    let counts: Vec<u64> = std::env::var("BUDWOOD_BENCH_PAGES").ok().map_or_else(
        || vec![1024, 16384, 65536],
        |v| {
            v.split(',')
                .map(|n| n.trim().parse().expect("a page count"))
                .collect()
        },
    );
    println!("pages\tfork\tper page\tdrop child\twrite fault (copy)");
    for pages in counts {
        let (mut parent, at) = populated(pages);
        let (mut forks, mut drops, mut faults) = (Vec::new(), Vec::new(), Vec::new());
        for _ in 0..ROUNDS {
            let start = Instant::now();
            let mut child = parent.fork().expect("memory for the child");
            forks.push(start.elapsed());
            flush(&mut parent);
            // The child's first writes copy; time a sample of them.
            let sample = pages.min(256);
            let start = Instant::now();
            for page in 0..sample {
                child
                    .handle_fault(at + page * PAGE_SIZE, Access::Write)
                    .expect("memory for the page");
            }
            faults.push(start.elapsed() / u32::try_from(sample).expect("at most 256"));
            flush(&mut child);
            let start = Instant::now();
            drop(child);
            drops.push(start.elapsed());
            // Make the parent's pages its own and writable again.
            for page in 0..sample {
                parent
                    .handle_fault(at + page * PAGE_SIZE, Access::Write)
                    .expect("memory for the page");
            }
            flush(&mut parent);
        }
        let fork = median(forks);
        #[allow(clippy::cast_precision_loss, reason = "a report")]
        let per_page = fork.as_nanos() as f64 / pages as f64;
        println!(
            "{pages}\t{fork:.2?}\t{per_page:.1} ns\t{:.2?}\t{:.2?}",
            median(drops),
            median(faults)
        );
    }
}
