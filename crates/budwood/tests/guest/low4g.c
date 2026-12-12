/*
 * The reason this runtime exists: Android's runtime keeps its heap below
 * 4 GiB, which macOS forbids for native processes. In the guest the whole
 * low address range is available.
 */
#include "rt.h"

int main(int argc, char **argv, char **envp) {
    (void)argc, (void)argv, (void)envp;
    const u64 heap = 0x70000000, size = 1UL << 20;
    CHECK(sys_mmap(heap, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE) == (i64)heap);
    for (u64 off = 0; off < size; off += PAGE) *(volatile u64 *)(heap + off) = heap + off;
    for (u64 off = 0; off < size; off += PAGE) CHECK(*(volatile u64 *)(heap + off) == heap + off);

    /* The lowest mappable address, and below it. */
    CHECK(sys_mmap(0x10000, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED) == 0x10000);
    *(volatile int *)0x10000 = 1;
    CHECK(sys_mmap(0x1000, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED) == -EPERM);

    /* A 32-bit "compressed reference" round trip, as ART performs. */
    u32 ref = (u32)(heap + 0x1230);
    *(volatile u32 *)(u64)ref = 0xa27;
    CHECK(*(volatile u32 *)(heap + 0x1230) == 0xa27);
    put("low4g ok\n");
    return 0;
}
