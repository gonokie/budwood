/*
 * Runs an instruction of everything the CPU is said to do, in AT_HWCAP and
 * AT_HWCAP2, and prints its name; then checks that /proc/cpuinfo has the same
 * names. One that the CPU lacks would end the program with SIGILL.
 */
#include "rt.h"

#define AT_HWCAP2 26
#define NR_openat 56
#define NR_read 63
#define AT_FDCWD (-100L)

/* What the assembler is to know. */
#define ARCH ".arch armv8.7-a+aes+sha2+sha3+fp16+fp16fml+i8mm+bf16+flagm\n"

static u64 words[2] __attribute__((aligned(16)));
static char names[1024];
static u64 names_len;

static void add(const char *name) {
    CHECK(names_len + str_len(name) + 2 < sizeof names);
    names[names_len++] = ' ';
    for (; *name; name++) names[names_len++] = *name;
}

/* One feature: its name, its word and bit, and an instruction. */
#define FEATURE(name, word, bit, instruction)                                  \
    if (hwcap[word] >> (bit) & 1) {                                            \
        __asm__ volatile(ARCH instruction ::[at] "r"(words)                    \
                         : "x0", "x1", "v0", "v1", "v2", "cc", "memory");      \
        put(name "\n");                                                        \
        add(name);                                                             \
        hwcap[word] &= ~(1UL << (bit));                                        \
    }

int main(int argc, char **argv, char **envp) {
    (void)argc, (void)argv, (void)envp;
    u64 hwcap[2] = {getauxval(AT_HWCAP), getauxval(AT_HWCAP2)};
    FEATURE("fp", 0, 0, "fadd d0, d1, d2")
    FEATURE("asimd", 0, 1, "add v0.4s, v1.4s, v2.4s")
    FEATURE("aes", 0, 3, "aese v0.16b, v1.16b")
    FEATURE("pmull", 0, 4, "pmull v0.1q, v1.1d, v2.1d")
    FEATURE("sha1", 0, 5, "sha1su1 v0.4s, v1.4s")
    FEATURE("sha2", 0, 6, "sha256h q0, q1, v2.4s")
    FEATURE("crc32", 0, 7, "crc32x w0, w0, x1")
    FEATURE("atomics", 0, 8, "ldaddal x0, x1, [%[at]]")
    FEATURE("fphp", 0, 9, "fadd h0, h1, h2")
    FEATURE("asimdhp", 0, 10, "fadd v0.8h, v1.8h, v2.8h")
    FEATURE("asimdrdm", 0, 12, "sqrdmlah v0.4s, v1.4s, v2.4s")
    FEATURE("jscvt", 0, 13, "fjcvtzs w0, d0")
    FEATURE("fcma", 0, 14, "fcadd v0.4s, v1.4s, v2.4s, #90")
    FEATURE("lrcpc", 0, 15, "ldapr x0, [%[at]]")
    FEATURE("sha3", 0, 17, "eor3 v0.16b, v1.16b, v2.16b, v0.16b")
    FEATURE("asimddp", 0, 20, "udot v0.4s, v1.16b, v2.16b")
    FEATURE("sha512", 0, 21, "sha512h q0, q1, v2.2d")
    FEATURE("asimdfhm", 0, 23, "fmlal v0.4s, v1.4h, v2.4h")
    FEATURE("dit", 0, 24, "msr dit, #1\n msr dit, #0")
    /* Not aligned, but within 16 bytes. */
    FEATURE("uscat", 0, 25, "add x1, %[at], #4\n ldar x0, [x1]")
    FEATURE("ilrcpc", 0, 26, "ldapur x0, [%[at], #8]")
    FEATURE("flagm", 0, 27, "cfinv")
    FEATURE("sb", 0, 29, "sb")
    FEATURE("flagm2", 1, 7, "axflag")
    FEATURE("frint", 1, 8, "frint32z d0, d1")
    FEATURE("i8mm", 1, 13, "usdot v0.4s, v1.16b, v2.16b")
    FEATURE("bf16", 1, 14, "bfdot v0.4s, v1.8h, v2.8h")
    /* Nothing is said that this does not try. */
    CHECK(hwcap[0] == 0 && hwcap[1] == 0);

    static char text[4096];
    i64 fd = syscall3(NR_openat, AT_FDCWD, (i64) "/proc/cpuinfo", 0);
    CHECK(fd >= 0);
    CHECK(syscall3(NR_read, fd, (i64)text, sizeof text - 1) > 0);
    const char *line = text;
    while (!starts_with(line, "Features\t:")) {
        while (*line && *line != '\n') line++;
        CHECK(*line);
        line++;
    }
    line += sizeof "Features\t:" - 1;
    for (u64 i = 0; i < names_len; i++) CHECK(line[i] == names[i]);
    CHECK(line[names_len] == '\n');
    put("features ok\n");
    return 0;
}
