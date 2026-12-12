/*
 * Prints argv and the BUDWOOD_TEST_* environment, and checks the auxiliary
 * vector the loader built.
 */
#include "rt.h"

int main(int argc, char **argv, char **envp) {
    for (int i = 0; i < argc; i++) {
        put("argv[");
        put_dec(i);
        put("]=");
        put(argv[i]);
        put("\n");
    }
    for (char **e = envp; *e; e++) {
        if (starts_with(*e, "BUDWOOD_TEST_")) {
            put("env ");
            put(*e);
            put("\n");
        }
    }

    CHECK(getauxval(AT_PAGESZ) == PAGE);
    CHECK(getauxval(AT_ENTRY) == (u64)&_start);
    CHECK(getauxval(AT_PHNUM) > 0);
    CHECK(getauxval(AT_PHDR) != 0);
    CHECK((getauxval(AT_HWCAP) & 3) == 3); /* FP and ASIMD */
    CHECK(str_eq((const char *)getauxval(AT_EXECFN), argv[0]));
    const u8 *random = (const u8 *)getauxval(AT_RANDOM);
    CHECK(random != 0);
    u8 any = 0;
    for (int i = 0; i < 16; i++) any |= random[i];
    CHECK(any != 0);

    /* The stack pointer at entry was 16-byte aligned (the ABI requires it). */
    CHECK(((u64)argv - 8) % 16 == 0);
    put("startup ok\n");
    return 0;
}
