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

    /* The strings are one block, as execve copies them: the arguments in
     * order, then the environment's, then the path. */
    const char *next = argv[0];
    for (int i = 0; i < argc; i++) {
        CHECK(argv[i] == next);
        next = argv[i] + str_len(argv[i]) + 1;
    }
    for (char **e = envp; *e; e++) {
        CHECK(*e == next);
        next = *e + str_len(*e) + 1;
    }
    CHECK((const char *)getauxval(AT_EXECFN) == next);

    /* So a program can rename itself in place, as Android's Zygote does:
     * the block runs from argv[0] to the end of the last argument. */
    char *start = argv[0];
    const char *first_env = envp[0];
    u64 env_len = first_env ? str_len(first_env) : 0;
    u64 block = (u64)(argv[argc - 1] + str_len(argv[argc - 1]) + 1 - start);
    CHECK(block > 8);
    for (u64 i = 0; i < block; i++) start[i] = 0;
    memcpy(start, "renamed", 8);
    CHECK(str_eq(argv[0], "renamed"));
    /* The environment after it is untouched. */
    CHECK(!first_env || str_len(envp[0]) == env_len);
    put("startup ok\n");
    return 0;
}
