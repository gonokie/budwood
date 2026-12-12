/* Exits with the status given as the first argument. */
#include "rt.h"

int main(int argc, char **argv, char **envp) {
    (void)envp;
    CHECK(argc == 2);
    return (int)parse_dec(argv[1]);
}
