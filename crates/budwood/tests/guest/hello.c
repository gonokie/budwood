#include "rt.h"

int main(int argc, char **argv, char **envp) {
    (void)argc, (void)argv, (void)envp;
    put("hello from the guest\n");
    return 0;
}
