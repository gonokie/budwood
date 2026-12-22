// OpenGL ES through Android's own libraries: libEGL loads ANGLE, which runs
// on budwood's Vulkan driver.
//
// Linked to the image's libraries, as the NDK links a program. Prints what
// EGL is, and exits with the number of the first check that fails, or 0.

typedef void *Display;
Display eglGetDisplay(void *);
unsigned eglInitialize(Display, int *, int *);
const char *eglQueryString(Display, int);
unsigned eglTerminate(Display);
int eglGetError(void);

// The rest of bionic's that this uses.
int puts(const char *);
int printf(const char *, ...);
void exit(int) __attribute__((noreturn));
void __libc_init(void *, void (*)(void), int (*)(int, char **, char **), const void *);

#define CHECK(n, x)                                                            \
    do {                                                                       \
        if (!(x)) {                                                            \
            printf("error %x\n", eglGetError());                               \
            return n;                                                          \
        }                                                                      \
    } while (0)

static int run(int argc, char **argv, char **envp) {
    (void)argc, (void)argv, (void)envp;
    Display display = eglGetDisplay(0);
    CHECK(1, display);
    int major = 0, minor = 0;
    CHECK(2, eglInitialize(display, &major, &minor));
    printf("EGL %d.%d\n", major, minor);
    // EGL_VENDOR, and EGL_CLIENT_APIS.
    CHECK(3, eglQueryString(display, 0x3053));
    puts(eglQueryString(display, 0x308d));
    CHECK(4, eglTerminate(display));
    return 0;
}

// Enters bionic as the NDK's crtbegin does, with no constructors.
__attribute__((used)) static void start(void *arguments) {
    static void *const none[6];
    __libc_init(arguments, 0, run, none);
}
__asm__(".globl _start\n_start:\n mov x29, #0\n mov x30, #0\n mov x0, sp\n b start\n");
