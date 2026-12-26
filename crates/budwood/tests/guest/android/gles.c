// OpenGL ES through Android's own libraries: libEGL loads ANGLE, which runs
// on budwood's Vulkan driver.
//
// Linked to the image's libraries, as the NDK links a program. Prints what
// EGL is, then clears a window's buffers to colours and reads them back:
// through OpenGL ES, and then in the graphics buffer itself, as the CPU finds
// it. Then draws a texture with shaders, and a picture that is in a graphics
// buffer; and draws in that. OpenGL ES has to be of the version Android tells
// apps, and of no later one. Exits with the number of the first check that
// fails, or 0.

typedef void *Display;
Display eglGetDisplay(void *);
unsigned eglInitialize(Display, int *, int *);
const char *eglQueryString(Display, int);
unsigned eglTerminate(Display);
int eglGetError(void);
unsigned eglChooseConfig(Display, const int *, void **, int, int *);
void *eglCreateContext(Display, void *, void *, const int *);
void *eglCreateWindowSurface(Display, void *, void *, const int *);
unsigned eglMakeCurrent(Display, void *, void *, void *);
unsigned eglSwapBuffers(Display, void *);
unsigned eglDestroySurface(Display, void *);
unsigned eglDestroyContext(Display, void *);

void *eglGetNativeClientBufferANDROID(const void *);
void *eglCreateImageKHR(Display, void *, unsigned, void *, const int *);
unsigned eglDestroyImageKHR(Display, void *);

void glClearColor(float, float, float, float);
void glClear(unsigned);
void glEnable(unsigned);
void glScissor(int, int, int, int);
void glReadPixels(int, int, int, int, unsigned, unsigned, void *);
unsigned glGetError(void);
unsigned glCreateShader(unsigned);
void glShaderSource(unsigned, int, const char *const *, const int *);
void glCompileShader(unsigned);
unsigned glCreateProgram(void);
void glAttachShader(unsigned, unsigned);
void glBindAttribLocation(unsigned, unsigned, const char *);
void glLinkProgram(unsigned);
void glGetProgramiv(unsigned, unsigned, int *);
void glUseProgram(unsigned);
int glGetUniformLocation(unsigned, const char *);
void glUniform4f(int, float, float, float, float);
void glGenTextures(int, unsigned *);
void glBindTexture(unsigned, unsigned);
void glTexParameteri(unsigned, unsigned, int);
void glTexImage2D(unsigned, int, int, int, int, int, unsigned, unsigned, const void *);
void glVertexAttribPointer(unsigned, int, unsigned, unsigned char, int, const void *);
void glEnableVertexAttribArray(unsigned);
void glDrawArrays(unsigned, int, int);
void glEGLImageTargetTexture2DOES(unsigned, void *);
void glGenFramebuffers(int, unsigned *);
void glBindFramebuffer(unsigned, unsigned);
void glFramebufferTexture2D(unsigned, unsigned, unsigned, unsigned, int);
unsigned glCheckFramebufferStatus(unsigned);
void glFinish(void);

// A window whose images this program takes itself.
int AImageReader_newWithUsage(int, int, int, unsigned long, int, void **);
int AImageReader_getWindow(void *, void **);
int AImageReader_acquireLatestImage(void *, void **);
void AImageReader_delete(void *);
int AImage_getHardwareBuffer(const void *, void **);
void AImage_delete(void *);
typedef struct {
    unsigned width, height, layers, format;
    unsigned long usage;
    unsigned stride, reserved[3];
} BufferDescription;
int AHardwareBuffer_allocate(const BufferDescription *, void **);
void AHardwareBuffer_release(void *);
void AHardwareBuffer_describe(const void *, BufferDescription *);
int AHardwareBuffer_lock(void *, unsigned long, int, const void *, void **);
int AHardwareBuffer_unlock(void *, int *);

// The rest of bionic's that this uses.
int puts(const char *);
int atoi(const char *);
int __system_property_get(const char *, char *);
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

// Not a whole number of the units rows are padded to.
enum { WIDTH = 100, HEIGHT = 50 };

// Red, with a green corner at the bottom left, as OpenGL ES counts.
static unsigned expected(unsigned x, unsigned from_bottom) {
    return x < 30 && from_bottom < 20 ? 0xff00ff00 : 0xff0000ff;
}

static unsigned shader(unsigned kind, const char *source) {
    unsigned made = glCreateShader(kind);
    glShaderSource(made, 1, &source, 0);
    glCompileShader(made);
    return made;
}

// Draws two triangles over the whole window with shaders of its own: a
// texture of four pixels, whose colours a uniform changes.
static int texture(void) {
    unsigned program = glCreateProgram();
    glAttachShader(program, shader(0x8b31, "attribute vec2 at;\n"
                                           "varying vec2 from;\n"
                                           "void main() {\n"
                                           "    from = at * 0.5 + 0.5;\n"
                                           "    gl_Position = vec4(at, 0, 1);\n"
                                           "}\n"));
    glAttachShader(program, shader(0x8b30, "precision mediump float;\n"
                                           "varying vec2 from;\n"
                                           "uniform sampler2D colours;\n"
                                           "uniform vec4 only;\n"
                                           "void main() {\n"
                                           "    gl_FragColor = texture2D(colours, from) * only;\n"
                                           "}\n"));
    glBindAttribLocation(program, 0, "at");
    glLinkProgram(program);
    int linked = 0;
    glGetProgramiv(program, 0x8b82, &linked);
    CHECK(30, linked);
    glUseProgram(program);
    // No red.
    glUniform4f(glGetUniformLocation(program, "only"), 0, 1, 1, 1);

    static const unsigned colours[4] = {0xff000000, 0xff00ffff, 0xffff00ff, 0xff336699};
    static const unsigned without[4] = {0xff000000, 0xff00ff00, 0xffff0000, 0xff336600};
    unsigned name = 0;
    glGenTextures(1, &name);
    glBindTexture(0x0de1, name);
    glTexImage2D(0x0de1, 0, 0x1908, 2, 2, 0, 0x1908, 0x1401, colours);
    // The nearest pixel's colour.
    glTexParameteri(0x0de1, 0x2801, 0x2600);
    glTexParameteri(0x0de1, 0x2800, 0x2600);
    static const float corners[] = {-1, -1, 1, -1, -1, 1, 1, 1};
    glVertexAttribPointer(0, 2, 0x1406, 0, 0, corners);
    glEnableVertexAttribArray(0);
    glDrawArrays(5, 0, 4);

    static unsigned pixels[WIDTH * HEIGHT];
    glReadPixels(0, 0, WIDTH, HEIGHT, 0x1908, 0x1401, pixels);
    CHECK(31, !glGetError());
    for (int y = 0; y < HEIGHT; y++)
        for (int x = 0; x < WIDTH; x++) {
            int part = (y >= HEIGHT / 2) * 2 + (x >= WIDTH / 2);
            CHECK(32, pixels[y * WIDTH + x] == without[part]);
        }
    puts("a texture");
    return 0;
}

// What a picture has at each place, all different.
static unsigned painted(unsigned x, unsigned y) { return 0xff000000 | y << 8 | x; }

// Draws a picture that is in a graphics buffer as a texture, as Android does
// with every bitmap it leaves to the GPU, then has the GPU draw in it. The
// texture's shaders are in use, and leave the red out.
static int picture(Display display) {
    BufferDescription is = {.width = WIDTH + 1, .height = HEIGHT, .layers = 1, .format = 1};
    is.usage = 0x333;
    void *buffer = 0;
    unsigned *at = 0;
    CHECK(40, !AHardwareBuffer_allocate(&is, &buffer));
    AHardwareBuffer_describe(buffer, &is);
    CHECK(41, !AHardwareBuffer_lock(buffer, 0x30, -1, 0, (void **)&at));
    for (unsigned y = 0; y < HEIGHT; y++)
        for (unsigned x = 0; x < is.width; x++)
            at[y * is.stride + x] = painted(x, y);
    CHECK(42, !AHardwareBuffer_unlock(buffer, 0));

    const int kept[] = {0x30d2, 1, 0x3038};
    void *client = eglGetNativeClientBufferANDROID(buffer);
    CHECK(43, client);
    // EGL_NATIVE_BUFFER_ANDROID.
    void *image = eglCreateImageKHR(display, 0, 0x3140, client, kept);
    CHECK(44, image);
    unsigned name = 0, frame = 0;
    glGenTextures(1, &name);
    glBindTexture(0x0de1, name);
    glTexParameteri(0x0de1, 0x2801, 0x2600);
    glTexParameteri(0x0de1, 0x2800, 0x2600);
    glTexParameteri(0x0de1, 0x2802, 0x812f);
    glTexParameteri(0x0de1, 0x2803, 0x812f);
    glEGLImageTargetTexture2DOES(0x0de1, image);
    CHECK(45, !glGetError());
    glDrawArrays(5, 0, 4);
    static unsigned pixels[WIDTH * HEIGHT];
    glReadPixels(0, 0, WIDTH, HEIGHT, 0x1908, 0x1401, pixels);
    CHECK(46, !glGetError());
    for (unsigned y = 0; y < HEIGHT; y++) {
        // The whole of it, from its first column to its last.
        CHECK(47, pixels[y * WIDTH] == painted(0, y));
        CHECK(48, pixels[y * WIDTH + WIDTH - 1] == (painted(is.width - 1, y) & ~0xffu));
    }

    glGenFramebuffers(1, &frame);
    glBindFramebuffer(0x8d40, frame);
    glFramebufferTexture2D(0x8d40, 0x8ce0, 0x0de1, name, 0);
    CHECK(49, glCheckFramebufferStatus(0x8d40) == 0x8cd5);
    glEnable(0x0c11);
    glScissor(is.width - 1, 0, 1, 1);
    glClearColor(0, 1, 0, 1);
    glClear(0x4000);
    glFinish();
    CHECK(50, !glGetError());
    glBindFramebuffer(0x8d40, 0);
    CHECK(51, !AHardwareBuffer_lock(buffer, 3, -1, 0, (void **)&at));
    CHECK(52, at[is.width - 1] == 0xff00ff00 && at[is.width - 2] == painted(is.width - 2, 0));
    CHECK(53, at[is.stride] == painted(0, 1));
    CHECK(54, !AHardwareBuffer_unlock(buffer, 0));
    CHECK(55, eglDestroyImageKHR(display, image));
    AHardwareBuffer_release(buffer);
    puts("a picture");
    return 0;
}

// Whether there are contexts of version 3.`minor`.
static int offers(Display display, void *config, int minor) {
    const int version[] = {0x3098, 3, 0x30fb, minor, 0x3038};
    void *context = eglCreateContext(display, config, 0, version);
    return context && eglDestroyContext(display, context);
}

static int draw(Display display) {
    void *reader = 0, *window = 0, *image = 0, *buffer = 0, *config = 0;
    // RGBA_8888; read by the CPU, and drawn in and read by the GPU.
    CHECK(10, !AImageReader_newWithUsage(WIDTH, HEIGHT, 1, 0x303, 3, &reader));
    CHECK(11, !AImageReader_getWindow(reader, &window));
    // Red, green, blue and alpha of 8 bits, for windows and OpenGL ES 2.
    const int wanted[] = {0x3024, 8,      0x3023, 8,      0x3022, 8,     0x3021,
                          8,      0x3033, 4,      0x3040, 4,      0x3038};
    int found = 0;
    CHECK(12, eglChooseConfig(display, wanted, &config, 1, &found) && found);
    char told[92];
    CHECK(40, __system_property_get("ro.opengles.version", told) > 0);
    CHECK(41, atoi(told) >> 16 == 3);
    CHECK(42, offers(display, config, atoi(told) & 0xffff));
    CHECK(43, !offers(display, config, (atoi(told) & 0xffff) + 1));
    const int version[] = {0x3098, 2, 0x3038};
    void *context = eglCreateContext(display, config, 0, version);
    CHECK(13, context);
    void *surface = eglCreateWindowSurface(display, config, window, 0);
    CHECK(14, surface);
    CHECK(15, eglMakeCurrent(display, surface, surface, context));

    // Several times, so that buffers are used again.
    for (int frame = 0; frame < 6; frame++) {
        glClearColor(1, 0, 0, 1);
        glClear(0x4000);
        glEnable(0x0c11);
        glScissor(0, 0, 30, 20);
        glClearColor(0, 1, 0, 1);
        glClear(0x4000);
        unsigned pixels[4] = {0};
        glReadPixels(29, 19, 2, 2, 0x1908, 0x1401, pixels);
        CHECK(16, !glGetError());
        for (unsigned i = 0; i < 4; i++)
            CHECK(17, pixels[i] == expected(29 + i % 2, 19 + i / 2));
        CHECK(18, eglSwapBuffers(display, surface));

        CHECK(19, !AImageReader_acquireLatestImage(reader, &image));
        CHECK(20, !AImage_getHardwareBuffer(image, &buffer));
        BufferDescription is;
        AHardwareBuffer_describe(buffer, &is);
        CHECK(21, is.width == WIDTH && is.height == HEIGHT);
        void *at = 0;
        CHECK(22, !AHardwareBuffer_lock(buffer, 3, -1, 0, &at));
        for (unsigned y = 0; y < HEIGHT; y++)
            for (unsigned x = 0; x < WIDTH; x++)
                CHECK(23, ((unsigned *)at)[y * is.stride + x] == expected(x, HEIGHT - 1 - y));
        CHECK(24, !AHardwareBuffer_unlock(buffer, 0));
        AImage_delete(image);
        // The whole of the next frame is cleared first.
        glScissor(0, 0, WIDTH, HEIGHT);
    }
    puts("6 frames");
    int drawn = texture();
    if (!drawn)
        drawn = picture(display);
    if (drawn)
        return drawn;
    CHECK(25, eglMakeCurrent(display, 0, 0, 0));
    CHECK(26, eglDestroySurface(display, surface));
    CHECK(27, eglDestroyContext(display, context));
    AImageReader_delete(reader);
    return 0;
}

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
    int drawn = draw(display);
    if (drawn)
        return drawn;
    CHECK(4, eglTerminate(display));
    return 0;
}

// Enters bionic as the NDK's crtbegin does, with no constructors.
__attribute__((used)) static void start(void *arguments) {
    static void *const none[6];
    __libc_init(arguments, 0, run, none);
}
__asm__(".globl _start\n_start:\n mov x29, #0\n mov x30, #0\n mov x0, sp\n b start\n");
