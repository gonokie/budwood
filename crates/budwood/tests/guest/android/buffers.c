// Graphics buffers through Android's own libraries: libnativewindow asks
// budwood's allocator for them, and maps them with budwood's mapper.
//
// Linked to the image's libraries, as the NDK links a program. Exits with
// the number of the first check that fails, or 0.

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;

// android/hardware_buffer.h
typedef struct AHardwareBuffer AHardwareBuffer;
typedef struct {
    u32 width, height, layers, format;
    u64 usage;
    u32 stride, reserved0;
    u64 reserved1;
} Desc;
typedef struct {
    void *data;
    u32 pixel_stride, row_stride;
} Plane;
typedef struct {
    u32 count;
    Plane planes[4];
} Planes;
int AHardwareBuffer_allocate(const Desc *, AHardwareBuffer **);
int AHardwareBuffer_isSupported(const Desc *);
void AHardwareBuffer_describe(const AHardwareBuffer *, Desc *);
void AHardwareBuffer_release(AHardwareBuffer *);
int AHardwareBuffer_lock(AHardwareBuffer *, u64, int, const void *, void **);
int AHardwareBuffer_lockPlanes(AHardwareBuffer *, u64, int, const void *, Planes *);
int AHardwareBuffer_unlock(AHardwareBuffer *, int *);
int AHardwareBuffer_getId(const AHardwareBuffer *, u64 *);
int AHardwareBuffer_sendHandleToUnixSocket(const AHardwareBuffer *, int);
int AHardwareBuffer_recvHandleFromUnixSocket(int, AHardwareBuffer **);
int AHardwareBuffer_getDataSpace(AHardwareBuffer *);
int AHardwareBuffer_setDataSpace(AHardwareBuffer *, int);

// The rest of bionic's that this uses.
void __libc_init(void *, void (*)(void), int (*)(int, char **, char **), const void *);
int socketpair(int, int, int, int *);
int fork(void);
int waitpid(int, int *, int);
void _exit(int);

#define CHECK(n, ok)                                                           \
    do {                                                                       \
        if (!(ok))                                                             \
            return n;                                                          \
    } while (0)

enum { RGBA = 1, YUV = 0x23, DEPTH = 0x30, READ = 0x3, WRITE = 0x30, TEXTURE = 0x100 };

// Another process, sent the buffer, draws in it and says what it holds.
static int child(int socket) {
    AHardwareBuffer *buffer;
    u32 *pixels;
    CHECK(1, AHardwareBuffer_recvHandleFromUnixSocket(socket, &buffer) == 0);
    CHECK(2, AHardwareBuffer_lock(buffer, WRITE, -1, 0, (void **)&pixels) == 0);
    CHECK(3, pixels[0] == 0xff112233);
    pixels[64 * 49 + 1] = 0xff445566;
    CHECK(4, AHardwareBuffer_unlock(buffer, 0) == 0);
    CHECK(5, AHardwareBuffer_setDataSpace(buffer, 0x08810000) == 0);
    AHardwareBuffer_release(buffer);
    return 0;
}

static int run(int argc, char **argv, char **envp) {
    (void)argc, (void)argv, (void)envp;
    Desc desc = {.width = 50, .height = 50, .layers = 1, .format = RGBA};
    desc.usage = READ | WRITE | TEXTURE;
    AHardwareBuffer *buffer, *other;
    CHECK(10, AHardwareBuffer_isSupported(&desc) == 1);
    CHECK(11, AHardwareBuffer_allocate(&desc, &buffer) == 0);
    Desc made;
    AHardwareBuffer_describe(buffer, &made);
    CHECK(12, made.width == 50 && made.height == 50 && made.format == RGBA);
    CHECK(13, made.stride == 64);
    u64 id, other_id;
    CHECK(14, AHardwareBuffer_allocate(&desc, &other) == 0);
    CHECK(15, AHardwareBuffer_getId(buffer, &id) == 0);
    CHECK(16, AHardwareBuffer_getId(other, &other_id) == 0 && id != other_id);
    AHardwareBuffer_release(other);

    u32 *pixels;
    CHECK(17, AHardwareBuffer_lock(buffer, READ | WRITE, -1, 0, (void **)&pixels) == 0);
    CHECK(18, pixels[0] == 0);
    pixels[0] = 0xff112233;
    CHECK(19, AHardwareBuffer_unlock(buffer, 0) == 0);

    int sockets[2], status;
    CHECK(20, socketpair(1, 1, 0, sockets) == 0);
    int pid = fork();
    if (pid == 0)
        _exit(child(sockets[1]));
    CHECK(21, AHardwareBuffer_sendHandleToUnixSocket(buffer, sockets[0]) == 0);
    CHECK(22, waitpid(pid, &status, 0) == pid);
    if (status != 0)
        return 30 + (status >> 8);
    CHECK(23, AHardwareBuffer_lock(buffer, READ, -1, 0, (void **)&pixels) == 0);
    CHECK(24, pixels[64 * 49 + 1] == 0xff445566);
    CHECK(25, AHardwareBuffer_unlock(buffer, 0) == 0);
    CHECK(26, AHardwareBuffer_getDataSpace(buffer) == 0x08810000);
    AHardwareBuffer_release(buffer);

    // A camera's or codec's frame, by its planes.
    desc.format = YUV;
    Planes planes;
    CHECK(40, AHardwareBuffer_allocate(&desc, &buffer) == 0);
    CHECK(41, AHardwareBuffer_lockPlanes(buffer, READ, -1, 0, &planes) == 0);
    CHECK(42, planes.count == 3);
    CHECK(43, planes.planes[0].pixel_stride == 1 && planes.planes[0].row_stride == 64);
    CHECK(44, planes.planes[1].pixel_stride == 2 && planes.planes[1].row_stride == 64);
    CHECK(45, (u8 *)planes.planes[1].data == (u8 *)planes.planes[0].data + 64 * 50);
    CHECK(46, (u8 *)planes.planes[2].data == (u8 *)planes.planes[1].data + 1);
    CHECK(47, AHardwareBuffer_unlock(buffer, 0) == 0);
    AHardwareBuffer_release(buffer);

    // What budwood has not.
    desc.format = DEPTH;
    CHECK(50, AHardwareBuffer_isSupported(&desc) == 0);
    CHECK(51, AHardwareBuffer_allocate(&desc, &buffer) != 0);
    return 0;
}

// Enters bionic as the NDK's crtbegin does, with no constructors.
__attribute__((used)) static void start(void *arguments) {
    static void *const none[6];
    __libc_init(arguments, 0, run, none);
}
__asm__(".globl _start\n_start:\n mov x29, #0\n mov x30, #0\n mov x0, sp\n b start\n");
