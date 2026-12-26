// Decodes a sound, as SoundPool does for apps, or a video, as players do:
// mediaextractor reads the file, and a decoder of media.swcodec's turns it into
// samples in buffers it shares with this program, or into pictures in a
// surface's graphics buffers.
//
// Linked to the image's libraries, as the NDK links a program. Prints what the
// file holds, and whether anything can be heard in it or how bright, blue and
// red the middle of its last picture is. Exits with the number
// of the first check that fails, or 0.

typedef struct {
    int offset, size;
    long at;
    unsigned flags;
} Info;
void *AMediaExtractor_new(void);
int AMediaExtractor_setDataSourceFd(void *, int, long, long);
void *AMediaExtractor_getTrackFormat(void *, unsigned long);
int AMediaExtractor_selectTrack(void *, unsigned long);
long AMediaExtractor_readSampleData(void *, unsigned char *, unsigned long);
long AMediaExtractor_getSampleTime(void *);
_Bool AMediaExtractor_advance(void *);
_Bool AMediaFormat_getString(void *, const char *, const char **);
void *AMediaCodec_createDecoderByType(const char *);
int AMediaCodec_configure(void *, const void *, void *, void *, unsigned);
int AMediaCodec_start(void *);
long AMediaCodec_dequeueInputBuffer(void *, long);
unsigned char *AMediaCodec_getInputBuffer(void *, unsigned long, unsigned long *);
int AMediaCodec_queueInputBuffer(void *, unsigned long, long, unsigned long, unsigned long,
                                 unsigned);
long AMediaCodec_dequeueOutputBuffer(void *, Info *, long);
unsigned char *AMediaCodec_getOutputBuffer(void *, unsigned long, unsigned long *);
int AMediaCodec_releaseOutputBuffer(void *, unsigned long, _Bool);
int AMediaCodec_stop(void *);
int AMediaCodec_delete(void *);
int AImageReader_new(int, int, int, int, void **);
int AImageReader_getWindow(void *, void **);
int AImageReader_acquireLatestImage(void *, void **);
int AImage_getPlaneData(const void *, int, unsigned char **, int *);
int AImage_getPlaneRowStride(const void *, int, int *);
int AImage_getPlanePixelStride(const void *, int, int *);
void AImage_delete(void *);
void AImageReader_delete(void *);
_Bool ABinderProcess_setThreadPoolMaxThreadCount(unsigned);
void ABinderProcess_startThreadPool(void);

int open(const char *, int, ...);
long lseek(int, long, int);
int puts(const char *);
int printf(const char *, ...);
int strncmp(const char *, const char *, unsigned long);
int usleep(unsigned);
void exit(int) __attribute__((noreturn));
void __libc_init(void *, void (*)(void), int (*)(int, char **, char **), const void *);

#define CHECK(n, x)                                                            \
    do {                                                                       \
        if (!(x))                                                              \
            return n;                                                          \
    } while (0)

// AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM, and AIMAGE_FORMAT_YUV_420_888.
enum { END = 4, YUV = 0x23 };
// The sides of the video, and how many pictures it has.
enum { SIDE = 64, PICTURES = 3 };

// Tells the colours of the picture last given to `reader`.
static int look(void *reader) {
    void *image = 0;
    // It may be on its way yet.
    for (int turn = 0; AImageReader_acquireLatestImage(reader, &image); turn++) {
        CHECK(20, turn < 500);
        usleep(10000);
    }
    int parts[3];
    for (int plane = 0; plane < 3; plane++) {
        unsigned char *data = 0;
        int size = 0, row = 0, pixel = 0, middle = SIDE / 2 / (plane ? 2 : 1);
        CHECK(21, !AImage_getPlaneData(image, plane, &data, &size));
        CHECK(22, !AImage_getPlaneRowStride(image, plane, &row));
        CHECK(23, !AImage_getPlanePixelStride(image, plane, &pixel));
        CHECK(24, middle * row + middle * pixel < size);
        parts[plane] = data[middle * row + middle * pixel];
    }
    printf("%d %d %d\n", parts[0], parts[1], parts[2]);
    AImage_delete(image);
    return 0;
}

static int run(int argc, char **argv, char **envp) {
    (void)envp;
    CHECK(1, argc == 2);
    // The services answer on threads of their own.
    ABinderProcess_setThreadPoolMaxThreadCount(4);
    ABinderProcess_startThreadPool();
    int file = open(argv[1], 0);
    CHECK(2, file >= 0);
    void *extractor = AMediaExtractor_new();
    CHECK(3, !AMediaExtractor_setDataSourceFd(extractor, file, 0, lseek(file, 0, 2)));
    void *format = AMediaExtractor_getTrackFormat(extractor, 0);
    const char *type = 0;
    CHECK(4, AMediaFormat_getString(format, "mime", &type));
    puts(type);
    CHECK(5, !AMediaExtractor_selectTrack(extractor, 0));
    void *codec = AMediaCodec_createDecoderByType(type);
    CHECK(6, codec);
    _Bool video = !strncmp(type, "video/", 6);
    void *reader = 0, *surface = 0;
    if (video) {
        CHECK(16, !AImageReader_new(SIDE, SIDE, YUV, PICTURES + 1, &reader));
        CHECK(17, !AImageReader_getWindow(reader, &surface));
    }
    CHECK(7, !AMediaCodec_configure(codec, format, surface, 0, 0));
    CHECK(8, !AMediaCodec_start(codec));
    int read = 0, loudest = 0;
    // Until the end comes out. Each turn waits a little for either side.
    for (int turn = 0;; turn++) {
        CHECK(9, turn < 5000);
        long at = read ? -1 : AMediaCodec_dequeueInputBuffer(codec, 1000);
        if (at >= 0) {
            unsigned long room = 0;
            unsigned char *into = AMediaCodec_getInputBuffer(codec, at, &room);
            CHECK(10, into);
            long size = AMediaExtractor_readSampleData(extractor, into, room);
            read = size < 0;
            long time = read ? 0 : AMediaExtractor_getSampleTime(extractor);
            CHECK(11, !AMediaCodec_queueInputBuffer(codec, at, 0, read ? 0 : size, time,
                                                    read ? END : 0));
            AMediaExtractor_advance(extractor);
        }
        Info info = {0};
        at = AMediaCodec_dequeueOutputBuffer(codec, &info, 1000);
        if (at < 0)
            continue;
        const short *samples = video ? 0 : (void *)AMediaCodec_getOutputBuffer(codec, at, 0);
        for (int i = 0; samples && i < info.size / 2; i++) {
            int sample = samples[info.offset / 2 + i];
            loudest = sample > loudest ? sample : loudest;
        }
        CHECK(12, !AMediaCodec_releaseOutputBuffer(codec, at, video && info.size));
        if (info.flags & END)
            break;
    }
    if (video) {
        int wrong = look(reader);
        CHECK(wrong, !wrong);
    } else {
        puts(loudest > 100 ? "a sound" : "silence");
    }
    CHECK(13, !AMediaCodec_stop(codec));
    CHECK(14, !AMediaCodec_delete(codec));
    if (video)
        AImageReader_delete(reader);
    return 0;
}

// Enters bionic as the NDK's crtbegin does, with no constructors.
__attribute__((used)) static void start(void *arguments) {
    static void *const none[6];
    __libc_init(arguments, 0, run, none);
}
__asm__(".globl _start\n_start:\n mov x29, #0\n mov x30, #0\n mov x0, sp\n b start\n");
