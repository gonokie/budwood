// Vulkan 1.1 through Android's own loader, with extensions that later
// versions have within.
//
// Linked to the image's libraries, as the NDK links a program. Has a shader
// add one to a number of one buffer and leave it in another, whose descriptors
// go to the command buffer itself: written one by one, and then by a template.
// What Vulkan does not look at in either is junk, as it may be. Then asks how
// much memory there is. Prints the numbers, and exits with that of the first
// check that fails, or 0.

typedef unsigned long u64;
typedef unsigned u32;

int vkCreateInstance(const void *, const void *, void **);
int vkEnumeratePhysicalDevices(void *, u32 *, void **);
void vkGetPhysicalDeviceMemoryProperties2(void *, void *);
int vkEnumerateDeviceExtensionProperties(void *, const char *, u32 *, void *);
int vkCreateDevice(void *, const void *, const void *, void **);
void *vkGetDeviceProcAddr(void *, const char *);
void vkGetDeviceQueue(void *, u32, u32, void **);
int vkCreateBuffer(void *, const void *, const void *, u64 *);
void vkGetBufferMemoryRequirements(void *, u64, void *);
int vkAllocateMemory(void *, const void *, const void *, u64 *);
int vkBindBufferMemory(void *, u64, u64, u64);
int vkMapMemory(void *, u64, u64, u64, u32, void **);
int vkCreateShaderModule(void *, const void *, const void *, u64 *);
int vkCreateDescriptorSetLayout(void *, const void *, const void *, u64 *);
int vkCreatePipelineLayout(void *, const void *, const void *, u64 *);
int vkCreateComputePipelines(void *, u64, u32, const void *, const void *, u64 *);
int vkCreateDescriptorUpdateTemplate(void *, const void *, const void *, u64 *);
int vkCreateCommandPool(void *, const void *, const void *, u64 *);
int vkAllocateCommandBuffers(void *, const void *, void **);
int vkBeginCommandBuffer(void *, const void *);
void vkCmdBindPipeline(void *, u32, u64);
void vkCmdPipelineBarrier(void *, u32, u32, u32, u32, const void *, u32, const void *, u32,
                          const void *);
void vkCmdDispatch(void *, u32, u32, u32);
int vkEndCommandBuffer(void *);
int vkQueueSubmit(void *, u32, const void *, u64);
int vkQueueWaitIdle(void *);
void vkDestroyDevice(void *, const void *);
void vkDestroyInstance(void *, const void *);

int strcmp(const char *, const char *);
int printf(const char *, ...);
void exit(int) __attribute__((noreturn));
void __libc_init(void *, void (*)(void), int (*)(int, char **, char **), const void *);

#define CHECK(n, x)                                                            \
    do {                                                                       \
        if (!(x))                                                              \
            return n;                                                          \
    } while (0)

// What Vulkan 1.1 does not look at.
#define JUNK 0xdeadbeefUL

static const char *const EXTENSIONS[] = {
    "VK_KHR_push_descriptor",
    "VK_EXT_memory_budget",
    "VK_KHR_maintenance4",
    "VK_EXT_4444_formats",
};

// `out.number = in.number + 1`, as SPIR-V 1.0.
#define OP(words, op) ((words) << 16 | (op))
static const u32 SHADER[] = {
    0x07230203, 0x10000, 0, 17, 0,
    OP(2, 17), 1,                      // OpCapability Shader
    OP(3, 14), 0, 1,                   // OpMemoryModel Logical GLSL450
    OP(5, 15), 5, 1, 0x6e69616d, 0,    // OpEntryPoint GLCompute %1 "main"
    OP(6, 16), 1, 17, 1, 1, 1,         // OpExecutionMode %1 LocalSize 1 1 1
    OP(5, 72), 5, 0, 35, 0,            // OpMemberDecorate %5 0 Offset 0
    OP(3, 71), 5, 3,                   // OpDecorate %5 BufferBlock
    OP(4, 71), 7, 34, 0,               // OpDecorate %7 DescriptorSet 0
    OP(4, 71), 7, 33, 0,               // OpDecorate %7 Binding 0
    OP(4, 71), 8, 34, 0,               // OpDecorate %8 DescriptorSet 0
    OP(4, 71), 8, 33, 1,               // OpDecorate %8 Binding 1
    OP(2, 19), 2,                      // %2 = OpTypeVoid
    OP(3, 33), 3, 2,                   // %3 = OpTypeFunction %2
    OP(4, 21), 4, 32, 0,               // %4 = OpTypeInt 32 0
    OP(3, 30), 5, 4,                   // %5 = OpTypeStruct %4
    OP(4, 32), 6, 2, 5,                // %6 = OpTypePointer Uniform %5
    OP(4, 59), 6, 7, 2,                // %7 = OpVariable %6 Uniform
    OP(4, 59), 6, 8, 2,                // %8 = OpVariable %6 Uniform
    OP(4, 43), 4, 9, 0,                // %9 = OpConstant %4 0
    OP(4, 43), 4, 10, 1,               // %10 = OpConstant %4 1
    OP(4, 32), 11, 2, 4,               // %11 = OpTypePointer Uniform %4
    OP(5, 54), 2, 1, 0, 3,             // %1 = OpFunction %2 None %3
    OP(2, 248), 12,                    // %12 = OpLabel
    OP(5, 65), 11, 13, 7, 9,           // %13 = OpAccessChain %11 %7 %9
    OP(4, 61), 4, 14, 13,              // %14 = OpLoad %4 %13
    OP(5, 128), 4, 15, 14, 10,         // %15 = OpIAdd %4 %14 %10
    OP(5, 65), 11, 16, 8, 9,           // %16 = OpAccessChain %11 %8 %9
    OP(3, 62), 16, 15,                 // OpStore %16 %15
    OP(1, 253),                        // OpReturn
    OP(1, 56),                         // OpFunctionEnd
};

typedef struct {
    u64 buffer, offset, range;
} BufferInfo;

typedef struct {
    u32 type;
    const void *next;
    u64 set;
    u32 binding, element, count, kind;
    const void *images;
    const BufferInfo *buffers;
    const void *texels;
} Write;

static struct {
    char name[256];
    u32 version;
} offered[256];

static void *instance, *device, *queue;
static void (*push)(void *, u32, u64, u32, u32, const Write *);
static void (*push_with)(void *, u64, u64, u32, const void *);

// The GPU's memory, and how much of it is free.
static struct {
    u32 type;
    void *next;
    u64 budget[16], usage[16];
} budget = {.type = 1000237000};
static struct {
    u32 type;
    void *next;
    u32 types;
    struct {
        u32 flags, heap;
    } type_of[32];
    u32 heaps;
    struct {
        u64 size;
        u32 flags;
    } heap[16];
} memory = {.type = 1000059006, .next = &budget};

// The buffers, and the number that each starts with.
static BufferInfo buffers[3];
static u32 *numbers[3];

static u64 layout, pipeline, template;

// Has a device of Vulkan 1.1 with the extensions, and their functions.
static int open_device(void) {
    struct {
        u32 type;
        const void *next;
        const char *app;
        u32 app_version;
        const char *engine;
        u32 engine_version, api;
    } app = {0, 0, "push", 1, "push", 1, 1 << 22 | 1 << 12};
    struct {
        u32 type;
        const void *next;
        u32 flags;
        const void *app;
        u32 layers;
        const void *layer_names;
        u32 extensions;
        const void *names;
    } instance_info = {1, 0, 0, &app, 0, 0, 0, 0};
    void *gpu;
    CHECK(1, vkCreateInstance(&instance_info, 0, &instance) == 0);
    u32 count = 1;
    CHECK(2, vkEnumeratePhysicalDevices(instance, &count, &gpu) >= 0 && count == 1);

    count = 256;
    CHECK(3, vkEnumerateDeviceExtensionProperties(gpu, 0, &count, offered) == 0);
    for (u32 i = 0; i < 4; i++) {
        u32 at = 0;
        while (at < count && strcmp(offered[at].name, EXTENSIONS[i]))
            at++;
        CHECK(4, at < count);
    }
    float priority = 1;
    struct {
        u32 type;
        const void *next;
        u32 flags, family, count;
        const float *priorities;
    } queue_info = {2, 0, 0, 0, 1, &priority};
    struct {
        u32 type;
        const void *next;
        u32 flags, queues;
        const void *queue_infos;
        u32 layers;
        const void *layer_names;
        u32 extensions;
        const void *names, *features;
    } device_info = {3, 0, 0, 1, &queue_info, 0, 0, 4, EXTENSIONS, 0};
    CHECK(5, vkCreateDevice(gpu, &device_info, 0, &device) == 0);
    vkGetDeviceQueue(device, 0, 0, &queue);
    push = vkGetDeviceProcAddr(device, "vkCmdPushDescriptorSetKHR");
    push_with = vkGetDeviceProcAddr(device, "vkCmdPushDescriptorSetWithTemplateKHR");
    CHECK(6, push && push_with);
    CHECK(7, vkGetDeviceProcAddr(device, "vkGetDeviceBufferMemoryRequirementsKHR"));

    vkGetPhysicalDeviceMemoryProperties2(gpu, &memory);
    CHECK(8, budget.budget[0] != 0);
    return 0;
}

// Makes the buffers, in memory that the program sees too.
static int make_buffers(void) {
    struct {
        u32 type;
        const void *next;
        u32 flags;
        u64 size;
        u32 usage, sharing, families;
        const u32 *family;
    } buffer_info = {12, 0, 0, 256, 0x20, 0, 0, 0};
    for (int i = 0; i < 3; i++) {
        CHECK(9, vkCreateBuffer(device, &buffer_info, 0, &buffers[i].buffer) == 0);
        buffers[i].offset = 0;
        buffers[i].range = 4;
        struct {
            u64 size, alignment;
            u32 types;
        } needs;
        vkGetBufferMemoryRequirements(device, buffers[i].buffer, &needs);
        u32 kind = 0;
        while (kind < memory.types &&
               !(needs.types >> kind & 1 && (memory.type_of[kind].flags & 6) == 6))
            kind++;
        CHECK(10, kind < memory.types);
        struct {
            u32 type;
            const void *next;
            u64 size;
            u32 kind;
        } allocate = {5, 0, needs.size, kind};
        u64 allocated;
        CHECK(11, vkAllocateMemory(device, &allocate, 0, &allocated) == 0);
        CHECK(12, vkBindBufferMemory(device, buffers[i].buffer, allocated, 0) == 0);
        void *at;
        CHECK(13, vkMapMemory(device, allocated, 0, ~0UL, 0, &at) == 0);
        numbers[i] = at;
        *numbers[i] = 0;
    }
    *numbers[0] = 41;
    return 0;
}

// Makes the shader's pipeline, whose one set of descriptors is pushed, and a
// template for that.
static int make_pipeline(void) {
    struct {
        u32 binding, kind, count, stages;
        const void *samplers;
    } bindings[2] = {{0, 7, 1, 0x20, 0}, {1, 7, 1, 0x20, 0}};
    struct {
        u32 type;
        const void *next;
        u32 flags, count;
        const void *bindings;
    } set_info = {32, 0, 1, 2, bindings};
    u64 set, shader;
    CHECK(14, vkCreateDescriptorSetLayout(device, &set_info, 0, &set) == 0);
    struct {
        u32 type;
        const void *next;
        u32 flags, sets;
        const u64 *set;
        u32 ranges;
        const void *range;
    } layout_info = {30, 0, 0, 1, &set, 0, 0};
    CHECK(15, vkCreatePipelineLayout(device, &layout_info, 0, &layout) == 0);
    struct {
        u32 type;
        const void *next;
        u32 flags;
        u64 size;
        const u32 *code;
    } shader_info = {16, 0, 0, sizeof SHADER, SHADER};
    CHECK(16, vkCreateShaderModule(device, &shader_info, 0, &shader) == 0);
    struct {
        u32 type;
        const void *next;
        u32 flags;
        struct {
            u32 type;
            const void *next;
            u32 flags, stage;
            u64 module;
            const char *name;
            const void *constants;
        } stage;
        u64 layout, base;
        int base_index;
    } pipeline_info = {29, 0, 0, {18, 0, 0, 0x20, shader, "main", 0}, layout, 0, -1};
    CHECK(17, vkCreateComputePipelines(device, 0, 1, &pipeline_info, 0, &pipeline) == 0);

    struct {
        u32 binding, element, count, kind;
        u64 offset, stride;
    } entry = {0, 0, 2, 7, 0, sizeof(BufferInfo)};
    struct {
        u32 type;
        const void *next;
        u32 flags, count;
        const void *entries;
        u32 kind;
        u64 set;
        u32 point;
        u64 layout;
        u32 number;
    } template_info = {1000085000, 0, 0, 1, &entry, 1, JUNK, 1, layout, 0};
    CHECK(18, vkCreateDescriptorUpdateTemplate(device, &template_info, 0, &template) == 0);
    return 0;
}

// Runs the shader twice: from the first buffer to the second, whose
// descriptors are written, and from that to the third, by the template.
static int run_shader(void) {
    struct {
        u32 type;
        const void *next;
        u32 flags, family;
    } pool_info = {39, 0, 0, 0};
    u64 pool;
    CHECK(19, vkCreateCommandPool(device, &pool_info, 0, &pool) == 0);
    struct {
        u32 type;
        const void *next;
        u64 pool;
        u32 level, count;
    } commands_info = {40, 0, pool, 0, 1};
    void *commands;
    CHECK(20, vkAllocateCommandBuffers(device, &commands_info, &commands) == 0);
    struct {
        u32 type;
        const void *next;
        u32 flags;
        const void *inherited;
    } begin = {42, 0, 1, 0};
    CHECK(21, vkBeginCommandBuffer(commands, &begin) == 0);
    vkCmdBindPipeline(commands, 1, pipeline);
    Write writes[2] = {
        {35, 0, JUNK, 0, 0, 1, 7, (void *)JUNK, &buffers[0], (void *)JUNK},
        {35, 0, JUNK, 1, 0, 1, 7, (void *)JUNK, &buffers[1], (void *)JUNK},
    };
    push(commands, 1, layout, 0, 2, writes);
    vkCmdDispatch(commands, 1, 1, 1);
    struct {
        u32 type;
        const void *next;
        u32 from, to;
    } barrier = {46, 0, 0x40, 0x20};
    vkCmdPipelineBarrier(commands, 0x800, 0x800, 0, 1, &barrier, 0, 0, 0, 0);
    push_with(commands, template, layout, 0, &buffers[1]);
    vkCmdDispatch(commands, 1, 1, 1);
    CHECK(22, vkEndCommandBuffer(commands) == 0);
    struct {
        u32 type;
        const void *next;
        u32 waits;
        const void *wait, *stages;
        u32 count;
        void *const *commands;
        u32 signals;
        const void *signal;
    } submit = {4, 0, 0, 0, 0, 1, &commands, 0, 0};
    CHECK(23, vkQueueSubmit(queue, 1, &submit, 0) == 0);
    CHECK(24, vkQueueWaitIdle(queue) == 0);
    return 0;
}

static int run(int argc, char **argv, char **envp) {
    (void)argc, (void)argv, (void)envp;
    int (*const steps[])(void) = {open_device, make_buffers, make_pipeline, run_shader};
    for (int i = 0; i < 4; i++) {
        int failed = steps[i]();
        if (failed)
            return failed;
    }
    printf("%u %u %u\n", *numbers[0], *numbers[1], *numbers[2]);
    vkDestroyDevice(device, 0);
    vkDestroyInstance(instance, 0);
    return 0;
}

// Enters bionic as the NDK's crtbegin does, with no constructors.
__attribute__((used)) static void start(void *arguments) {
    static void *const none[6];
    __libc_init(arguments, 0, run, none);
}
__asm__(".globl _start\n_start:\n mov x29, #0\n mov x30, #0\n mov x0, sp\n b start\n");
