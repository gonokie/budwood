# 2. Drawing: a Vulkan driver whose calls run on the Mac

- **Status:** proposed.
- **Date:** 2026-12-22
- **Issues:** #9 (graphics), #279 (graphics buffers), #286 (this driver)

## Context

Android apps draw with OpenGL ES or Vulkan. The image budwood runs has no
driver for either, because a device's vendor partition supplies them. It does
have ANGLE, which implements OpenGL ES on top of Vulkan, and Android's Vulkan
loader.

What was tried, on an Apple M3 Max with macOS 27:

1. **Android uses the image's ANGLE when asked.** With
   `persist.graphics.egl=angle`, apps load it, and it stops only for want of a
   Vulkan device: `Internal Vulkan error (-3)`. So a Vulkan driver is the only
   missing part that has shown itself so far.
2. **MoltenVK, which implements Vulkan on Metal, can draw straight into
   budwood's graphics buffers.** A test mapped a file laid out as a buffer is
   (a 16 KiB header, then the pixels) twice. MoltenVK 1.4.2 imported the first
   mapping's pixels with `VK_EXT_external_memory_host` and cleared a linear
   image in them. The second mapping showed all 65,536 pixels right, with no
   copy.

3. **MoltenVK meets the requirements found in ANGLE's source.** To start,
   ANGLE needs Vulkan 1.1, a queue for graphics and compute, and memory. It
   enables other extensions only if the device lists them. For OpenGL ES 3 it
   also wants standard sample locations, independent blending, enough uniform
   buffers for each stage, and either transform feedback or shader writes from
   the vertex stage. MoltenVK reports all of these, with shader writes in place
   of transform feedback.

Not tried yet: ANGLE actually running on MoltenVK. MoltenVK has no
`VK_EXT_provoking_vertex`, so flat-shaded triangles may take their colour from
the wrong corner.

## Decision

**budwood supplies `vulkan.budwood.so`, a guest library with no logic of its
own. Each Vulkan function in it is a system call, which budwood answers by
calling a Vulkan library on the Mac.**

- **The guest library** is written by budwood itself, as
  `mapper.budwood.so` is (#279). There is no prebuilt guest binary, and no
  guest compiler is needed.
- **Arguments** are structures full of guest pointers, so the host has to
  copy and translate them. That code is generated from the Vulkan registry
  (`vk.xml`), only for the functions and extensions budwood offers. The
  driver does not list any others.
- **Handles** given to the guest are numbers in a table for each process. The
  host looks them up, and never treats a guest's value as a pointer.
- **Memory** the guest can map is guest memory from the start, imported into
  Vulkan with `VK_EXT_external_memory_host`. Mapping it copies nothing.
- **Graphics buffers** are imported the same way, for
  `VK_ANDROID_external_memory_android_hardware_buffer`.
- **Fences** that Android passes as file descriptors are budwood's own
  objects, signalled when the host's work is done. MoltenVK has no such
  descriptors.
- **The host library** is MoltenVK: Apache-2.0, like budwood, and released as
  a binary for macOS. Only standard Vulkan is asked of it, so
  another can take its place. KosmicKrisp, Mesa's driver on Metal 4, is the
  one to compare it with.

## Alternatives

- **gfxstream**, which #9 names. It is what Android's emulator uses, so its
  protocol is proven and already covers most of Vulkan. But its guest half is
  a large C++ library that must be built for Android and shipped, and its host
  half is another large build. It exists to cross from a virtual machine's
  kernel to another process. In budwood the host already sees the guest's
  memory, so most of that is not needed. **It is the fallback if generating
  the translation proves too large.**
- **Forwarding OpenGL ES** to an ANGLE on the Mac. Probably quicker to a first
  picture, but Vulkan apps would still have no driver.
- **Drawing in software.** The simplest, but slow.

## Risks

- **ANGLE may still not work on MoltenVK**, whatever its source says. The
  first step shows this before most of the driver is written.
- **A call per function may be slow** for apps that record many commands. If
  measurements say so, recording can be batched in the guest.
- **A crash in the host's Vulkan library ends every app**, since they share one
  host process ([0001](0001-multiple-processes.md)). Vulkan libraries trust
  their callers to follow the rules, and guests may not. Checking handles and
  sizes removes some of the danger. Moving the library into a process of its
  own would contain the rest, and the design leaves room for that.

## Steps

1. The driver answers enough for ANGLE to start: instance, device and
   queries.
2. Memory, buffers, images and commands: a guest program clears a graphics
   buffer to a colour through OpenGL ES, and reads the colour back.
3. Shaders and pipelines: SystemUI draws its first frame into a buffer.

Putting that frame in a macOS window is separate work under #9.
