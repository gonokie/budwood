// Draws a frame with a video in it. Each item is a rectangle of the display,
// from the back to the front, whose pixels are read from where the program that
// drew them left them. `gpu.rs` has the same `Item`.

#include <metal_stdlib>
using namespace metal;

struct Item {
    // Left, top, right and bottom: of the display's pixels it may be in, of
    // what shows of its layer, and of what of its picture may be read.
    float area[4];
    float bounds[4];
    float within[4];
    // From the display to the layer, and to the picture.
    float layer[6];
    float picture[6];
    // Its colour, if it has no picture.
    float color[4];
    // Black, and how much of each part goes into red, green and blue.
    float colors[6];
    float alpha;
    uint kind;
    uint opaque;
    // Pixels from one row to the next.
    uint stride;
    // Of a video, where each part starts, how far it is to the next row, and to
    // the next in it.
    uint parts[9];
    // How often to look for a pixel, across and down.
    uint looks[2];
    // What its colours are: 1 if Display P3's, and 2 more if as much light as
    // they say.
    uint gamut;
    // Whether the frame is in Display P3, and not in sRGB.
    uint wide;
};

constant uint COLOR = 0;
constant uint WIDE = 1;
constant uint SMALL = 2;
constant uint HALVES = 4;
constant uint TENS = 5;

// From light in sRGB to light in Display P3, and back.
constant float3x3 TO_P3 = float3x3(float3(0.8224621, 0.0331941, 0.0170827),
                                   float3(0.1775380, 0.9668058, 0.0723974),
                                   float3(0, 0, 0.9105199));
constant float3x3 TO_SRGB = float3x3(float3(1.2249401, -0.0420569, -0.0196376),
                                     float3(-0.2249404, 1.0420571, -0.0786361),
                                     float3(0, 0, 1.0982735));

struct Corner {
    float4 position [[position]];
};

vertex Corner corner(uint at [[vertex_id]],
                     constant Item &item [[buffer(0)]],
                     constant float2 &size [[buffer(1)]]) {
    float2 place = float2(at & 1 ? item.area[2] : item.area[0],
                          at & 2 ? item.area[3] : item.area[1]);
    return {float4(place.x / size.x * 2 - 1, 1 - place.y / size.y * 2, 0, 1)};
}

static float2 through(constant float (&map)[6], float2 at) {
    return float2(map[0] * at.x + map[1] * at.y + map[2],
                  map[3] * at.x + map[4] * at.y + map[5]);
}

// Between the four samples around `at`, none of them outside `from` and `to`.
template <typename Read>
static float4 between(float2 at, int2 from, int2 to, Read read) {
    float2 corner = floor(at - 0.5);
    float2 part = at - 0.5 - corner;
    int2 first = clamp(int2(corner), from, to);
    int2 last = clamp(int2(corner) + 1, from, to);
    float4 above = mix(read(first), read(int2(last.x, first.y)), part.x);
    float4 below = mix(read(int2(first.x, last.y)), read(last), part.x);
    return mix(above, below, part.y);
}

static float4 look(constant Item &item, device const uchar *pixels, float2 at) {
    int2 from = int2(item.within[0], item.within[1]);
    int2 to = int2(item.within[2], item.within[3]) - 1;
    uint stride = item.stride;
    if (item.kind == WIDE) {
        device const uchar4 *all = (device const uchar4 *)pixels;
        return between(at, from, to, [&](int2 p) {
            return float4(all[uint(p.y) * stride + uint(p.x)]) / 255;
        });
    }
    if (item.kind == SMALL) {
        device const ushort *all = (device const ushort *)pixels;
        return between(at, from, to, [&](int2 p) {
            uint pixel = all[uint(p.y) * stride + uint(p.x)];
            return float4(float(pixel >> 11) / 31, float(pixel >> 5 & 63) / 63,
                          float(pixel & 31) / 31, 1);
        });
    }
    if (item.kind == HALVES) {
        device const half4 *all = (device const half4 *)pixels;
        return between(at, from, to, [&](int2 p) {
            return float4(all[uint(p.y) * stride + uint(p.x)]);
        });
    }
    if (item.kind == TENS) {
        device const uint *all = (device const uint *)pixels;
        return between(at, from, to, [&](int2 p) {
            return unpack_unorm10a2_to_float(all[uint(p.y) * stride + uint(p.x)]);
        });
    }
    auto part = [&](uint which, int2 p) {
        return float(pixels[item.parts[3 * which] + uint(p.y) * item.parts[3 * which + 1] +
                            uint(p.x) * item.parts[3 * which + 2]]);
    };
    float bright = between(at, from, to, [&](int2 p) { return float4(part(0, p)); }).x;
    // A pair's colours are those of its left pixel, between the two rows.
    float2 half_way = float2(at.x / 2 + 0.25, at.y / 2);
    float4 color = between(half_way, from / 2, to / 2, [&](int2 p) {
        return float4(part(1, p), part(2, p), 0, 0);
    });
    float blue = color.x - 128;
    float red = color.y - 128;
    bright = (bright - item.colors[0]) * item.colors[1];
    float3 mixed = bright + float3(item.colors[2] * red,
                                   -item.colors[3] * blue - item.colors[4] * red,
                                   item.colors[5] * blue);
    return float4(saturate(mixed / 255), 1);
}

// The premultiplied `color` of `item`, as the frame has it. `gamut.rs` does it
// for sRGB, and says what each step is.
static float4 converted(constant Item &item, float4 color) {
    if (item.gamut == item.wide || color.a <= 0) {
        return color;
    }
    float3 own = color.rgb / color.a;
    if (!(item.gamut & 2)) {
        float3 size = abs(own);
        own = sign(own) * select(pow((size + 0.055) / 1.055, 2.4), size / 12.92, size <= 0.04045);
    }
    if (item.wide && !(item.gamut & 1)) {
        own = TO_P3 * own;
    } else if (!item.wide && (item.gamut & 1)) {
        own = TO_SRGB * own;
    }
    own = select(1.055 * pow(max(own, 0), 1 / 2.4) - 0.055, own * 12.92, own <= 0.0031308);
    return float4(saturate(own) * color.a, color.a);
}

fragment float4 pixel(Corner in [[stage_in]],
                      constant Item &item [[buffer(0)]],
                      device const uchar *pixels [[buffer(1)]]) {
    float2 at = in.position.xy;
    float2 on = through(item.layer, at);
    if (on.x < item.bounds[0] || on.y < item.bounds[1] || on.x >= item.bounds[2] ||
        on.y >= item.bounds[3]) {
        discard_fragment();
    }
    float4 color = 0;
    if (item.kind == COLOR) {
        color = float4(item.color[0], item.color[1], item.color[2], item.color[3]);
    } else {
        // Several of a picture that is made much smaller, so that none is left
        // out.
        uint2 looks = uint2(item.looks[0], item.looks[1]);
        for (uint y = 0; y < looks.y; y++) {
            for (uint x = 0; x < looks.x; x++) {
                float2 off = (float2(x, y) + 0.5) / float2(looks) - 0.5;
                color += look(item, pixels, through(item.picture, at + off));
            }
        }
        color /= float(looks.x * looks.y);
    }
    if (item.opaque) {
        color.a = 1;
    }
    return converted(item, color) * item.alpha;
}
