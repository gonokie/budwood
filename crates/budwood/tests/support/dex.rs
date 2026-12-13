//! A minimal dex file writer, so the Android tests can run Java code without
//! a JDK or `d8`: one class, `Hello`, whose `main` prints a line, after
//! working the garbage collector if asked to.
//!
//! The layout follows the dex format specification
//! (<https://source.android.com/docs/core/runtime/dex-format>): the header,
//! then the ID tables, then a data section holding the code, parameter
//! lists, string data, class data and the map. ART checks the Adler-32
//! checksum but not the SHA-1 signature, which is left zero.

use std::collections::BTreeMap;

const HEADER_SIZE: u32 = 0x70;
const ENDIAN_CONSTANT: u32 = 0x1234_5678;
const NO_INDEX: u32 = u32::MAX;
const ACC_PUBLIC: u32 = 0x1;
const ACC_STATIC: u32 = 0x8;

// Map item types.
const TYPE_HEADER_ITEM: u16 = 0x0000;
const TYPE_STRING_ID_ITEM: u16 = 0x0001;
const TYPE_TYPE_ID_ITEM: u16 = 0x0002;
const TYPE_PROTO_ID_ITEM: u16 = 0x0003;
const TYPE_FIELD_ID_ITEM: u16 = 0x0004;
const TYPE_METHOD_ID_ITEM: u16 = 0x0005;
const TYPE_CLASS_DEF_ITEM: u16 = 0x0006;
const TYPE_MAP_LIST: u16 = 0x1000;
const TYPE_TYPE_LIST: u16 = 0x1001;
const TYPE_CLASS_DATA_ITEM: u16 = 0x2000;
const TYPE_CODE_ITEM: u16 = 0x2001;
const TYPE_STRING_DATA_ITEM: u16 = 0x2002;

const CLASS: &str = "LHello;";
const OBJECT: &str = "Ljava/lang/Object;";
const PRINT_STREAM: &str = "Ljava/io/PrintStream;";
const STRING: &str = "Ljava/lang/String;";
const STRING_ARRAY: &str = "[Ljava/lang/String;";
const SYSTEM: &str = "Ljava/lang/System;";
const VOID: &str = "V";
/// The shorty of `main` and `println`: they return void and take one
/// reference. `System.gc`'s is `V`, the same string as [`VOID`].
const SHORTY: &str = "VL";
/// The length of the arrays [`collector_workout`] allocates.
const WORKOUT_ARRAY: u16 = 0x4000;

/// A dex file defining `public class Hello` whose
/// `public static void main(String[])` runs `System.out.println(message)`.
pub fn hello(message: &str) -> Vec<u8> {
    program(message, 0)
}

/// Like [`hello`], but `main` first allocates an array and runs
/// `System.gc()`, `rounds` times.
pub fn collector_workout(message: &str, rounds: u16) -> Vec<u8> {
    assert!(rounds > 0, "at least one round");
    program(message, rounds)
}

fn program(message: &str, rounds: u16) -> Vec<u8> {
    // Strings sort by UTF-16 code units, which for ASCII is byte order.
    assert!(message.is_ascii(), "the writer only encodes ASCII strings");
    let strings = Indexed::new([
        CLASS,
        OBJECT,
        PRINT_STREAM,
        STRING,
        STRING_ARRAY,
        SYSTEM,
        VOID,
        SHORTY,
        "gc",
        "main",
        "out",
        "println",
        message,
    ]);
    // Types sort by their descriptor's string index, which is the same order.
    let types = Indexed::new([
        CLASS,
        OBJECT,
        PRINT_STREAM,
        STRING,
        STRING_ARRAY,
        SYSTEM,
        VOID,
    ]);
    let ty = |name| u16::try_from(types.index(name)).expect("few types");
    // Prototypes sort by return type, then parameters; all return void,
    // and no parameters come first.
    let mut protos = [None, Some(STRING), Some(STRING_ARRAY)];
    protos.sort_by_key(|param| param.map(ty));
    let proto = |param| {
        u16::try_from(protos.iter().position(|p| *p == param).expect("a proto"))
            .expect("few protos")
    };
    // Methods sort by class, then name, then prototype.
    let mut methods = [
        (CLASS, "main", Some(STRING_ARRAY)),
        (PRINT_STREAM, "println", Some(STRING)),
        (SYSTEM, "gc", None),
    ];
    methods.sort_by_key(|&(class, name, param)| (ty(class), strings.index(name), proto(param)));
    let method = |name| methods.iter().position(|m| m.1 == name).expect("a method");

    // The ID tables' offsets, in the order they follow the header.
    let string_ids = HEADER_SIZE;
    let type_ids = string_ids + 4 * strings.len();
    let proto_ids = type_ids + 4 * types.len();
    let field_ids = proto_ids + 12 * len(&protos);
    let method_ids = field_ids + 8;
    let class_defs = method_ids + 8 * len(&methods);
    let data_off = class_defs + 32;

    let mut data = Data::new(data_off);
    let println = u16::try_from(method("println")).expect("few methods");
    let gc = u16::try_from(method("gc")).expect("few methods");
    let message_index = u16::try_from(strings.index(message)).expect("few strings");
    let mut insns: Vec<u16> = Vec::new();
    if rounds > 0 {
        // for (v0 = rounds; v0 != 0; v0--) { new String[WORKOUT_ARRAY]; System.gc(); }
        insns.extend([
            0x0013,
            rounds, // const/16 v0, #rounds
            0x0113,
            WORKOUT_ARRAY, // const/16 v1, #WORKOUT_ARRAY
            0x1123,
            ty(STRING_ARRAY), // new-array v1, v1, type@String[]
            0x0071,
            gc,
            0, // invoke-static {}, method@gc
            0x00d8,
            0xff00, // add-int/lit8 v0, v0, #-1
            0x0039,
            0xfff7, // if-nez v0, -9 (back to the const/16 v1)
        ]);
    }
    // v0 = System.out; v1 = message; v0.println(v1); return.
    insns.extend([
        0x0062,
        0, // sget-object v0, field@0
        0x011a,
        message_index, // const-string v1, string@message
        0x206e,
        println,
        0x0010, // invoke-virtual {v0, v1}, method@println
        0x000e, // return-void
    ]);
    data.align(4);
    let code = data.offset();
    // registers (v0, v1 and the argument), ins, outs, tries, debug info.
    for half in [3u16, 1, 2, 0] {
        data.put(&half.to_le_bytes());
    }
    data.put(&0u32.to_le_bytes());
    data.put(&len(&insns).to_le_bytes());
    for unit in insns {
        data.put(&unit.to_le_bytes());
    }
    // Each prototype's parameter list, if it has parameters.
    let mut type_lists = Vec::new();
    let mut parameters = Vec::new();
    for param in protos {
        let Some(param) = param else {
            parameters.push(0);
            continue;
        };
        data.align(4);
        type_lists.push(data.offset());
        parameters.push(data.offset());
        data.put(&1u32.to_le_bytes());
        data.put(&ty(param).to_le_bytes());
    }
    let mut string_data = Vec::new();
    for s in strings.iter() {
        string_data.push(data.offset());
        data.put(&uleb128(len(s.as_bytes())));
        data.put(s.as_bytes());
        data.put(&[0]);
    }
    // No fields; one direct method (main), no virtual methods.
    let class_data = data.offset();
    for value in [
        0,
        0,
        1,
        0,
        u32::try_from(method("main")).expect("few methods"),
        ACC_PUBLIC | ACC_STATIC,
        code,
    ] {
        data.put(&uleb128(value));
    }
    data.align(4);
    let map = data.offset();
    let entries = [
        (TYPE_HEADER_ITEM, 1, 0),
        (TYPE_STRING_ID_ITEM, strings.len(), string_ids),
        (TYPE_TYPE_ID_ITEM, types.len(), type_ids),
        (TYPE_PROTO_ID_ITEM, len(&protos), proto_ids),
        (TYPE_FIELD_ID_ITEM, 1, field_ids),
        (TYPE_METHOD_ID_ITEM, len(&methods), method_ids),
        (TYPE_CLASS_DEF_ITEM, 1, class_defs),
        (TYPE_CODE_ITEM, 1, code),
        (TYPE_TYPE_LIST, len(&type_lists), type_lists[0]),
        (TYPE_STRING_DATA_ITEM, strings.len(), string_data[0]),
        (TYPE_CLASS_DATA_ITEM, 1, class_data),
        (TYPE_MAP_LIST, 1, map),
    ];
    data.put(&len(&entries).to_le_bytes());
    for (kind, count, offset) in entries {
        data.put(&kind.to_le_bytes());
        data.put(&0u16.to_le_bytes());
        data.put(&count.to_le_bytes());
        data.put(&offset.to_le_bytes());
    }
    let file_size = data.offset();

    let mut dex = Vec::new();
    let words = |dex: &mut Vec<u8>, values: &[u32]| {
        for value in values {
            dex.extend_from_slice(&value.to_le_bytes());
        }
    };
    dex.extend_from_slice(b"dex\n035\0");
    dex.extend_from_slice(&[0; 24]); // checksum and signature, filled in below
    words(
        &mut dex,
        &[file_size, HEADER_SIZE, ENDIAN_CONSTANT, 0, 0, map],
    );
    words(
        &mut dex,
        &[strings.len(), string_ids, types.len(), type_ids],
    );
    words(
        &mut dex,
        &[
            len(&protos),
            proto_ids,
            1,
            field_ids,
            len(&methods),
            method_ids,
        ],
    );
    words(&mut dex, &[1, class_defs, file_size - data_off, data_off]);
    assert_eq!(len(&dex), HEADER_SIZE);
    words(&mut dex, &string_data);
    let type_names: Vec<u32> = types.iter().map(|t| strings.index(t)).collect();
    words(&mut dex, &type_names);
    // All prototypes return void; most take one reference.
    for (param, list) in protos.iter().zip(&parameters) {
        let shorty = if param.is_some() { SHORTY } else { VOID };
        words(&mut dex, &[strings.index(shorty), types.index(VOID), *list]);
    }
    // System.out, a PrintStream.
    dex.extend_from_slice(&ty(SYSTEM).to_le_bytes());
    dex.extend_from_slice(&ty(PRINT_STREAM).to_le_bytes());
    words(&mut dex, &[strings.index("out")]);
    for (class, name, param) in methods {
        dex.extend_from_slice(&ty(class).to_le_bytes());
        dex.extend_from_slice(&proto(param).to_le_bytes());
        words(&mut dex, &[strings.index(name)]);
    }
    words(
        &mut dex,
        &[
            types.index(CLASS),
            ACC_PUBLIC,
            types.index(OBJECT),
            0,
            NO_INDEX,
            0,
            class_data,
            0,
        ],
    );
    assert_eq!(len(&dex), data_off);
    dex.extend_from_slice(&data.bytes);
    assert_eq!(len(&dex), file_size);
    let checksum = adler32(&dex[12..]);
    dex[8..12].copy_from_slice(&checksum.to_le_bytes());
    dex
}

/// Names in sorted order, looked up by name.
struct Indexed<'a>(BTreeMap<&'a str, u32>);

impl<'a> Indexed<'a> {
    fn new<const N: usize>(names: [&'a str; N]) -> Self {
        let mut sorted = names.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), N, "names must be distinct");
        Self(sorted.into_iter().zip(0..).collect())
    }

    fn index(&self, name: &str) -> u32 {
        self.0[name]
    }

    fn len(&self) -> u32 {
        u32::try_from(self.0.len()).expect("small tables")
    }

    fn iter(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.0.keys().copied()
    }
}

/// The data section, as it is laid out from its file offset.
struct Data {
    start: u32,
    bytes: Vec<u8>,
}

impl Data {
    fn new(start: u32) -> Self {
        Self {
            start,
            bytes: Vec::new(),
        }
    }

    fn offset(&self) -> u32 {
        self.start + len(&self.bytes)
    }

    fn put(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    fn align(&mut self, to: u32) {
        while !self.offset().is_multiple_of(to) {
            self.bytes.push(0);
        }
    }
}

fn len<T>(items: &[T]) -> u32 {
    u32::try_from(items.len()).expect("small tables")
}

/// Unsigned LEB128, as dex files encode most counts and offsets.
pub fn uleb128(mut value: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// The checksum in a dex file's header.
pub fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in bytes {
        a = (a + u32::from(byte)) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}
