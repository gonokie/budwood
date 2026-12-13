//! What Android's init and apexd provide before any program runs, for roots
//! that hold an Android system image.
//!
//! Init loads the `build.prop` files into the system property area, which
//! Bionic maps from `/dev/__properties__`. Budwood builds the same area and
//! provides it as a read-only file. It uses the single-area layout Bionic
//! reads when `/dev/__properties__` is a file rather than a directory of
//! per-SELinux-context areas.
//!
//! Apexd mounts each APEX at `/apex/<name>` and lists the active ones in
//! `/apex/apex-info-list.xml`, which `linkerconfig` reads. Budwood expects
//! the APEXes already extracted there and provides the list.

use std::collections::BTreeMap;
use std::path::Path;

/// Where Bionic looks for the property area.
pub const PROPERTY_AREA_PATH: &[u8] = b"/dev/__properties__";

/// The property files init loads, in its order (`PropertyLoadBootDefaults`).
/// Later files override earlier ones.
const PROPERTY_FILES: &[&str] = &[
    "system/etc/prop.default",
    "system/build.prop",
    "system_ext/etc/build.prop",
    "vendor/default.prop",
    "vendor/build.prop",
    "odm/etc/build.prop",
    "product/etc/build.prop",
];

/// What the device budwood presents sets in its vendor properties, under
/// any the image sets. Its kernel has userfaultfd, so ART's compacting
/// collector can run, as devices enable it with `PRODUCT_ENABLE_UFFD_GC`;
/// without it, ART falls back to a collector its boot image was not
/// compiled for, and runs without the image.
const DEVICE_PROPERTIES: &[(&str, &str)] = &[("ro.dalvik.vm.enable_uffd_gc", "true")];

/// Where apexd lists the active APEXes.
pub const APEX_INFO_LIST_PATH: &[u8] = b"/apex/apex-info-list.xml";

/// Whether `root` holds an Android system image.
pub fn is_android_root(root: &Path) -> bool {
    root.join("system/build.prop").is_file()
}

/// The properties init would load from the image at `root`, on the device
/// budwood presents.
pub fn load_properties(root: &Path) -> BTreeMap<String, String> {
    let mut properties: BTreeMap<String, String> = DEVICE_PROPERTIES
        .iter()
        .map(|&(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    for file in PROPERTY_FILES {
        if let Ok(text) = std::fs::read_to_string(root.join(file)) {
            parse_properties(&text, &mut properties);
        }
    }
    properties
}

/// Adds the assignments in a `build.prop` file to `properties`.
///
/// Lines are `name=value`, or `name?=value` to set only an unset property.
/// Comments start with `#`; `import` lines are not followed.
fn parse_properties(text: &str, properties: &mut BTreeMap<String, String>) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("import ") {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let (name, optional) = match name.strip_suffix('?') {
            Some(name) => (name, true),
            None => (name, false),
        };
        let (name, value) = (name.trim(), value.trim());
        if name.is_empty() || (optional && properties.contains_key(name)) {
            continue;
        }
        properties.insert(name.to_owned(), value.to_owned());
    }
}

/// What an APEX's `apex_manifest.pb` says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApexManifest {
    /// The module name, which is also its directory under `/apex`.
    pub name: String,
    /// The version code.
    pub version: i64,
}

/// A malformed `apex_manifest.pb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadManifest;

impl ApexManifest {
    /// Decodes the fields budwood needs from the protobuf: `name` (field 1)
    /// and `version` (field 2). Other fields are skipped.
    pub fn parse(mut bytes: &[u8]) -> Result<Self, BadManifest> {
        let mut name = None;
        let mut version = 0;
        while !bytes.is_empty() {
            let key = read_varint(&mut bytes)?;
            match (key >> 3, key & 7) {
                (field, 0) => {
                    let value = read_varint(&mut bytes)?;
                    if field == 2 {
                        version = value.cast_signed();
                    }
                }
                (field, 2) => {
                    let len = usize::try_from(read_varint(&mut bytes)?).map_err(|_| BadManifest)?;
                    let (value, rest) = bytes.split_at_checked(len).ok_or(BadManifest)?;
                    if field == 1 {
                        name = Some(String::from_utf8(value.to_vec()).map_err(|_| BadManifest)?);
                    }
                    bytes = rest;
                }
                (_, 1) => bytes = bytes.get(8..).ok_or(BadManifest)?,
                (_, 5) => bytes = bytes.get(4..).ok_or(BadManifest)?,
                _ => return Err(BadManifest),
            }
        }
        Ok(Self {
            name: name.ok_or(BadManifest)?,
            version,
        })
    }
}

/// Reads a base-128 varint.
fn read_varint(bytes: &mut &[u8]) -> Result<u64, BadManifest> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = bytes.split_first().ok_or(BadManifest)?;
        *bytes = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(BadManifest)
}

/// The APEXes extracted under `root/apex`, by name.
pub fn installed_apexes(root: &Path) -> Vec<ApexManifest> {
    let Ok(entries) = std::fs::read_dir(root.join("apex")) else {
        return Vec::new();
    };
    let mut apexes: Vec<ApexManifest> = entries
        .filter_map(|entry| std::fs::read(entry.ok()?.path().join("apex_manifest.pb")).ok())
        .filter_map(|bytes| ApexManifest::parse(&bytes).ok())
        .collect();
    apexes.sort_by(|a, b| a.name.cmp(&b.name));
    apexes
}

/// `/apex/apex-info-list.xml` for `apexes`, all active and preinstalled on
/// the system partition, where the image keeps them.
pub fn apex_info_list(root: &Path, apexes: &[ApexManifest]) -> String {
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<apex-info-list>\n");
    for apex in apexes {
        let file = ["capex", "apex"]
            .iter()
            .map(|ext| format!("/system/apex/{}.{ext}", apex.name))
            .find(|path| root.join(&path[1..]).is_file())
            .unwrap_or_else(|| format!("/system/apex/{}.apex", apex.name));
        xml.push_str(&format!(
            "    <apex-info moduleName=\"{name}\" modulePath=\"{file}\" \
             preinstalledModulePath=\"{file}\" versionCode=\"{version}\" versionName=\"\" \
             isFactory=\"true\" isActive=\"true\" provideSharedApexLibs=\"false\" \
             partition=\"SYSTEM\"></apex-info>\n",
            name = xml_escape(&apex.name),
            file = xml_escape(&file),
            version = apex.version,
        ));
    }
    xml.push_str("</apex-info-list>\n");
    xml
}

/// Escapes text for an XML attribute value.
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Bionic's `prop_area`: a 128-byte header, then a trie of name segments
/// whose nodes point at property records. Offsets are from the start of the
/// data that follows the header; 0 means none.
#[derive(Debug)]
pub struct PropertyArea {
    data: Vec<u8>,
}

/// The area is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AreaFull;

/// Size of the whole area, as init creates it (`PA_SIZE`).
const AREA_SIZE: usize = 128 * 1024;
const HEADER_SIZE: usize = 128;
const AREA_MAGIC: u32 = 0x504f_5250; // "PROP"
const AREA_VERSION: u32 = 0xfc6e_d0ab;
/// Longest value, with its NUL, stored inline (`PROP_VALUE_MAX`).
const VALUE_MAX: usize = 92;
/// Set in a record's serial when its value is stored out of line.
const LONG_FLAG: u32 = 1 << 16;
/// What a long property's inline value says, for old readers.
const LONG_LEGACY_ERROR: &[u8] = b"Must use __system_property_read_callback() to read";
/// Where a long property's value offset sits in its record: after the
/// serial and the 56-byte error buffer.
const LONG_OFFSET_FIELD: usize = 4 + 56;

/// `prop_bt` (a trie node): name length, then the offsets of its property,
/// left and right siblings and first child, then the name.
mod node {
    pub(super) const NAMELEN: usize = 0;
    pub(super) const PROP: usize = 4;
    pub(super) const LEFT: usize = 8;
    pub(super) const RIGHT: usize = 12;
    pub(super) const CHILDREN: usize = 16;
    pub(super) const NAME: usize = 20;
}

/// `prop_info` (a property): serial, inline value, then the full name.
mod info {
    pub(super) const SERIAL: usize = 0;
    pub(super) const VALUE: usize = 4;
    pub(super) const NAME: usize = 4 + super::VALUE_MAX;
}

impl Default for PropertyArea {
    fn default() -> Self {
        Self::new()
    }
}

impl PropertyArea {
    /// An empty area: just the trie's root node.
    pub fn new() -> Self {
        Self {
            data: vec![0; node::NAME],
        }
    }

    /// Builds an area holding `properties`.
    pub fn from_properties<'a>(
        properties: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, AreaFull> {
        let mut area = Self::new();
        for (name, value) in properties {
            area.add(name, value)?;
        }
        Ok(area)
    }

    /// The area as Bionic maps it: header, data, zero padding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![0; AREA_SIZE];
        let used = u32::try_from(self.data.len()).expect("bounded by AREA_SIZE");
        out[0..4].copy_from_slice(&used.to_le_bytes());
        // Bytes 4..8 are the area serial, 0 until a property changes.
        out[8..12].copy_from_slice(&AREA_MAGIC.to_le_bytes());
        out[12..16].copy_from_slice(&AREA_VERSION.to_le_bytes());
        out[HEADER_SIZE..HEADER_SIZE + self.data.len()].copy_from_slice(&self.data);
        out
    }

    fn u32_at(&self, offset: usize) -> u32 {
        u32::from_le_bytes(self.data[offset..offset + 4].try_into().expect("4 bytes"))
    }

    fn set_u32(&mut self, offset: usize, value: u32) {
        self.data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Reserves `size` bytes, 4-byte aligned, as Bionic's `allocate_obj`.
    fn allocate(&mut self, size: usize) -> Result<usize, AreaFull> {
        let offset = self.data.len();
        let new_len = offset + size.next_multiple_of(4);
        if HEADER_SIZE + new_len > AREA_SIZE {
            return Err(AreaFull);
        }
        self.data.resize(new_len, 0);
        Ok(offset)
    }

    fn new_node(&mut self, name: &[u8]) -> Result<usize, AreaFull> {
        let offset = self.allocate(node::NAME + name.len() + 1)?;
        self.set_u32(
            offset + node::NAMELEN,
            u32::try_from(name.len()).expect("short"),
        );
        self.data[offset + node::NAME..offset + node::NAME + name.len()].copy_from_slice(name);
        Ok(offset)
    }

    fn node_name(&self, node: usize) -> &[u8] {
        let len = self.u32_at(node + node::NAMELEN) as usize;
        &self.data[node + node::NAME..node + node::NAME + len]
    }

    /// Finds the sibling named `name` in the tree rooted at `node`, adding it
    /// if absent. Siblings form a binary tree ordered by length, then bytes.
    fn find_or_add_sibling(&mut self, mut node: usize, name: &[u8]) -> Result<usize, AreaFull> {
        loop {
            let link = match compare_segments(name, self.node_name(node)) {
                std::cmp::Ordering::Equal => return Ok(node),
                std::cmp::Ordering::Less => node + node::LEFT,
                std::cmp::Ordering::Greater => node + node::RIGHT,
            };
            match self.u32_at(link) {
                0 => {
                    let added = self.new_node(name)?;
                    self.set_u32(link, offset_u32(added));
                    return Ok(added);
                }
                next => node = next as usize,
            }
        }
    }

    /// Adds a property, as init's first `__system_property_add` does. Names
    /// must be new, with no empty segment.
    pub fn add(&mut self, name: &str, value: &str) -> Result<(), AreaFull> {
        let mut node = 0;
        for segment in name.split('.') {
            assert!(
                !segment.is_empty(),
                "property name {name:?} has an empty segment"
            );
            node = match self.u32_at(node + node::CHILDREN) {
                0 => {
                    let child = self.new_node(segment.as_bytes())?;
                    self.set_u32(node + node::CHILDREN, offset_u32(child));
                    child
                }
                first => self.find_or_add_sibling(first as usize, segment.as_bytes())?,
            };
        }
        assert_eq!(
            self.u32_at(node + node::PROP),
            0,
            "property {name:?} added twice"
        );
        let record = self.new_record(name.as_bytes(), value.as_bytes())?;
        self.set_u32(node + node::PROP, offset_u32(record));
        Ok(())
    }

    /// Writes a `prop_info` record, with a long value stored after it.
    fn new_record(&mut self, name: &[u8], value: &[u8]) -> Result<usize, AreaFull> {
        let record = self.allocate(info::NAME + name.len() + 1)?;
        self.data[record + info::NAME..record + info::NAME + name.len()].copy_from_slice(name);
        if value.len() < VALUE_MAX {
            let serial = u32::try_from(value.len()).expect("short") << 24;
            self.set_u32(record + info::SERIAL, serial);
            self.data[record + info::VALUE..record + info::VALUE + value.len()]
                .copy_from_slice(value);
        } else {
            let long = self.allocate(value.len() + 1)?;
            self.data[long..long + value.len()].copy_from_slice(value);
            let error_len = u32::try_from(LONG_LEGACY_ERROR.len()).expect("short");
            self.set_u32(record + info::SERIAL, error_len << 24 | LONG_FLAG);
            let error = record + info::VALUE;
            self.data[error..error + LONG_LEGACY_ERROR.len()].copy_from_slice(LONG_LEGACY_ERROR);
            // The offset is from the record, not from the data start.
            self.set_u32(record + LONG_OFFSET_FIELD, offset_u32(long - record));
        }
        Ok(record)
    }
}

fn offset_u32(offset: usize) -> u32 {
    u32::try_from(offset).expect("bounded by AREA_SIZE")
}

/// Bionic's `cmp_prop_name`: shorter names first, then byte order.
fn compare_segments(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Looks a property up in a serialized area exactly as Bionic's
    /// `prop_area::find` and `__system_property_read_callback` do.
    fn lookup(area: &[u8], name: &str) -> Option<String> {
        let u32_at = |offset: usize| {
            u32::from_le_bytes(area[offset..offset + 4].try_into().unwrap()) as usize
        };
        assert_eq!(u32_at(8), AREA_MAGIC as usize);
        assert_eq!(u32_at(12), AREA_VERSION as usize);
        let data = HEADER_SIZE;
        let name_of = |node: usize| {
            let len = u32_at(data + node + node::NAMELEN);
            &area[data + node + node::NAME..data + node + node::NAME + len]
        };
        let mut node = 0;
        for segment in name.split('.') {
            let mut sibling = u32_at(data + node + node::CHILDREN);
            loop {
                if sibling == 0 {
                    return None;
                }
                match compare_segments(segment.as_bytes(), name_of(sibling)) {
                    std::cmp::Ordering::Equal => break,
                    std::cmp::Ordering::Less => sibling = u32_at(data + sibling + node::LEFT),
                    std::cmp::Ordering::Greater => sibling = u32_at(data + sibling + node::RIGHT),
                }
            }
            node = sibling;
        }
        let record = data + u32_at(data + node + node::PROP);
        if record == data {
            return None;
        }
        let serial = u32::try_from(u32_at(record + info::SERIAL)).unwrap();
        let stored_name = &area[record + info::NAME..];
        let end = stored_name.iter().position(|&b| b == 0).unwrap();
        assert_eq!(&stored_name[..end], name.as_bytes());
        let value = if serial & LONG_FLAG != 0 {
            let long = record + u32_at(record + LONG_OFFSET_FIELD);
            let end = area[long..].iter().position(|&b| b == 0).unwrap();
            &area[long..long + end]
        } else {
            let len = (serial >> 24) as usize;
            &area[record + info::VALUE..record + info::VALUE + len]
        };
        Some(String::from_utf8(value.to_vec()).unwrap())
    }

    #[test]
    fn properties_are_found_as_bionic_finds_them() {
        let props = [
            ("ro.build.version.sdk", "36"),
            ("ro.build.version.release", "16"),
            ("ro.product.cpu.abilist", "arm64-v8a"),
            ("ro.debuggable", "0"),
            ("persist.sys.locale", "en-US"),
            ("ro", "root-level"),
            ("a.b.c.d.e", ""),
        ];
        let area = PropertyArea::from_properties(props).unwrap().to_bytes();
        assert_eq!(area.len(), AREA_SIZE);
        for (name, value) in props {
            assert_eq!(lookup(&area, name).as_deref(), Some(value), "{name}");
        }
        assert_eq!(
            lookup(&area, "ro.build"),
            None,
            "an inner node has no value"
        );
        assert_eq!(lookup(&area, "ro.build.version.codename"), None);
        assert_eq!(lookup(&area, "missing"), None);
    }

    #[test]
    fn long_values_are_stored_out_of_line() {
        let long = "x".repeat(VALUE_MAX + 10);
        let exact = "y".repeat(VALUE_MAX - 1);
        let area = PropertyArea::from_properties([
            ("ro.long", long.as_str()),
            ("ro.exact", exact.as_str()),
        ])
        .unwrap()
        .to_bytes();
        assert_eq!(lookup(&area, "ro.long"), Some(long));
        assert_eq!(
            lookup(&area, "ro.exact"),
            Some(exact),
            "the longest inline value"
        );
    }

    #[test]
    fn header_and_alignment() {
        let area = PropertyArea::from_properties([("odd.n", "v")]).unwrap();
        assert!(area.data.len().is_multiple_of(4));
        let bytes = area.to_bytes();
        let used = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        assert_eq!(used, area.data.len());
        assert!(bytes[HEADER_SIZE + used..].iter().all(|&b| b == 0));
    }

    #[test]
    fn the_area_fills_up() {
        let mut area = PropertyArea::new();
        let value = "v".repeat(50);
        let mut added = 0;
        while area.add(&format!("p.n{added}"), &value).is_ok() {
            added += 1;
        }
        assert!(added > 500, "{added} properties fit");
        assert!(HEADER_SIZE + area.data.len() <= AREA_SIZE);
    }

    /// Encodes a manifest the way protoc would, with an extra field to skip.
    fn manifest_bytes(name: &str, version: u64) -> Vec<u8> {
        let mut out = vec![0x0a, u8::try_from(name.len()).unwrap()];
        out.extend_from_slice(name.as_bytes());
        out.push(0x10);
        let mut v = version;
        loop {
            let byte = u8::try_from(v & 0x7f).unwrap();
            v >>= 7;
            if v == 0 {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
        out.extend_from_slice(&[0x3a, 0x07]);
        out.extend_from_slice(b"libx.so");
        out
    }

    #[test]
    fn manifests() {
        let parsed = ApexManifest::parse(&manifest_bytes("com.android.art", 360_090_000)).unwrap();
        assert_eq!(
            parsed,
            ApexManifest {
                name: "com.android.art".into(),
                version: 360_090_000
            }
        );
        // The bytes from a real image's com.android.art manifest.
        let real = [
            0x0a, 0x0f, b'c', b'o', b'm', b'.', b'a', b'n', b'd', b'r', b'o', b'i', b'd', b'.',
            b'a', b'r', b't', 0x10, 0x9f, 0x96, 0xf3, 0xab, 0x01,
        ];
        assert_eq!(ApexManifest::parse(&real).unwrap().version, 360_499_999);
        assert_eq!(
            ApexManifest::parse(&real[..10]),
            Err(BadManifest),
            "truncated"
        );
        assert_eq!(
            ApexManifest::parse(&[0x10, 0x01]),
            Err(BadManifest),
            "no name"
        );
        assert_eq!(
            ApexManifest::parse(&[0x0b]),
            Err(BadManifest),
            "unknown wire type"
        );
        assert_eq!(
            ApexManifest::parse(&[0x10; 12]),
            Err(BadManifest),
            "endless varint"
        );
    }

    #[test]
    fn apex_info_lists() {
        let dir = std::env::temp_dir().join(format!("budwood-apex-{}", std::process::id()));
        for (name, version) in [("com.android.art", 7), ("com.android.i18n", 3)] {
            std::fs::create_dir_all(dir.join("apex").join(name)).unwrap();
            std::fs::write(
                dir.join("apex").join(name).join("apex_manifest.pb"),
                manifest_bytes(name, version),
            )
            .unwrap();
        }
        std::fs::create_dir_all(dir.join("apex/not-an-apex")).unwrap();
        std::fs::create_dir_all(dir.join("system/apex")).unwrap();
        std::fs::write(dir.join("system/apex/com.android.art.capex"), b"").unwrap();
        let apexes = installed_apexes(&dir);
        assert_eq!(apexes.len(), 2);
        let xml = apex_info_list(&dir, &apexes);
        assert!(xml.contains(
            r#"moduleName="com.android.art" modulePath="/system/apex/com.android.art.capex""#
        ));
        assert!(xml.contains(
            r#"moduleName="com.android.i18n" modulePath="/system/apex/com.android.i18n.apex""#
        ));
        assert!(xml.contains(r#"versionCode="7""#));
        assert_eq!(xml.matches("isActive=\"true\"").count(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(xml_escape(r#"a&"<>"#), "a&amp;&quot;&lt;&gt;");
    }

    #[test]
    fn build_prop_parsing() {
        let mut props = BTreeMap::new();
        parse_properties(
            "# comment\n\
             ro.a=1\n\
             import /vendor/x.prop\n\
             ro.b = spaced value \n\
             ro.a?=ignored\n\
             ro.c?=set\n\
             no-equals-sign\n\
             =no-name\n",
            &mut props,
        );
        parse_properties("ro.a=2\n", &mut props);
        let expect: BTreeMap<String, String> =
            [("ro.a", "2"), ("ro.b", "spaced value"), ("ro.c", "set")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
        assert_eq!(props, expect);
    }

    #[test]
    fn the_device_enables_the_compacting_collector_unless_the_image_says() {
        let root = std::env::temp_dir().join(format!("budwood-props-{}", std::process::id()));
        std::fs::create_dir_all(root.join("system")).unwrap();
        std::fs::write(root.join("system/build.prop"), "ro.x=1\n").unwrap();
        let props = load_properties(&root);
        assert_eq!(
            props.get("ro.dalvik.vm.enable_uffd_gc").map(String::as_str),
            Some("true")
        );
        assert_eq!(props.get("ro.x").map(String::as_str), Some("1"));
        std::fs::create_dir_all(root.join("vendor")).unwrap();
        std::fs::write(
            root.join("vendor/build.prop"),
            "ro.dalvik.vm.enable_uffd_gc=false\n",
        )
        .unwrap();
        let props = load_properties(&root);
        assert_eq!(
            props.get("ro.dalvik.vm.enable_uffd_gc").map(String::as_str),
            Some("false")
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
