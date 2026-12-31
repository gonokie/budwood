#!/usr/bin/env python3
"""Generates crates/vulkan/src/registry.rs from the Vulkan registry:

    python3 scripts/gen-vulkan-tables.py VK_XML > crates/vulkan/src/registry.rs

VK_XML is `registry/vk.xml` of github.com/KhronosGroup/Vulkan-Headers, at
the version of the headers of the MoltenVK that budwood is tested with. With
`--check`, writes instead a C program that has the compiler compare every
size and offset with the Vulkan headers'.

The tables have the functions of Vulkan 1.3 and of EXTENSIONS, and of the
structures these take, only what cannot be copied as it is: pointers,
handles and structures with either.

Uses only the standard library.
"""

from __future__ import annotations

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

# What budwood's driver may offer besides Vulkan 1.3, where the host has it.
EXTENSIONS = [
    # Android's, which budwood answers itself.
    "VK_ANDROID_external_memory_android_hardware_buffer",
    "VK_ANDROID_native_buffer",
    "VK_EXT_queue_family_foreign",
    "VK_KHR_device_group_creation",
    "VK_KHR_external_fence_capabilities",
    "VK_KHR_external_memory_capabilities",
    "VK_KHR_external_semaphore_capabilities",
    "VK_KHR_get_physical_device_properties2",
    "VK_KHR_16bit_storage",
    "VK_KHR_8bit_storage",
    "VK_KHR_bind_memory2",
    "VK_KHR_copy_commands2",
    "VK_KHR_create_renderpass2",
    "VK_KHR_dedicated_allocation",
    "VK_KHR_depth_stencil_resolve",
    "VK_KHR_descriptor_update_template",
    "VK_KHR_driver_properties",
    "VK_KHR_dynamic_rendering",
    "VK_KHR_external_fence",
    "VK_KHR_external_memory",
    "VK_KHR_external_semaphore",
    "VK_KHR_format_feature_flags2",
    "VK_KHR_get_memory_requirements2",
    "VK_KHR_image_format_list",
    "VK_KHR_imageless_framebuffer",
    "VK_KHR_maintenance1",
    "VK_KHR_maintenance2",
    "VK_KHR_maintenance3",
    "VK_KHR_maintenance4",
    "VK_KHR_multiview",
    "VK_KHR_portability_subset",
    "VK_KHR_push_descriptor",
    "VK_KHR_sampler_mirror_clamp_to_edge",
    "VK_KHR_sampler_ycbcr_conversion",
    "VK_KHR_shader_float16_int8",
    "VK_KHR_shader_float_controls",
    "VK_KHR_shader_integer_dot_product",
    "VK_KHR_shader_non_semantic_info",
    "VK_KHR_shader_subgroup_extended_types",
    "VK_KHR_spirv_1_4",
    "VK_KHR_storage_buffer_storage_class",
    "VK_KHR_synchronization2",
    "VK_KHR_timeline_semaphore",
    "VK_KHR_uniform_buffer_standard_layout",
    "VK_KHR_variable_pointers",
    "VK_KHR_zero_initialize_workgroup_memory",
    "VK_EXT_4444_formats",
    "VK_EXT_depth_clip_control",
    "VK_EXT_descriptor_indexing",
    "VK_EXT_extended_dynamic_state",
    "VK_EXT_extended_dynamic_state2",
    "VK_EXT_fragment_shader_interlock",
    "VK_EXT_host_query_reset",
    "VK_EXT_image_2d_view_of_3d",
    "VK_EXT_image_robustness",
    "VK_EXT_index_type_uint8",
    "VK_EXT_inline_uniform_block",
    "VK_EXT_line_rasterization",
    "VK_EXT_load_store_op_none",
    "VK_EXT_memory_budget",
    "VK_EXT_pipeline_creation_cache_control",
    "VK_EXT_pipeline_creation_feedback",
    "VK_EXT_primitive_topology_list_restart",
    "VK_EXT_robustness2",
    "VK_EXT_scalar_block_layout",
    "VK_EXT_shader_atomic_float",
    "VK_EXT_shader_stencil_export",
    "VK_EXT_shader_viewport_index_layer",
    "VK_EXT_subgroup_size_control",
    "VK_EXT_texture_compression_astc_hdr",
    "VK_EXT_vertex_attribute_divisor",
]

# Sizes of the C types the registry takes as given.
SCALARS = {
    "char": 1,
    "uint8_t": 1,
    "int8_t": 1,
    "uint16_t": 2,
    "int16_t": 2,
    "uint32_t": 4,
    "int32_t": 4,
    "int": 4,
    "float": 4,
    "uint64_t": 8,
    "int64_t": 8,
    "double": 8,
    "size_t": 8,
}


def is_vulkan(element: ET.Element) -> bool:
    return "vulkan" in element.get("api", "vulkan").split(",")


@dataclass
class Member:
    """A structure's member, or a function's parameter."""

    name: str
    type: str
    pointers: int
    const: bool
    count: int
    length: str | None
    values: str | None
    optional: bool
    pointer_optional: bool

    @staticmethod
    def of(element: ET.Element, constants: dict[str, int]) -> Member:
        name = element.find("name")
        assert name is not None
        # What C has around the type and the name, without the comments.
        before = element.text or ""
        after = ""
        for child in element:
            if child.tag == "type":
                before += child.tail or ""
            elif child.tag == "name":
                after += child.tail or ""
            elif child.tag == "enum":
                after += (child.text or "") + (child.tail or "")
        if ":" in after:
            raise ValueError(f"a bit field: {name.text}")
        count = 1
        for size in re.findall(r"\[(\w+)\]", after):
            count *= int(size) if size.isdigit() else constants[size]
        pointers = before.count("*")
        # An array parameter is a pointer.
        if element.tag == "param" and "[" in after:
            pointers += 1
        optional_parts = element.get("optional", "").split(",")
        no_auto = element.get("noautovalidity") == "true"
        return Member(
            name=name.text or "",
            type=element.findtext("type", ""),
            pointers=pointers,
            const="const" in before,
            count=count,
            length=element.get("altlen") or element.get("len"),
            values=element.get("values"),
            # Or null at times the registry cannot tell.
            optional="true" in optional_parts or no_auto,
            # For a pointer itself: the first entry of `optional` (a structure
            # member with `noautovalidity` may also be conditionally null).
            pointer_optional=optional_parts[0] == "true" or (element.tag == "member" and no_auto),
        )


@dataclass
class Registry:
    root: ET.Element
    types: dict[str, ET.Element] = field(default_factory=dict)
    commands: dict[str, ET.Element] = field(default_factory=dict)
    constants: dict[str, int] = field(default_factory=dict)
    values: dict[str, int] = field(default_factory=dict)
    layouts: dict[str, tuple[int, int, list[tuple[Member, int]]]] = field(default_factory=dict)

    def load(self) -> None:
        for element in filter(is_vulkan, self.root.findall("types/type")):
            name = element.get("name") or element.findtext("name")
            if not name:
                name = element.findtext("proto/name", "")
            self.types.setdefault(name, element)
        for element in filter(is_vulkan, self.root.findall("commands/command")):
            self.commands[element.get("name") or element.findtext("proto/name", "")] = element
        for enums in self.root.findall("enums"):
            for enum in enums.findall("enum"):
                value = enum.get("value", "")
                if re.fullmatch(r"-?(0x[0-9a-fA-F]+|\d+)U?", value):
                    self.constants[enum.get("name", "")] = int(value.rstrip("U"), 0)
        blocks = [*self.root.findall("feature"), *self.root.findall("extensions/extension")]
        for block in blocks:
            for enum in block.iter("enum"):
                if enum.get("extends") != "VkStructureType":
                    continue
                if enum.get("value"):
                    self.values[enum.get("name", "")] = int(enum.get("value", ""), 0)
                elif enum.get("offset"):
                    number = int(enum.get("extnumber") or block.get("number") or 0)
                    value = 1000000000 + (number - 1) * 1000 + int(enum.get("offset", "0"))
                    self.values[enum.get("name", "")] = value

    def resolve(self, name: str) -> str:
        while (alias := self.types[name].get("alias")) is not None:
            name = alias
        return name

    def category(self, name: str) -> str:
        return self.types[name].get("category", "")

    def members(self, name: str) -> list[Member]:
        found = filter(is_vulkan, self.types[name].findall("member"))
        return [Member.of(member, self.constants) for member in found]

    def size(self, name: str) -> tuple[int, int]:
        """The size and alignment of a type that is not a pointer."""
        if name in SCALARS:
            return SCALARS[name], SCALARS[name]
        name = self.resolve(name)
        category = self.category(name)
        if category in ("struct", "union"):
            return self.layout(name)[:2]
        if category == "enum":
            wide = self.root.find(f"enums[@name='{name}'][@bitwidth='64']") is not None
            return (8, 8) if wide else (4, 4)
        if category in ("handle", "funcpointer"):
            return 8, 8
        if category in ("basetype", "bitmask"):
            return self.size(self.types[name].findtext("type", ""))
        raise ValueError(f"the size of {name}")

    def layout(self, name: str) -> tuple[int, int, list[tuple[Member, int]]]:
        """A structure's or union's size, alignment and members' offsets."""
        if name not in self.layouts:
            end, most, members = 0, 1, []
            union = self.category(name) == "union"
            for member in self.members(name):
                size, align = (8, 8) if member.pointers else self.size(member.type)
                at = 0 if union else -(-end // align) * align
                members.append((member, at))
                end = max(end, at + size * member.count)
                most = max(most, align)
            self.layouts[name] = (-(-end // most) * most, most, members)
        return self.layouts[name]

    def stype(self, name: str) -> int | None:
        for member, _ in self.layout(name)[2]:
            if member.name == "sType" and member.values:
                value = self.values.get(member.values)
                return self.constants[member.values] if value is None else value
        return None


@dataclass
class Tables:
    registry: Registry
    commands: list[tuple[str, str]] = field(default_factory=list)
    provided: set[str] = field(default_factory=set)
    structs: dict[str, int] = field(default_factory=dict)
    objects: list[str] = field(default_factory=list)
    plain: dict[str, bool] = field(default_factory=dict)

    def select(self) -> None:
        """The offered functions, with the version or extension each needs."""
        registry = self.registry
        blocks = []
        for block in registry.root.findall("feature"):
            version = re.search(r"VERSION_1_([0-3])$", block.get("name", ""))
            if version and is_vulkan(block):
                blocks.append((f"Needs::Version({version[1]})", block))
        extensions = {e.get("name"): e for e in registry.root.findall("extensions/extension")}
        for name in EXTENSIONS:
            blocks.append((f'Needs::Extension("{name}")', extensions[name]))
        seen = set()
        for needs, block in blocks:
            for require in filter(is_vulkan, block.findall("require")):
                depends = require.get("depends")
                if depends and not all(
                    part in EXTENSIONS or re.fullmatch(r"VK_VERSION_1_[0-3]", part)
                    for part in re.split(r"[+,()]+", depends)
                    if part
                ):
                    continue
                for command in require.findall("command"):
                    name = command.get("name", "")
                    if name not in seen:
                        seen.add(name)
                        self.commands.append((name, needs))
                for kind in require.findall("type"):
                    name = kind.get("name", "")
                    if name in registry.types:
                        self.provided.add(registry.resolve(name))
        self.commands.sort()

    def is_plain(self, name: str) -> bool:
        """Whether a type can be copied as it is."""
        if name in SCALARS or name == "void":
            return True
        name = self.registry.resolve(name)
        category = self.registry.category(name)
        if category in ("handle", "funcpointer"):
            return False
        if category != "struct":
            return True
        if name not in self.plain:
            self.plain[name] = all(
                not member.pointers and self.is_plain(member.type)
                for member in self.registry.members(name)
            )
        return self.plain[name]

    def struct(self, name: str) -> int:
        name = self.registry.resolve(name)
        if name not in self.structs:
            self.structs[name] = len(self.structs)
            for member in self.registry.members(name):
                if not self.is_plain(member.type) and self.kind(member.type) == "struct":
                    self.struct(member.type)
        return self.structs[name]

    def kind(self, name: str) -> str:
        return self.registry.category(self.registry.resolve(name))

    def object(self, name: str) -> str:
        name = self.registry.resolve(name)
        if name not in self.objects:
            self.objects.append(name)
        return f"Object::{name.removeprefix('Vk')}"

    def may_be_null(self, member: Member) -> str:
        return str(member.optional).lower()

    def target(self, member: Member) -> str:
        """What a pointer points to."""
        if member.type == "void" and member.pointers == 1 and member.length:
            return "To::Bytes(1)"
        if member.type == "char" and member.pointers == 2:
            return "To::Texts"
        if member.pointers != 1:
            raise ValueError(f"a pointer to pointers: {member.name}")
        if self.is_plain(member.type):
            return f"To::Bytes({self.registry.size(member.type)[0]})"
        if self.kind(member.type) == "handle":
            return f"To::Handles({self.object(member.type)}, {self.may_be_null(member)})"
        return f"To::Structs({self.struct(member.type)})"

    def length(self, member: Member, find: dict[str, str]) -> str:
        """How many a pointer points to, with `find` the siblings that say."""
        text = member.length
        if text is None:
            return f"Len::Fixed({member.count})"
        if text == "null-terminated":
            return "Len::Text"
        text = text.removesuffix(",null-terminated")
        if text == "(rasterizationSamples + 31) / 32":
            return find["rasterizationSamples"].replace("Unit::One", "Unit::Bits")
        if text == "codeSize / 4":
            return find["codeSize"].replace("Unit::One", "Unit::Bytes")
        if "->" in text:
            owner, name = text.split("->")
            return find[owner + "->" + name]
        return find[text]

    def fields(self, name: str) -> list[str]:
        members = self.registry.layout(name)[2]
        find = {}
        for member, at in members:
            if not member.pointers and self.kind_or_scalar(member.type) != "struct":
                wide = self.registry.size(member.type)[0] == 8
                find[member.name] = f"Len::Field({at}, {str(wide).lower()}, Unit::One)"
        out = []
        for member, at in members:
            if member.name == "pNext":
                kind = "Kind::Next"
            elif member.pointers:
                try:
                    to, length = self.target(member), self.length(member, find)
                    way = "Pointer" if member.const else "Filled"
                    null = str(member.pointer_optional).lower()
                    kind = f"Kind::{way}({to}, {length}, {null})"
                except (KeyError, ValueError):
                    kind = "Kind::Unknown"
            elif self.is_plain(member.type):
                continue
            elif self.kind(member.type) == "handle":
                null = self.may_be_null(member)
                kind = f"Kind::Handles({self.object(member.type)}, {null}, {member.count})"
            elif self.kind(member.type) == "struct":
                kind = f"Kind::Structs({self.struct(member.type)}, {member.count})"
            else:
                kind = "Kind::Unknown"
            out.append(f"({at}, {kind})")
        return out

    def kind_or_scalar(self, name: str) -> str:
        return "scalar" if name in SCALARS or name == "void" else self.kind(name)

    def params(self, element: ET.Element) -> list[str]:
        found = filter(is_vulkan, element.findall("param"))
        params = [Member.of(param, self.registry.constants) for param in found]
        find = {}
        for i, param in enumerate(params):
            if param.pointers and self.kind_or_scalar(param.type) == "struct":
                for member, at in self.registry.layout(self.registry.resolve(param.type))[2]:
                    find[f"{param.name}->{member.name}"] = f"Len::Within({i}, {at})"
            elif param.pointers:
                # Android's own buffers have no size here.
                sized = param.type not in ("void", "AHardwareBuffer")
                wide = sized and self.registry.size(param.type)[0] == 8
                find[param.name] = f"Len::At({i}, {str(wide).lower()})"
            else:
                find[param.name] = f"Len::Param({i})"
        out = []
        for param in params:
            if param.type == "VkAllocationCallbacks":
                out.append("Param::Nothing")
            elif param.pointers:
                try:
                    to, length = self.target(param), self.length(param, find)
                except (KeyError, ValueError):
                    out.append("Param::Unknown")
                    continue
                way = "In" if param.const else "Out"
                null = str(param.pointer_optional).lower()
                out.append(f"Param::{way}({to}, {length}, {null})")
            elif param.type == "float":
                out.append("Param::Float")
            elif self.kind_or_scalar(param.type) == "handle":
                out.append(f"Param::Handle({self.object(param.type)}, {self.may_be_null(param)})")
            elif self.registry.size(param.type)[0] == 8:
                out.append("Param::Long")
            else:
                out.append("Param::Word")
        return out

    def write(self) -> str:
        registry = self.registry
        functions = []
        for name, needs in self.commands:
            element = registry.commands[name]
            while (alias := element.get("alias")) is not None:
                element = registry.commands[alias]
            result = element.findtext("proto/type", "")
            gives = {"void": "Gives::Nothing", "VkResult": "Gives::Result"}
            params = ", ".join(self.params(element))
            functions.append(
                f'    Function {{ name: "{name}", needs: {needs}, '
                f"gives: {gives.get(result, 'Gives::Value')}, params: &[{params}] }},"
            )
        # What the offered structures' `pNext` may point to.
        for name in sorted(self.provided):
            if registry.types[name].get("structextends") and registry.stype(name) is not None:
                self.struct(name)
        structs, done = [], 0
        while done < len(self.structs):
            name = list(self.structs)[done]
            done += 1
            size, _, _ = registry.layout(name)
            stype = registry.stype(name)
            number = "None" if stype is None else f"Some({stype})"
            fields = ", ".join(self.fields(name))
            structs.append(
                f'    Struct {{ name: "{name}", kind: {number}, size: {size}, '
                f"fields: &[{fields}] }},"
            )
        objects = "\n".join(f"    {name.removeprefix('Vk')}," for name in sorted(self.objects))
        extensions = "\n".join(f'    "{name}",' for name in sorted(EXTENSIONS))
        version = next(
            t.findtext("name") and "".join(t.itertext()).split()[-1]
            for t in registry.root.findall("types/type")
            if t.findtext("name") == "VK_HEADER_VERSION"
        )
        return HEADER.format(version=version) + "\n".join(
            [
                "/// Every kind of object the functions take or make.",
                "#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]",
                '#[allow(missing_docs, reason = "Vulkan\'s names")]',
                "pub enum Object {",
                objects,
                "}",
                "",
                "/// The extensions the driver may offer, by name.",
                "pub const EXTENSIONS: &[&str] = &[",
                extensions,
                "];",
                "",
                "/// The functions, by name.",
                "pub const FUNCTIONS: &[Function] = &[",
                *functions,
                "];",
                "",
                "/// The structures that have a type, a pointer or a handle.",
                "pub const STRUCTS: &[Struct] = &[",
                *structs,
                "];",
                "",
            ]
        )

    def check(self) -> str:
        """A C program that compiles only if the layouts are right."""
        lines = ["#include <stddef.h>", "#include <vulkan/vulkan.h>"]
        for name in self.structs:
            # Not in the headers.
            if name.endswith("ANDROID"):
                continue
            size, _, members = self.registry.layout(name)
            lines.append(f'_Static_assert(sizeof({name}) == {size}, "{name}");')
            for member, at in members:
                lines.append(f'_Static_assert(offsetof({name}, {member.name}) == {at}, "{name}");')
            stype = self.registry.stype(name)
            value = next((m.values for m, _ in members if m.name == "sType"), None)
            if stype is not None:
                lines.append(f'_Static_assert({value} == {stype}, "{value}");')
        return "\n".join(lines) + "\n"


HEADER = """//! Vulkan's functions and structures, as far as the driver has to know them.
//!
//! Generated by scripts/gen-vulkan-tables.py from the Vulkan registry
//! (vk.xml, 1.4.{version}), which is Copyright 2015-2026 The Khronos Group Inc.
//! and licensed under Apache-2.0 or MIT. Do not edit.

use crate::table::{{Function, Gives, Kind, Len, Needs, Param, Struct, To, Unit}};

"""


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("registry", help="vk.xml")
    parser.add_argument("--check", action="store_true", help="write the C program")
    args = parser.parse_args()
    registry = Registry(ET.parse(args.registry).getroot())
    registry.load()
    tables = Tables(registry)
    tables.select()
    text = tables.write()
    sys.stdout.write(tables.check() if args.check else text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
