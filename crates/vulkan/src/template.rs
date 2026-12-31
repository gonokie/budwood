//! Updates of descriptors by template, which read what is laid out as the
//! program chose when it made the template. The tables cannot describe that.

use crate::marshal::{Call, Refused};

/// Where a `VkDescriptorUpdateTemplateCreateInfo` has how many entries there
/// are, and the pointer to them.
const COUNT: usize = 20;
const ENTRIES: usize = 24;
/// The size of a `VkDescriptorUpdateTemplateEntry`.
const ENTRY_SIZE: usize = 32;

/// Whether function `name` updates descriptors by template: a set's, or
/// those of a command buffer.
pub(crate) fn updates(name: &str) -> bool {
    name.starts_with("vkUpdateDescriptorSetWithTemplate") || pushes(name)
}

/// Whether function `name` updates those of a command buffer by template.
pub(crate) fn pushes(name: &str) -> bool {
    name.starts_with("vkCmdPushDescriptorSetWithTemplate")
}

/// Whether function `name` makes a template.
pub(crate) fn makes(name: &str) -> bool {
    name.starts_with("vkCreateDescriptorUpdateTemplate")
}

/// Descriptors of one type, a stride apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    /// How many, or how many bytes, if they are plain ones.
    pub count: u64,
    /// The `VkDescriptorType`.
    pub kind: u64,
    /// Where the first is.
    pub offset: u64,
    pub stride: u64,
}

/// The entries of the template that `call` is to make, whose
/// `VkDescriptorUpdateTemplateCreateInfo` is copied at `info`.
pub(crate) fn entries(call: &Call<'_>, info: u64) -> Result<Vec<Entry>, Refused> {
    let from = call.number(info, ENTRIES, true)?;
    let count = usize::try_from(call.number(info, COUNT, false)?).map_err(|_| Refused)?;
    (0..count)
        .map(|i| {
            let at = ENTRY_SIZE * i;
            Ok(Entry {
                count: call.number(from, at + 8, false)?,
                kind: call.number(from, at + 12, false)?,
                offset: call.number(from, at + 16, true)?,
                stride: call.number(from, at + 24, true)?,
            })
        })
        .collect()
}
