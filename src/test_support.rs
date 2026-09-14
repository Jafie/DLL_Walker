//! Helpers shared by the unit tests: in-memory PE images, a fake resolver, and temporary
//! directories.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::{env, fs, process};

use crate::pe::{Import, PeInfo};
use crate::resolver::{self, Resolution, Resolve};

/// File offset of the PE signature in images built by [`pe_image`].
pub const PE_HEADER: usize = 0x40;
/// File offset of the optional header.
pub const OPTIONAL_HEADER: usize = PE_HEADER + 24;
/// File offset of the only section, which holds the import tables and the DLL names.
pub const SECTION_OFFSET: usize = 0x200;
/// Relative virtual address of the only section.
pub const SECTION_RVA: u32 = 0x1000;
/// Preferred load address written in the optional header.
pub const IMAGE_BASE: u32 = 0x40_0000;
const IMPORT_DESCRIPTOR_SIZE: usize = 20;
const DELAY_DESCRIPTOR_SIZE: usize = 32;

/// Builds a minimal PE image importing `imports` normally and `delay_imports` through the
/// delay-load table. Its section starts with the import descriptors, followed by the
/// delay-load descriptors, then the names.
pub fn pe_image(is_64bit: bool, imports: &[&str], delay_imports: &[&str]) -> Vec<u8> {
    let delay_table = (imports.len() + 1) * IMPORT_DESCRIPTOR_SIZE;
    let mut section = vec![0u8; delay_table + (delay_imports.len() + 1) * DELAY_DESCRIPTOR_SIZE];
    for (i, name) in imports.iter().enumerate() {
        let rva = append_name(&mut section, name);
        let name_field = i * IMPORT_DESCRIPTOR_SIZE + 12;
        put(&mut section, name_field, &rva.to_le_bytes());
    }
    for (i, name) in delay_imports.iter().enumerate() {
        let rva = append_name(&mut section, name);
        let descriptor = delay_table + i * DELAY_DESCRIPTOR_SIZE;
        put(&mut section, descriptor, &1u32.to_le_bytes()); // Attributes: RVA based
        put(&mut section, descriptor + 4, &rva.to_le_bytes()); // DllNameRVA
    }

    let (magic, optional_size, directories): (u16, u16, usize) = if is_64bit {
        (0x20B, 0xF0, 112)
    } else {
        (0x10B, 0xE0, 96)
    };
    let mut image = vec![0u8; SECTION_OFFSET];
    put(&mut image, 0, b"MZ");
    put(&mut image, 0x3C, &le32(PE_HEADER));
    put(&mut image, PE_HEADER, b"PE\0\0");
    put(&mut image, PE_HEADER + 6, &1u16.to_le_bytes()); // NumberOfSections
    put(&mut image, PE_HEADER + 20, &optional_size.to_le_bytes()); // SizeOfOptionalHeader
    put(&mut image, OPTIONAL_HEADER, &magic.to_le_bytes());
    if is_64bit {
        let image_base = u64::from(IMAGE_BASE).to_le_bytes();
        put(&mut image, OPTIONAL_HEADER + 24, &image_base);
    } else {
        put(&mut image, OPTIONAL_HEADER + 28, &IMAGE_BASE.to_le_bytes());
    }
    put(&mut image, OPTIONAL_HEADER + 60, &le32(SECTION_OFFSET)); // SizeOfHeaders
    let directories = OPTIONAL_HEADER + directories;
    let delay_rva = SECTION_RVA + u32::from_le_bytes(le32(delay_table));
    put(&mut image, directories - 4, &16u32.to_le_bytes()); // NumberOfRvaAndSizes
    put(&mut image, directories + 8, &SECTION_RVA.to_le_bytes()); // import table
    put(&mut image, directories + 13 * 8, &delay_rva.to_le_bytes()); // delay-load table

    let header = OPTIONAL_HEADER + usize::from(optional_size);
    put(&mut image, header + 8, &le32(section.len())); // VirtualSize
    put(&mut image, header + 12, &SECTION_RVA.to_le_bytes()); // VirtualAddress
    put(&mut image, header + 16, &le32(section.len())); // SizeOfRawData
    put(&mut image, header + 20, &le32(SECTION_OFFSET)); // PointerToRawData
    image.extend(section);
    image
}

/// Overwrites `buf` with `bytes`, starting at `offset`.
pub fn put(buf: &mut [u8], offset: usize, bytes: &[u8]) {
    buf[offset..offset + bytes.len()].copy_from_slice(bytes);
}

fn le32(value: usize) -> [u8; 4] {
    u32::try_from(value).unwrap().to_le_bytes()
}

fn append_name(section: &mut Vec<u8>, name: &str) -> u32 {
    let rva = SECTION_RVA + u32::from_le_bytes(le32(section.len()));
    section.extend_from_slice(name.as_bytes());
    section.push(0);
    rva
}

/// Parsed headers of a 64-bit image importing `imports` normally and `delay_imports` on first use.
pub fn pe_info(imports: &[&str], delay_imports: &[&str]) -> PeInfo {
    let normal = imports.iter().map(|name| Import {
        name: (*name).to_owned(),
        delay: false,
    });
    let delayed = delay_imports.iter().map(|name| Import {
        name: (*name).to_owned(),
        delay: true,
    });
    PeInfo {
        is_64bit: true,
        imports: normal.chain(delayed).collect(),
    }
}

/// In-memory [`Resolve`]: registered DLLs are found, API sets are recognized, and anything
/// else is not found. Every lookup is recorded.
#[derive(Default)]
pub struct FakeResolver {
    dlls: HashMap<String, Resolution>,
    lookups: RefCell<Vec<String>>,
}

impl FakeResolver {
    /// Registers a DLL found at `path`, looked up by its file name.
    pub fn dll(mut self, path: &str, imports: &[&str], delay_imports: &[&str]) -> Self {
        let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
        let found = Resolution::Found {
            path: PathBuf::from(path),
            info: pe_info(imports, delay_imports),
        };
        self.dlls.insert(name.to_ascii_lowercase(), found);
        self
    }

    /// Names looked up so far, in order.
    pub fn lookups(&self) -> Vec<String> {
        self.lookups.borrow().clone()
    }
}

impl Resolve for FakeResolver {
    fn resolve(&self, name: &str) -> Resolution {
        self.lookups.borrow_mut().push(name.to_owned());
        if resolver::is_api_set(name) {
            return Resolution::ApiSet;
        }
        self.dlls
            .get(&name.to_ascii_lowercase())
            .cloned()
            .unwrap_or(Resolution::NotFound)
    }
}

/// Directory under the system temporary directory, deleted on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    /// `name` must differ between tests, since they run in parallel.
    pub fn new(name: &str) -> Self {
        let path = env::temp_dir().join(format!("dllchecker-{}-{name}", process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Writes `contents` to `relative`, creating its parent directories, and returns its path.
    pub fn write(&self, relative: &str, contents: &[u8]) -> PathBuf {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
