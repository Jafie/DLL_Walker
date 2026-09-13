//! Minimal PE (Portable Executable) reader: extracts the bitness of an image and
//! the names of the DLLs listed in its import and delay-load import tables.

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

const PE32_MAGIC: u16 = 0x10B;
const PE32_PLUS_MAGIC: u16 = 0x20B;
const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
const IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT: usize = 13;
const IMPORT_DESCRIPTOR_SIZE: u32 = 20;
const DELAY_DESCRIPTOR_SIZE: u32 = 32;
const SECTION_HEADER_SIZE: usize = 40;
/// Upper bound on descriptors read from one table, guarding against malformed files.
const MAX_DESCRIPTORS: u32 = 4096;
const MAX_NAME_LEN: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    pub name: String,
    /// Loaded on first use (delay-load table) rather than at process startup.
    pub delay: bool,
}

#[derive(Debug, Clone)]
pub struct PeInfo {
    pub is_64bit: bool,
    /// Imported DLLs, normal imports first, deduplicated case-insensitively.
    pub imports: Vec<Import>,
}

#[derive(Debug)]
pub enum PeError {
    Io(io::Error),
    Malformed(&'static str),
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeError::Io(err) => write!(f, "{err}"),
            PeError::Malformed(reason) => write!(f, "not a valid PE file ({reason})"),
        }
    }
}

impl From<io::Error> for PeError {
    fn from(err: io::Error) -> Self {
        PeError::Io(err)
    }
}

pub fn parse_file(path: &Path) -> Result<PeInfo, PeError> {
    parse(&fs::read(path)?)
}

pub fn parse(data: &[u8]) -> Result<PeInfo, PeError> {
    if data.get(0..2) != Some(b"MZ") {
        return Err(PeError::Malformed("missing MZ signature"));
    }
    let pe = u32_at(data, 0x3C)? as usize;
    if data.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err(PeError::Malformed("missing PE signature"));
    }

    let coff = pe + 4;
    let section_count = u16_at(data, coff + 2)? as usize;
    let optional_size = u16_at(data, coff + 16)? as usize;
    let optional = coff + 20;

    let (is_64bit, image_base, dir_count_offset) = match u16_at(data, optional)? {
        PE32_MAGIC => (false, u32_at(data, optional + 28)? as u64, optional + 92),
        PE32_PLUS_MAGIC => (true, u64_at(data, optional + 24)?, optional + 108),
        _ => return Err(PeError::Malformed("unknown optional header magic")),
    };
    let directories = Directories {
        offset: dir_count_offset + 4,
        count: u32_at(data, dir_count_offset)? as usize,
        end: optional + optional_size,
    };

    let image = Image {
        data,
        sections: read_sections(data, optional + optional_size, section_count)?,
        size_of_headers: u32_at(data, optional + 60)?,
    };

    let mut imports = Vec::new();

    if let Some(table) = directories.rva(data, IMAGE_DIRECTORY_ENTRY_IMPORT)? {
        for i in 0..MAX_DESCRIPTORS {
            let base = image.offset(descriptor_rva(table, i, IMPORT_DESCRIPTOR_SIZE)?)?;
            let name_rva = u32_at(data, base + 12)?;
            if name_rva == 0 {
                break;
            }
            add_import(&mut imports, image.c_string(name_rva)?, false);
        }
    }

    if let Some(table) = directories.rva(data, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT)? {
        for i in 0..MAX_DESCRIPTORS {
            let base = image.offset(descriptor_rva(table, i, DELAY_DESCRIPTOR_SIZE)?)?;
            let attributes = u32_at(data, base)?;
            let mut name_rva = u32_at(data, base + 4)?;
            if name_rva == 0 {
                break;
            }
            // Old (pre-VC7) descriptors store virtual addresses instead of RVAs.
            if attributes & 1 == 0 {
                name_rva = (name_rva as u64)
                    .checked_sub(image_base)
                    .and_then(|rva| u32::try_from(rva).ok())
                    .ok_or(PeError::Malformed("bad delay-load name address"))?;
            }
            add_import(&mut imports, image.c_string(name_rva)?, true);
        }
    }

    Ok(PeInfo { is_64bit, imports })
}

fn add_import(imports: &mut Vec<Import>, name: String, delay: bool) {
    if !name.is_empty() && !imports.iter().any(|i| i.name.eq_ignore_ascii_case(&name)) {
        imports.push(Import { name, delay });
    }
}

fn descriptor_rva(table: u32, index: u32, size: u32) -> Result<u32, PeError> {
    table
        .checked_add(index * size)
        .ok_or(PeError::Malformed("import table out of range"))
}

struct Directories {
    offset: usize,
    count: usize,
    /// End of the optional header; directories past it are ignored.
    end: usize,
}

impl Directories {
    fn rva(&self, data: &[u8], index: usize) -> Result<Option<u32>, PeError> {
        let entry = self.offset + index * 8;
        if index >= self.count || entry + 8 > self.end {
            return Ok(None);
        }
        let rva = u32_at(data, entry)?;
        Ok((rva != 0).then_some(rva))
    }
}

struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_pointer: u32,
    raw_size: u32,
}

fn read_sections(data: &[u8], table: usize, count: usize) -> Result<Vec<Section>, PeError> {
    (0..count)
        .map(|i| {
            let header = table + i * SECTION_HEADER_SIZE;
            Ok(Section {
                virtual_size: u32_at(data, header + 8)?,
                virtual_address: u32_at(data, header + 12)?,
                raw_size: u32_at(data, header + 16)?,
                raw_pointer: u32_at(data, header + 20)?,
            })
        })
        .collect()
}

struct Image<'a> {
    data: &'a [u8],
    sections: Vec<Section>,
    size_of_headers: u32,
}

impl Image<'_> {
    /// Maps a relative virtual address to an offset in the file.
    fn offset(&self, rva: u32) -> Result<usize, PeError> {
        for section in &self.sections {
            let span = section.virtual_size.max(section.raw_size);
            if rva >= section.virtual_address && rva - section.virtual_address < span {
                let delta = rva - section.virtual_address;
                if delta >= section.raw_size {
                    return Err(PeError::Malformed("RVA points to uninitialized data"));
                }
                return Ok(section.raw_pointer as usize + delta as usize);
            }
        }
        if rva < self.size_of_headers {
            Ok(rva as usize)
        } else {
            Err(PeError::Malformed("RVA outside of any section"))
        }
    }

    fn c_string(&self, rva: u32) -> Result<String, PeError> {
        let bytes = self
            .data
            .get(self.offset(rva)?..)
            .ok_or(PeError::Malformed("unexpected end of file"))?;
        let len = bytes
            .iter()
            .take(MAX_NAME_LEN)
            .position(|&b| b == 0)
            .ok_or(PeError::Malformed("unterminated DLL name"))?;
        Ok(String::from_utf8_lossy(&bytes[..len]).into_owned())
    }
}

fn bytes_at<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], PeError> {
    offset
        .checked_add(N)
        .and_then(|end| data.get(offset..end))
        .and_then(|slice| slice.try_into().ok())
        .ok_or(PeError::Malformed("unexpected end of file"))
}

fn u16_at(data: &[u8], offset: usize) -> Result<u16, PeError> {
    bytes_at(data, offset).map(u16::from_le_bytes)
}

fn u32_at(data: &[u8], offset: usize) -> Result<u32, PeError> {
    bytes_at(data, offset).map(u32::from_le_bytes)
}

fn u64_at(data: &[u8], offset: usize) -> Result<u64, PeError> {
    bytes_at(data, offset).map(u64::from_le_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(buf: &mut [u8], offset: usize, bytes: &[u8]) {
        buf[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    /// Builds a minimal PE32+ image importing `foo.dll` normally and `bar.dll` as delay-load.
    fn sample_image() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        put(&mut b, 0, b"MZ");
        put(&mut b, 0x3C, &0x80u32.to_le_bytes());
        put(&mut b, 0x80, b"PE\0\0");
        put(&mut b, 0x86, &1u16.to_le_bytes()); // NumberOfSections
        put(&mut b, 0x94, &0xF0u16.to_le_bytes()); // SizeOfOptionalHeader
        let optional = 0x98;
        put(&mut b, optional, &PE32_PLUS_MAGIC.to_le_bytes());
        put(&mut b, optional + 60, &0x200u32.to_le_bytes()); // SizeOfHeaders
        put(&mut b, optional + 108, &16u32.to_le_bytes()); // NumberOfRvaAndSizes
        put(&mut b, optional + 112 + 8, &0x1000u32.to_le_bytes()); // import table RVA
        put(&mut b, optional + 112 + 13 * 8, &0x1030u32.to_le_bytes()); // delay import table RVA
        let section = optional + 0xF0;
        put(&mut b, section + 8, &0x200u32.to_le_bytes()); // VirtualSize
        put(&mut b, section + 12, &0x1000u32.to_le_bytes()); // VirtualAddress
        put(&mut b, section + 16, &0x200u32.to_le_bytes()); // SizeOfRawData
        put(&mut b, section + 20, &0x200u32.to_le_bytes()); // PointerToRawData
        put(&mut b, 0x200 + 12, &0x1080u32.to_le_bytes()); // import descriptor Name
        put(&mut b, 0x230, &1u32.to_le_bytes()); // delay descriptor Attributes (RVA based)
        put(&mut b, 0x230 + 4, &0x1090u32.to_le_bytes()); // delay descriptor DllNameRVA
        put(&mut b, 0x280, b"foo.dll\0");
        put(&mut b, 0x290, b"bar.dll\0");
        b
    }

    #[test]
    fn parses_normal_and_delay_imports() {
        let info = parse(&sample_image()).unwrap();
        assert!(info.is_64bit);
        assert_eq!(
            info.imports,
            vec![
                Import { name: "foo.dll".into(), delay: false },
                Import { name: "bar.dll".into(), delay: true },
            ]
        );
    }

    #[test]
    fn duplicate_imports_are_listed_once() {
        let mut image = sample_image();
        put(&mut image, 0x290, b"FOO.DLL\0");
        let info = parse(&image).unwrap();
        assert_eq!(info.imports, vec![Import { name: "foo.dll".into(), delay: false }]);
    }

    #[test]
    fn truncated_file_is_an_error_not_a_panic() {
        let image = sample_image();
        for len in [0, 2, 0x90, 0x1A0, 0x220, 0x285] {
            assert!(parse(&image[..len]).is_err(), "length {len:#x} should fail");
        }
    }

    #[test]
    fn non_pe_data_is_an_error() {
        assert!(parse(b"just some text, not an executable").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn parses_system_kernel32() {
        let windir = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let path = Path::new(&windir).join("System32").join("kernel32.dll");
        let info = parse_file(&path).unwrap();
        assert_eq!(info.is_64bit, cfg!(target_pointer_width = "64"));
        assert!(!info.imports.is_empty());
    }
}
