//! Minimal PE (Portable Executable) reader: extracts the bitness of an image and
//! the names of the DLLs listed in its import and delay-load import tables.

use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

const PE32_MAGIC: u16 = 0x10B;
const PE32_PLUS_MAGIC: u16 = 0x20B;
const IMAGE_DIRECTORY_ENTRY_IMPORT: u32 = 1;
const IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT: u32 = 13;
const IMPORT_DESCRIPTOR_SIZE: u32 = 20;
const DELAY_DESCRIPTOR_SIZE: u32 = 32;
const SECTION_HEADER_SIZE: usize = 40;
/// Upper bound on descriptors read from one table, guarding against malformed files.
const MAX_DESCRIPTORS: u32 = 4096;
/// Longest DLL name accepted, terminating NUL included.
const MAX_NAME_LEN: usize = 512;

/// A DLL named in one of the import tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    /// DLL name as written in the file, case preserved.
    pub name: String,
    /// Loaded on first use (delay-load table) rather than at process startup.
    pub delay: bool,
}

/// The parts of a PE image the checker needs.
#[derive(Debug, Clone)]
pub struct PeInfo {
    /// PE32+ (64-bit) image rather than PE32 (32-bit).
    pub is_64bit: bool,
    /// Imported DLLs, normal imports first, deduplicated case-insensitively.
    pub imports: Vec<Import>,
}

/// Why a file could not be parsed.
#[derive(Debug)]
pub enum PeError {
    /// The file could not be read.
    Io(io::Error),
    /// The data is not a valid PE image; the text names the check that failed.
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

impl std::error::Error for PeError {}

impl From<io::Error> for PeError {
    fn from(err: io::Error) -> Self {
        PeError::Io(err)
    }
}

/// Reads and parses the PE image at `path`. Only the headers, the import descriptors and the
/// DLL names are read, so memory use does not depend on the size of the file.
pub fn parse_file(path: &Path) -> Result<PeInfo, PeError> {
    let file = File::open(path)?;
    let size = file.metadata()?.len();
    parse_source(&FileSource { file, size })
}

/// Parses a PE image held in memory.
#[cfg(test)]
pub fn parse(data: &[u8]) -> Result<PeInfo, PeError> {
    parse_source(&data)
}

/// Parses the image that `source` reads. Malformed or truncated data is reported as
/// [`PeError::Malformed`], never as a panic.
fn parse_source(source: &dyn Source) -> Result<PeInfo, PeError> {
    if !has_signature(source, 0, b"MZ")? {
        return Err(PeError::Malformed("missing MZ signature"));
    }
    let pe = u64::from(u32_at(source, 0x3C)?);
    if !has_signature(source, pe, b"PE\0\0")? {
        return Err(PeError::Malformed("missing PE signature"));
    }

    // Offsets are u64 values that start below 4 GiB, so adding field offsets cannot overflow.
    let coff = pe + 4;
    let section_count = u16_at(source, coff + 2)?;
    let optional_size = u64::from(u16_at(source, coff + 16)?);
    let optional = coff + 20;

    let (is_64bit, image_base, dir_count_offset) = match u16_at(source, optional)? {
        PE32_MAGIC => (
            false,
            u64::from(u32_at(source, optional + 28)?),
            optional + 92,
        ),
        PE32_PLUS_MAGIC => (true, u64_at(source, optional + 24)?, optional + 108),
        _ => return Err(PeError::Malformed("unknown optional header magic")),
    };
    let directories = Directories {
        offset: dir_count_offset + 4,
        count: u32_at(source, dir_count_offset)?,
        end: optional + optional_size,
    };

    let image = Image {
        source,
        sections: read_sections(source, optional + optional_size, section_count)?,
        size_of_headers: u32_at(source, optional + 60)?,
    };

    let mut imports = Imports::default();

    if let Some(table) = directories.rva(source, IMAGE_DIRECTORY_ENTRY_IMPORT)? {
        for i in 0..MAX_DESCRIPTORS {
            let base = image.offset(descriptor_rva(table, i, IMPORT_DESCRIPTOR_SIZE)?)?;
            let name_rva = u32_at(source, base + 12)?;
            if name_rva == 0 {
                break;
            }
            imports.add(image.c_string(name_rva)?, false);
        }
    }

    if let Some(table) = directories.rva(source, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT)? {
        for i in 0..MAX_DESCRIPTORS {
            let base = image.offset(descriptor_rva(table, i, DELAY_DESCRIPTOR_SIZE)?)?;
            let attributes = u32_at(source, base)?;
            let mut name_rva = u32_at(source, base + 4)?;
            if name_rva == 0 {
                break;
            }
            // Old (pre-VC7) descriptors store virtual addresses instead of RVAs.
            if attributes & 1 == 0 {
                name_rva = u64::from(name_rva)
                    .checked_sub(image_base)
                    .and_then(|rva| u32::try_from(rva).ok())
                    .ok_or(PeError::Malformed("bad delay-load name address"))?;
            }
            imports.add(image.c_string(name_rva)?, true);
        }
    }

    Ok(PeInfo {
        is_64bit,
        imports: imports.list,
    })
}

/// Imports in table order, deduplicated case-insensitively.
#[derive(Default)]
struct Imports {
    list: Vec<Import>,
    /// Lowercase names of `list`, so that deduplicating thousands of names stays cheap.
    seen: HashSet<String>,
}

impl Imports {
    fn add(&mut self, name: String, delay: bool) {
        if !name.is_empty() && self.seen.insert(name.to_ascii_lowercase()) {
            self.list.push(Import { name, delay });
        }
    }
}

fn descriptor_rva(table: u32, index: u32, size: u32) -> Result<u32, PeError> {
    table
        .checked_add(index * size)
        .ok_or(PeError::Malformed("import table out of range"))
}

/// Location of the data directory array in the optional header.
struct Directories {
    offset: u64,
    count: u32,
    /// End of the optional header; directories past it are ignored.
    end: u64,
}

impl Directories {
    /// RVA of directory `index`, or `None` when the image does not have it.
    fn rva(&self, source: &dyn Source, index: u32) -> Result<Option<u32>, PeError> {
        let entry = self.offset + u64::from(index) * 8;
        if index >= self.count || entry + 8 > self.end {
            return Ok(None);
        }
        let rva = u32_at(source, entry)?;
        Ok((rva != 0).then_some(rva))
    }
}

struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_pointer: u32,
    raw_size: u32,
}

impl Section {
    fn contains(&self, rva: u32) -> bool {
        let span = self.virtual_size.max(self.raw_size);
        rva.checked_sub(self.virtual_address)
            .is_some_and(|delta| delta < span)
    }
}

fn read_sections(source: &dyn Source, table: u64, count: u16) -> Result<Vec<Section>, PeError> {
    // A single read for the whole table, which holds at most 64K headers of 40 bytes.
    let mut table_bytes = vec![0; usize::from(count) * SECTION_HEADER_SIZE];
    read_exact_at(source, table, &mut table_bytes)?;
    let (headers, _) = table_bytes.as_chunks::<SECTION_HEADER_SIZE>();
    headers
        .iter()
        .map(|header| {
            let header: &[u8] = header;
            Ok(Section {
                virtual_size: u32_at(&header, 8)?,
                virtual_address: u32_at(&header, 12)?,
                raw_size: u32_at(&header, 16)?,
                raw_pointer: u32_at(&header, 20)?,
            })
        })
        .collect()
}

struct Image<'a> {
    source: &'a dyn Source,
    sections: Vec<Section>,
    size_of_headers: u32,
}

impl Image<'_> {
    /// Maps a relative virtual address to an offset inside the file.
    fn offset(&self, rva: u32) -> Result<u64, PeError> {
        let offset = if let Some(section) = self.sections.iter().find(|s| s.contains(rva)) {
            let delta = rva - section.virtual_address;
            if delta >= section.raw_size {
                return Err(PeError::Malformed("RVA points to uninitialized data"));
            }
            u64::from(section.raw_pointer) + u64::from(delta)
        } else if rva < self.size_of_headers {
            u64::from(rva)
        } else {
            return Err(PeError::Malformed("RVA outside of any section"));
        };
        // Bounded by the file size, so callers can add small field offsets without overflow.
        if offset < self.source.size() {
            Ok(offset)
        } else {
            Err(PeError::Malformed("unexpected end of file"))
        }
    }

    fn c_string(&self, rva: u32) -> Result<String, PeError> {
        let offset = self.offset(rva)?;
        // The name may end closer to the end of the file than the longest name accepted.
        let available = usize::try_from(self.source.size() - offset).unwrap_or(usize::MAX);
        let mut bytes = vec![0; MAX_NAME_LEN.min(available)];
        read_exact_at(self.source, offset, &mut bytes)?;
        let len = bytes
            .iter()
            .position(|&b| b == 0)
            .ok_or(PeError::Malformed("unterminated DLL name"))?;
        Ok(String::from_utf8_lossy(&bytes[..len]).into_owned())
    }
}

/// Random access to the bytes of an image, so that only the parts the parser needs are read.
trait Source {
    /// Size of the image in bytes.
    fn size(&self) -> u64;
    /// Fills `buf` with the bytes starting at `offset`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
}

impl Source for &[u8] {
    fn size(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let bytes = usize::try_from(offset)
            .ok()
            .and_then(|start| self.get(start..start.checked_add(buf.len())?))
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        buf.copy_from_slice(bytes);
        Ok(())
    }
}

/// An image file on disk, read piece by piece.
struct FileSource {
    file: File,
    /// Size of the file when it was opened.
    size: u64,
}

impl Source for FileSource {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut file = &self.file;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(buf)
    }
}

/// Fills `buf` from `offset`, failing with [`PeError::Malformed`] when the image ends first.
fn read_exact_at(source: &dyn Source, offset: u64, buf: &mut [u8]) -> Result<(), PeError> {
    let end = offset.checked_add(buf.len() as u64);
    if end.is_none_or(|end| end > source.size()) {
        return Err(PeError::Malformed("unexpected end of file"));
    }
    Ok(source.read_at(offset, buf)?)
}

/// Tells whether the image holds `signature` at `offset`. An image too short to hold it does not.
fn has_signature<const N: usize>(
    source: &dyn Source,
    offset: u64,
    signature: &[u8; N],
) -> Result<bool, PeError> {
    match bytes_at::<N>(source, offset) {
        Ok(bytes) => Ok(bytes == *signature),
        Err(PeError::Malformed(_)) => Ok(false),
        Err(err) => Err(err),
    }
}

fn bytes_at<const N: usize>(source: &dyn Source, offset: u64) -> Result<[u8; N], PeError> {
    let mut bytes = [0; N];
    read_exact_at(source, offset, &mut bytes)?;
    Ok(bytes)
}

fn u16_at(source: &dyn Source, offset: u64) -> Result<u16, PeError> {
    bytes_at(source, offset).map(u16::from_le_bytes)
}

fn u32_at(source: &dyn Source, offset: u64) -> Result<u32, PeError> {
    bytes_at(source, offset).map(u32::from_le_bytes)
}

fn u64_at(source: &dyn Source, offset: u64) -> Result<u64, PeError> {
    bytes_at(source, offset).map(u64::from_le_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        IMAGE_BASE, OPTIONAL_HEADER, PE_HEADER, SECTION_OFFSET, TempDir, pe_image, put,
    };

    /// Offset of the data directories in the PE32+ optional header.
    const PE32_PLUS_DIRECTORIES: usize = OPTIONAL_HEADER + 112;

    fn imports(info: &PeInfo) -> Vec<(&str, bool)> {
        info.imports
            .iter()
            .map(|i| (i.name.as_str(), i.delay))
            .collect()
    }

    fn malformed<T: fmt::Debug>(result: Result<T, PeError>) -> &'static str {
        match result {
            Err(PeError::Malformed(reason)) => reason,
            other => panic!("expected a malformed image error, got {other:?}"),
        }
    }

    #[test]
    fn parses_normal_and_delay_imports() {
        for is_64bit in [true, false] {
            let info = parse(&pe_image(is_64bit, &["foo.dll"], &["bar.dll"])).unwrap();
            assert_eq!(info.is_64bit, is_64bit);
            assert_eq!(imports(&info), [("foo.dll", false), ("bar.dll", true)]);
        }
    }

    #[test]
    fn files_are_parsed_like_memory() {
        let temp = TempDir::new("pe-file");
        let image = pe_image(true, &["foo.dll"], &["bar.dll"]);
        let path = temp.write("app.exe", &image);
        let from_file = parse_file(&path).unwrap();
        assert_eq!(imports(&from_file), imports(&parse(&image).unwrap()));

        // Bytes past the import tables, such as an installer payload, are never read.
        let mut with_overlay = image.clone();
        with_overlay.resize(image.len() + 1024 * 1024, 0xCC);
        let path = temp.write("overlay.exe", &with_overlay);
        assert_eq!(imports(&parse_file(&path).unwrap()), imports(&from_file));

        let path = temp.write("truncated.exe", &image[..image.len() - 1]);
        assert_eq!(malformed(parse_file(&path)), "unterminated DLL name");
    }

    #[test]
    fn duplicate_and_empty_names_are_skipped() {
        let info = parse(&pe_image(
            true,
            &["foo.dll", "", "FOO.DLL"],
            &["Foo.dll", "bar.dll"],
        ))
        .unwrap();
        assert_eq!(imports(&info), [("foo.dll", false), ("bar.dll", true)]);
    }

    #[test]
    fn missing_import_directories_mean_no_imports() {
        assert!(parse(&pe_image(true, &[], &[])).unwrap().imports.is_empty());

        let mut image = pe_image(true, &["foo.dll"], &["bar.dll"]);
        put(&mut image, PE32_PLUS_DIRECTORIES + 8, &0u32.to_le_bytes()); // import table RVA
        put(
            &mut image,
            PE32_PLUS_DIRECTORIES + 13 * 8,
            &0u32.to_le_bytes(),
        ); // delay-load table RVA
        assert!(parse(&image).unwrap().imports.is_empty());
    }

    #[test]
    fn directories_beyond_the_declared_count_are_ignored() {
        let mut image = pe_image(true, &["foo.dll"], &["bar.dll"]);
        put(&mut image, OPTIONAL_HEADER + 108, &2u32.to_le_bytes()); // NumberOfRvaAndSizes
        assert_eq!(imports(&parse(&image).unwrap()), [("foo.dll", false)]);
    }

    #[test]
    fn directories_past_the_optional_header_are_ignored() {
        let directories = Directories {
            offset: 0,
            count: 16,
            end: 16,
        };
        let data: &[u8] = &[1; 32];
        assert_eq!(directories.rva(&data, 1).unwrap(), Some(0x0101_0101));
        assert_eq!(directories.rva(&data, 2).unwrap(), None);
    }

    #[test]
    fn old_delay_descriptors_store_virtual_addresses() {
        for is_64bit in [true, false] {
            let mut image = pe_image(is_64bit, &[], &["bar.dll"]);
            // The delay-load descriptor follows the empty import table.
            let descriptor = SECTION_OFFSET + IMPORT_DESCRIPTOR_SIZE as usize;
            let name_field = &image[descriptor + 4..descriptor + 8];
            let name_rva = u32::from_le_bytes(name_field.try_into().unwrap());
            put(&mut image, descriptor, &0u32.to_le_bytes()); // Attributes: virtual addresses
            put(
                &mut image,
                descriptor + 4,
                &(IMAGE_BASE + name_rva).to_le_bytes(),
            );
            assert_eq!(imports(&parse(&image).unwrap()), [("bar.dll", true)]);

            put(&mut image, descriptor + 4, &name_rva.to_le_bytes()); // below the image base
            assert_eq!(malformed(parse(&image)), "bad delay-load name address");
        }
    }

    #[test]
    fn non_pe_data_is_rejected() {
        assert_eq!(
            malformed(parse(b"just some text, not an executable")),
            "missing MZ signature"
        );
        assert_eq!(malformed(parse(b"M")), "missing MZ signature");

        let mut image = pe_image(true, &[], &[]);
        put(&mut image, PE_HEADER, b"NE");
        assert_eq!(malformed(parse(&image)), "missing PE signature");

        let mut image = pe_image(true, &[], &[]);
        put(&mut image, 0x3C, &u32::MAX.to_le_bytes()); // PE header offset past the end
        assert_eq!(malformed(parse(&image)), "missing PE signature");

        let mut image = pe_image(true, &[], &[]);
        put(&mut image, OPTIONAL_HEADER, &0x107u16.to_le_bytes()); // ROM image
        assert_eq!(malformed(parse(&image)), "unknown optional header magic");
    }

    #[test]
    fn truncated_file_is_an_error_not_a_panic() {
        for is_64bit in [true, false] {
            let image = pe_image(is_64bit, &["foo.dll"], &["bar.dll"]);
            for len in 0..image.len() {
                assert!(parse(&image[..len]).is_err(), "length {len:#x} should fail");
            }
        }
    }

    #[test]
    fn names_are_limited_in_length() {
        let longest = "a".repeat(MAX_NAME_LEN - 1);
        assert_eq!(
            parse(&pe_image(true, &[&longest], &[])).unwrap().imports[0].name,
            longest
        );

        let too_long = "a".repeat(MAX_NAME_LEN);
        assert_eq!(
            malformed(parse(&pe_image(true, &[&too_long], &[]))),
            "unterminated DLL name"
        );
    }

    #[test]
    fn full_tables_are_deduplicated_across_tables() {
        // Distinct names that share a long prefix, the worst case for comparing name pairs.
        let prefix = "a".repeat(400);
        let names: Vec<String> = (0..MAX_DESCRIPTORS)
            .map(|i| format!("{prefix}{i}.dll"))
            .collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let info = parse(&pe_image(true, &names, &names)).unwrap();
        assert_eq!(info.imports.len(), names.len());
        assert!(info.imports.iter().all(|import| !import.delay));
    }

    #[test]
    fn rvas_map_to_file_offsets() {
        const FILE: &[u8] = &[0; 0x800];
        let image = |virtual_size, raw_size| Image {
            source: &FILE,
            sections: vec![Section {
                virtual_address: 0x1000,
                virtual_size,
                raw_pointer: 0x400,
                raw_size,
            }],
            size_of_headers: 0x200,
        };

        let section = image(0x300, 0x200);
        assert_eq!(section.offset(0x1000).unwrap(), 0x400);
        assert_eq!(section.offset(0x11FF).unwrap(), 0x5FF);
        assert_eq!(section.offset(0x1FF).unwrap(), 0x1FF); // inside the headers
        assert_eq!(
            malformed(section.offset(0x1200)),
            "RVA points to uninitialized data"
        );
        assert_eq!(
            malformed(section.offset(0x1300)),
            "RVA outside of any section"
        );
        assert_eq!(
            malformed(section.offset(0x200)),
            "RVA outside of any section"
        );

        assert_eq!(image(0, 0x200).offset(0x11FF).unwrap(), 0x5FF); // no virtual size
        assert_eq!(
            malformed(image(0x500, 0x500).offset(0x1400)),
            "unexpected end of file"
        );
    }

    #[test]
    fn descriptor_table_past_the_address_space_is_an_error() {
        assert_eq!(
            malformed(descriptor_rva(u32::MAX - 10, 1, IMPORT_DESCRIPTOR_SIZE)),
            "import table out of range"
        );
    }

    #[test]
    fn errors_describe_the_problem() {
        assert_eq!(
            PeError::Malformed("missing MZ signature").to_string(),
            "not a valid PE file (missing MZ signature)"
        );
        let err = parse_file(Path::new("definitely/not/here.exe")).unwrap_err();
        assert!(
            matches!(&err, PeError::Io(io) if io.kind() == io::ErrorKind::NotFound),
            "{err:?}"
        );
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
