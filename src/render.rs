//! Prints a [`Report`]: the inspected file, the dependency tree, and the summary lines.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::Path;

use crate::cli::Options;
use crate::walker::{Node, Report, Status};

// ANSI SGR color codes.
const WHITE: &str = "97";
const RED: &str = "91";
const GREEN: &str = "92";
const GRAY: &str = "90";

/// Last line when every checked DLL was found.
pub const ALL_FOUND_MESSAGE: &str = "All dependencies found, application can be launched";
/// Last line when at least one checked DLL is missing.
pub const MISSING_MESSAGE: &str = "DLLs are missing for this application";

/// The inspected file, described on the first output line.
pub struct Root<'a> {
    /// File name.
    pub name: &'a str,
    /// Full path.
    pub path: &'a Path,
    /// PE32+ image rather than PE32.
    pub is_64bit: bool,
}

/// Colors are used only when requested, when stdout is a terminal, and when `NO_COLOR` is
/// unset or empty (<https://no-color.org>).
pub fn use_color(requested: bool, stdout_is_terminal: bool, no_color: Option<&OsStr>) -> bool {
    requested && stdout_is_terminal && no_color.is_none_or(OsStr::is_empty)
}

/// Writes the header line, the tree (`-v`), the found lists (`-s`, `-d`), and the result.
pub fn render(
    out: &mut impl Write,
    palette: &Palette,
    options: &Options,
    root: &Root<'_>,
    report: &Report,
) -> io::Result<()> {
    let bitness = if root.is_64bit { "64-bit" } else { "32-bit" };
    writeln!(
        out,
        "{}  {}",
        palette.paint(WHITE, root.name),
        palette.paint(GRAY, &format!("{} ({bitness})", root.path.display()))
    )?;

    if options.verbose {
        let count = report.dependencies.len();
        for (i, node) in report.dependencies.iter().enumerate() {
            render_node(out, palette, node, "", i + 1 == count)?;
        }
    }

    writeln!(out)?;
    if options.show_found {
        render_summary(out, palette, "Found", WHITE, &report.found)?;
    }
    if options.show_direct_found {
        render_summary(out, palette, "Direct found", WHITE, &report.direct_found())?;
    }
    if report.missing.is_empty() {
        writeln!(out, "{}", palette.paint(GREEN, ALL_FOUND_MESSAGE))?;
    } else {
        render_summary(out, palette, "Not found", RED, &report.missing)?;
        writeln!(out, "{}", palette.paint(RED, MISSING_MESSAGE))?;
    }
    out.flush()
}

/// Writes `node` and its subtree. `prefix` holds the rails of the ancestors, and `last`
/// tells whether `node` is the last of its siblings.
fn render_node(
    out: &mut impl Write,
    palette: &Palette,
    node: &Node,
    prefix: &str,
    last: bool,
) -> io::Result<()> {
    let branch = if last { "└── " } else { "├── " };
    let delay = if node.delay { " [delay]" } else { "" };
    let (name_color, detail) = match &node.status {
        Status::Found(path) => (WHITE, palette.paint(GRAY, &path.display().to_string())),
        Status::SeeAbove => (WHITE, palette.paint(GRAY, "(see above)")),
        Status::ApiSet => (WHITE, palette.paint(GRAY, "[API set]")),
        Status::NotFound => (RED, palette.paint(RED, "NOT FOUND")),
    };
    writeln!(
        out,
        "{}{}{}  {}",
        palette.paint(GRAY, &format!("{prefix}{branch}")),
        palette.paint(name_color, &node.name),
        palette.paint(GRAY, delay),
        detail
    )?;

    let child_prefix = format!("{prefix}{}", if last { "    " } else { "│   " });
    let count = node.children.len();
    for (i, child) in node.children.iter().enumerate() {
        render_node(out, palette, child, &child_prefix, i + 1 == count)?;
    }
    Ok(())
}

/// Writes `label (count): name, name, ...`, or a dash when `names` is empty.
fn render_summary(
    out: &mut impl Write,
    palette: &Palette,
    label: &str,
    color: &str,
    names: &BTreeMap<String, String>,
) -> io::Result<()> {
    let list = if names.is_empty() {
        "-".to_owned()
    } else {
        names
            .values()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    };
    writeln!(
        out,
        "{} {}",
        palette.paint(color, &format!("{label} ({}):", names.len())),
        palette.paint(color, &list)
    )
}

/// Wraps text in ANSI color codes, or leaves it untouched when colors are off.
pub struct Palette {
    enabled: bool,
}

impl Palette {
    /// When `enabled`, also turns on ANSI support in the Windows console. Colors stay off if
    /// the console refuses.
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled: enabled && enable_ansi(),
        }
    }

    /// Every piece of output goes through here, so this is also where the characters that a
    /// terminal would act on are escaped (see [`escape_controls`]).
    fn paint(&self, sgr: &str, text: &str) -> String {
        let text = escape_controls(text);
        if self.enabled && !text.is_empty() {
            format!("\x1b[{sgr}m{text}\x1b[0m")
        } else {
            text.into_owned()
        }
    }
}

/// Replaces each character that a terminal would act on rather than print with its `\u{..}`
/// escape: control characters, which start escape sequences, move the cursor or erase text,
/// and bidirectional formatting characters, which reorder the text around them. DLL names come
/// from the inspected file, so they must not be able to rewrite or disguise the output.
fn escape_controls(text: &str) -> Cow<'_, str> {
    if !text.chars().any(is_unsafe) {
        return Cow::Borrowed(text);
    }
    let mut escaped = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if is_unsafe(c) {
            escaped.extend(c.escape_unicode());
        } else {
            escaped.push(c);
        }
    }
    Cow::Owned(escaped)
}

/// Control characters (C0, DEL and C1) and the Unicode bidirectional formatting characters.
fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Turns on ANSI escape processing for the Windows console. Returns false only when the
/// console refuses it; non-console terminals (e.g. mintty) already understand ANSI.
#[cfg(windows)]
fn enable_ansi() -> bool {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        CONSOLE_MODE, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle,
        STD_OUTPUT_HANDLE, SetConsoleMode,
    };

    // SAFETY: plain Win32 console calls on the process's own stdout handle.
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return true;
        }
        let mut mode: CONSOLE_MODE = 0;
        if GetConsoleMode(handle, &raw mut mode) == 0 {
            return true;
        }
        mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0
            || SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

#[cfg(not(windows))]
fn enable_ansi() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;
    use crate::cli::{self, Command};
    use crate::pe::PeInfo;
    use crate::test_support::{FakeResolver, pe_info};
    use crate::walker;

    const README: &str = include_str!("../README.md");

    /// Walks `root` and renders it without colors, as the file `C:\app\app.exe`.
    fn render_app(args: &[&str], root: &PeInfo, resolver: &FakeResolver) -> String {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let Ok(Command::Run(options)) = cli::parse_args(&args) else {
            panic!("invalid arguments {args:?}");
        };
        let report = walker::walk("app.exe", root, resolver, options.run_time).unwrap();
        let root = Root {
            name: "app.exe",
            path: Path::new(r"C:\app\app.exe"),
            is_64bit: true,
        };
        let mut out = Vec::new();
        render(
            &mut out,
            &Palette { enabled: false },
            &options,
            &root,
            &report,
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn readme_examples_match_the_output() {
        let root = pe_info(&["KERNEL32.dll", "foo.dll", "bar.dll"], &["winhttp.dll"]);
        let resolver = FakeResolver::default()
            .dll(
                r"C:\Windows\System32\KERNEL32.dll",
                &["api-ms-win-core-rtlsupport-l1-1-0.dll", "ntdll.dll"],
                &[],
            )
            .dll(r"C:\Windows\System32\ntdll.dll", &[], &[])
            .dll(r"C:\app\bar.dll", &["baz.dll", "KERNEL32.dll"], &[])
            .dll(r"C:\Windows\System32\winhttp.dll", &[], &[]);
        let all_found = pe_info(&["KERNEL32.dll"], &[]);

        let readme = README.replace("\r\n", "\n");
        let examples = [
            render_app(&["app.exe"], &root, &resolver),
            render_app(&["app.exe"], &all_found, &resolver),
            render_app(&["-d", "app.exe"], &root, &resolver),
            render_app(&["-vsr", "app.exe"], &root, &resolver),
        ];
        for output in examples {
            assert!(
                readme.contains(&format!("```\n{output}```\n")),
                "README.md has no example matching this output:\n{output}"
            );
        }
    }

    #[test]
    fn children_of_the_last_node_have_no_rail() {
        let root = pe_info(&["gone.dll", "a.dll"], &[]);
        let resolver = FakeResolver::default()
            .dll(r"C:\app\a.dll", &["b.dll", "c.dll"], &[])
            .dll(r"C:\app\b.dll", &[], &[]);
        let expected = r"app.exe  C:\app\app.exe (64-bit)
├── gone.dll  NOT FOUND
└── a.dll  C:\app\a.dll
    ├── b.dll  C:\app\b.dll
    └── c.dll  NOT FOUND
";
        let output = render_app(&["-v", "app.exe"], &root, &resolver);
        assert!(output.starts_with(expected), "{output}");
    }

    #[test]
    fn empty_found_lists_show_a_dash() {
        let output = render_app(
            &["-sd", "app.exe"],
            &pe_info(&["gone.dll"], &[]),
            &FakeResolver::default(),
        );
        assert!(
            output.ends_with(&format!(
                "Found (0): -\nDirect found (0): -\nNot found (1): gone.dll\n{MISSING_MESSAGE}\n"
            )),
            "{output}"
        );
    }

    #[test]
    fn palette_colors_non_empty_text_only_when_enabled() {
        assert_eq!(
            Palette { enabled: true }.paint(RED, "x"),
            "\x1b[91mx\x1b[0m"
        );
        assert_eq!(Palette { enabled: true }.paint(RED, ""), "");
        assert_eq!(Palette { enabled: false }.paint(RED, "x"), "x");
    }

    #[test]
    fn deepest_tree_accepted_fits_in_the_main_thread_stack() {
        // 1 MiB is the default stack of the main thread on Windows. A stack overflow aborts
        // the whole test run, so reaching the assertion is the check.
        let output = std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(|| {
                // d0.dll imports d1.dll, ..., and d{MAX_DEPTH - 1}.dll, at the limit, is missing.
                let resolver = (0..walker::MAX_DEPTH - 1).fold(FakeResolver::default(), |r, i| {
                    let next = format!("d{}.dll", i + 1);
                    r.dll(&format!(r"C:\app\d{i}.dll"), &[&next], &[])
                });
                render_app(&["-v", "app.exe"], &pe_info(&["d0.dll"], &[]), &resolver)
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(output.lines().count(), walker::MAX_DEPTH + 4, "{output}");
    }

    #[test]
    fn terminal_control_characters_are_escaped() {
        let plain = Palette { enabled: false };
        assert_eq!(
            plain.paint(RED, "a\x1b]0;t\x07\r\x1b[2K\n\u{7f}\u{9b}.dll"),
            r"a\u{1b}]0;t\u{7}\u{d}\u{1b}[2K\u{a}\u{7f}\u{9b}.dll"
        );
        assert_eq!(
            plain.paint(RED, "evil\u{202e}lld.exe"),
            r"evil\u{202e}lld.exe"
        );
        assert_eq!(plain.paint(RED, "été.dll"), "été.dll");
        assert_eq!(
            Palette { enabled: true }.paint(RED, "\x1b"),
            "\x1b[91m\\u{1b}\x1b[0m"
        );
    }

    #[test]
    fn dll_names_cannot_inject_lines_or_escape_sequences() {
        let forged = format!("x.dll\r\x1b[2K\x1b[92m{ALL_FOUND_MESSAGE}\x1b[0m\n");
        let root = pe_info(&[&forged], &[]);
        let output = render_app(&["-vs", "app.exe"], &root, &FakeResolver::default());
        assert!(!output.contains(['\x1b', '\r']), "{output:?}");
        // Header, tree node, blank line, found list, not found list, result.
        assert_eq!(output.lines().count(), 6, "{output}");
        assert!(
            output.ends_with(&format!("{MISSING_MESSAGE}\n")),
            "{output}"
        );
    }

    #[test]
    fn colors_require_the_flag_a_terminal_and_no_no_color() {
        assert!(use_color(true, true, None));
        assert!(use_color(true, true, Some(OsStr::new(""))));
        assert!(!use_color(true, true, Some(OsStr::new("1"))));
        assert!(!use_color(false, true, None));
        assert!(!use_color(true, false, None));
    }
}
