mod pe;
mod resolver;
mod walker;

use std::collections::BTreeMap;
use std::env;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use resolver::Resolver;
use walker::{Node, Report, Status};

const USAGE: &str = "Usage: mfk-header-checker [--no-color] <FILE>";

const HELP: &str = "\
mfk-header-checker - recursively list the DLL dependencies of a Windows .exe or .dll

Usage: mfk-header-checker [OPTIONS] <FILE>

Arguments:
  <FILE>  Executable or DLL to inspect

Options:
      --no-color  Disable colored output (NO_COLOR is also honored)
  -h, --help      Print help
  -V, --version   Print version

Colors: white = found, red = not found.
Exit codes: 0 = all dependencies found, 1 = some not found, 2 = error.";

// ANSI SGR color codes.
const WHITE: &str = "97";
const RED: &str = "91";
const GRAY: &str = "90";

const EXIT_MISSING: u8 = 1;
const EXIT_ERROR: u8 = 2;

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let mut color = true;
    let mut target: Option<PathBuf> = None;

    for arg in &args {
        match arg.to_str() {
            Some("-h" | "--help") => {
                println!("{HELP}");
                return ExitCode::SUCCESS;
            }
            Some("-V" | "--version") => {
                println!("mfk-header-checker {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            Some("--no-color") => color = false,
            Some(flag) if flag.starts_with('-') && flag.len() > 1 => {
                eprintln!("error: unknown option '{flag}'\n{USAGE}");
                return ExitCode::from(EXIT_ERROR);
            }
            _ if target.is_none() => target = Some(PathBuf::from(arg)),
            _ => {
                eprintln!("error: only one file can be inspected at a time\n{USAGE}");
                return ExitCode::from(EXIT_ERROR);
            }
        }
    }

    let Some(target) = target else {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_ERROR);
    };
    let target = std::path::absolute(&target).unwrap_or(target);

    let root = match pe::parse_file(&target) {
        Ok(info) => info,
        Err(err) => {
            eprintln!("error: cannot inspect '{}': {err}", target.display());
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let root_name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let resolver = Resolver::new(target.parent().unwrap_or(Path::new(".")), root.is_64bit);
    let report = walker::walk(&root_name, &root, &resolver);

    let use_color = color
        && io::stdout().is_terminal()
        && env::var_os("NO_COLOR").is_none_or(|value| value.is_empty());
    let palette = Palette::new(use_color);

    let mut out = BufWriter::new(io::stdout().lock());
    if let Err(err) = render(&mut out, &palette, &target, root.is_64bit, &report)
        && err.kind() != io::ErrorKind::BrokenPipe
    {
        eprintln!("error: {err}");
        return ExitCode::from(EXIT_ERROR);
    }

    if report.missing.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_MISSING)
    }
}

fn render(
    out: &mut impl Write,
    palette: &Palette,
    target: &Path,
    is_64bit: bool,
    report: &Report,
) -> io::Result<()> {
    let name = target.file_name().unwrap_or_default().to_string_lossy();
    let bitness = if is_64bit { "64-bit" } else { "32-bit" };
    writeln!(
        out,
        "{}  {}",
        palette.paint(WHITE, &name),
        palette.paint(GRAY, &format!("{} ({bitness})", target.display()))
    )?;

    let count = report.dependencies.len();
    for (i, node) in report.dependencies.iter().enumerate() {
        render_node(out, palette, node, "", i + 1 == count)?;
    }

    writeln!(out)?;
    render_summary(out, palette, "Found", WHITE, &report.found)?;
    render_summary(out, palette, "Not found", RED, &report.missing)?;
    out.flush()
}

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
        names.values().map(String::as_str).collect::<Vec<_>>().join(", ")
    };
    writeln!(
        out,
        "{} {}",
        palette.paint(color, &format!("{label} ({}):", names.len())),
        palette.paint(color, &list)
    )
}

struct Palette {
    enabled: bool,
}

impl Palette {
    fn new(enabled: bool) -> Self {
        Self {
            enabled: enabled && enable_ansi(),
        }
    }

    fn paint(&self, sgr: &str, text: &str) -> String {
        if self.enabled && !text.is_empty() {
            format!("\x1b[{sgr}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }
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
        if GetConsoleMode(handle, &mut mode) == 0 {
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
