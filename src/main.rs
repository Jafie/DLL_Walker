mod pe;
mod resolver;
mod walker;

use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use resolver::Resolver;
use walker::{Node, Report, Status};

const USAGE: &str = "Usage: mfk-header-checker [OPTIONS] <FILE>";

const HELP: &str = "\
mfk-header-checker - recursively list the DLL dependencies of a Windows .exe or .dll

Usage: mfk-header-checker [OPTIONS] <FILE>

Arguments:
  <FILE>  Executable or DLL to inspect

Options:
  -v, --verbose          Print the complete dependency tree
  -s, --showFound        Print every DLL that was found
  -d, --showDirectFound  Print the found DLLs the file imports directly
  -r, --runTime          Also include delay-loaded DLLs (loaded on first use)
      --no-color         Disable colored output (NO_COLOR is also honored)
  -h, --help             Print help
  -V, --version          Print version

By default only DLLs loaded at startup are checked, and only the missing ones are printed.
Short options can be combined: -vsr prints the tree and every found DLL, delay-loaded included.

Colors: white = found, red = not found, green = all dependencies found.
Exit codes: 0 = all dependencies found, 1 = some not found, 2 = error.";

// ANSI SGR color codes.
const WHITE: &str = "97";
const RED: &str = "91";
const GREEN: &str = "92";
const GRAY: &str = "90";

const ALL_FOUND_MESSAGE: &str = "All dependencies found, application can be launched";
const MISSING_MESSAGE: &str = "DLLs are missing for this application";

const EXIT_MISSING: u8 = 1;
const EXIT_ERROR: u8 = 2;

#[derive(Debug, PartialEq)]
enum Command {
    Help,
    Version,
    Run(Options),
}

#[derive(Debug, PartialEq)]
struct Options {
    target: PathBuf,
    color: bool,
    verbose: bool,
    show_found: bool,
    show_direct_found: bool,
    /// Include delay-loaded DLLs, not only the ones loaded at startup.
    run_time: bool,
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let options = match parse_args(&args) {
        Ok(Command::Help) => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Ok(Command::Version) => {
            println!("mfk-header-checker {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Ok(Command::Run(options)) => options,
        Err(message) => {
            eprintln!("error: {message}\n{USAGE}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let target = std::path::absolute(&options.target).unwrap_or_else(|_| options.target.clone());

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
    let report = walker::walk(&root_name, &root, &resolver, options.run_time);

    let use_color = options.color
        && io::stdout().is_terminal()
        && env::var_os("NO_COLOR").is_none_or(|value| value.is_empty());
    let palette = Palette::new(use_color);

    let mut out = BufWriter::new(io::stdout().lock());
    if let Err(err) = render(&mut out, &palette, &options, &target, root.is_64bit, &report)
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

/// Parses the command line. Short options can be grouped: `-vs` is `-v -s`.
fn parse_args(args: &[OsString]) -> Result<Command, String> {
    let mut color = true;
    let mut verbose = false;
    let mut show_found = false;
    let mut show_direct_found = false;
    let mut run_time = false;
    let mut target: Option<PathBuf> = None;

    for arg in args {
        match arg.to_str() {
            Some("--help") => return Ok(Command::Help),
            Some("--version") => return Ok(Command::Version),
            Some("--no-color") => color = false,
            Some("--verbose") => verbose = true,
            Some("--showFound") => show_found = true,
            Some("--showDirectFound") => show_direct_found = true,
            Some("--runTime") => run_time = true,
            Some(flag) if flag.starts_with("--") => return Err(format!("unknown option '{flag}'")),
            Some(group) if group.starts_with('-') && group.len() > 1 => {
                for flag in group[1..].chars() {
                    match flag {
                        'h' => return Ok(Command::Help),
                        'V' => return Ok(Command::Version),
                        'v' => verbose = true,
                        's' => show_found = true,
                        'd' => show_direct_found = true,
                        'r' => run_time = true,
                        _ => return Err(format!("unknown option '-{flag}'")),
                    }
                }
            }
            _ if target.is_none() => target = Some(PathBuf::from(arg)),
            _ => return Err("only one file can be inspected at a time".to_owned()),
        }
    }

    let target = target.ok_or("no file to inspect")?;
    Ok(Command::Run(Options {
        target,
        color,
        verbose,
        show_found,
        show_direct_found,
        run_time,
    }))
}

fn render(
    out: &mut impl Write,
    palette: &Palette,
    options: &Options,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, String> {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        parse_args(&args)
    }

    fn options(args: &[&str]) -> Options {
        match parse(args) {
            Ok(Command::Run(options)) => options,
            other => panic!("expected options for {args:?}, got {other:?}"),
        }
    }

    #[test]
    fn default_shows_only_missing() {
        assert_eq!(
            options(&["app.exe"]),
            Options {
                target: PathBuf::from("app.exe"),
                color: true,
                verbose: false,
                show_found: false,
                show_direct_found: false,
                run_time: false,
            }
        );
    }

    #[test]
    fn short_options_can_be_combined() {
        let combined = options(&["-vs", "app.exe"]);
        assert!(combined.verbose && combined.show_found && !combined.show_direct_found && !combined.run_time);
        assert_eq!(options(&["-vsdr", "app.exe"]), options(&["-v", "-s", "-d", "-r", "app.exe"]));
    }

    #[test]
    fn long_options() {
        let parsed = options(&["--verbose", "--showFound", "--showDirectFound", "--runTime", "--no-color", "app.exe"]);
        assert!(parsed.verbose && parsed.show_found && parsed.show_direct_found && parsed.run_time && !parsed.color);
    }

    #[test]
    fn options_may_follow_the_file() {
        assert!(options(&["app.exe", "-d"]).show_direct_found);
    }

    #[test]
    fn help_and_version_inside_a_group() {
        assert_eq!(parse(&["-vh"]), Ok(Command::Help));
        assert_eq!(parse(&["-sV", "app.exe"]), Ok(Command::Version));
    }

    #[test]
    fn lone_dash_is_a_file() {
        assert_eq!(options(&["-"]).target, PathBuf::from("-"));
    }

    #[test]
    fn invalid_arguments_are_errors() {
        assert_eq!(parse(&["-vx", "app.exe"]), Err("unknown option '-x'".to_owned()));
        assert_eq!(parse(&["--showfound", "app.exe"]), Err("unknown option '--showfound'".to_owned()));
        assert!(parse(&["a.exe", "b.exe"]).is_err());
        assert!(parse(&["-v"]).is_err());
    }

    fn render_with_missing(missing: &[&str]) -> String {
        let report = Report {
            dependencies: Vec::new(),
            found: BTreeMap::new(),
            missing: missing
                .iter()
                .map(|name| (name.to_ascii_lowercase(), (*name).to_owned()))
                .collect(),
        };
        let mut out = Vec::new();
        let palette = Palette { enabled: false };
        render(&mut out, &palette, &options(&["app.exe"]), Path::new("app.exe"), true, &report).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn all_found_prints_success_message() {
        let output = render_with_missing(&[]);
        assert!(output.contains(ALL_FOUND_MESSAGE));
        assert!(!output.contains("Not found"));
    }

    #[test]
    fn missing_dlls_print_list_and_failure_message() {
        let output = render_with_missing(&["foo.dll"]);
        assert!(output.contains(&format!("Not found (1): foo.dll\n{MISSING_MESSAGE}")));
        assert!(!output.contains(ALL_FOUND_MESSAGE));
    }
}
