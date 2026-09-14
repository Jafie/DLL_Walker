//! Command-line parsing: turns the process arguments into a [`Command`].

use std::ffi::OsString;
use std::path::PathBuf;

/// One-line usage, printed after an argument error.
pub const USAGE: &str = "Usage: dllchecker [OPTIONS] <FILE>";

/// Text printed by `--help`.
pub const HELP: &str = "\
dllchecker - recursively list the DLL dependencies of a Windows .exe or .dll

Usage: dllchecker [OPTIONS] <FILE>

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

/// What the command line asks for.
#[derive(Debug, PartialEq)]
pub enum Command {
    /// Print [`HELP`].
    Help,
    /// Print the version.
    Version,
    /// Inspect a file.
    Run(Options),
}

/// Settings for inspecting one file.
#[derive(Debug, PartialEq)]
pub struct Options {
    /// File to inspect, as given on the command line.
    pub target: PathBuf,
    /// False when `--no-color` was passed.
    pub color: bool,
    /// Print the complete dependency tree (`-v`).
    pub verbose: bool,
    /// Print every DLL that was found (`-s`).
    pub show_found: bool,
    /// Print the found DLLs that the file imports directly (`-d`).
    pub show_direct_found: bool,
    /// Include delay-loaded DLLs, not only the ones loaded at startup (`-r`).
    pub run_time: bool,
}

/// Parses the arguments, program name excluded. Short options can be grouped (`-vs` is
/// `-v -s`) and options may come before or after the file. `-h` and `-V` take effect as soon
/// as they are reached, even without a file.
pub fn parse_args(args: &[OsString]) -> Result<Command, String> {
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
        assert!(
            combined.verbose
                && combined.show_found
                && !combined.show_direct_found
                && !combined.run_time
        );
        assert_eq!(
            options(&["-vsdr", "app.exe"]),
            options(&["-v", "-s", "-d", "-r", "app.exe"])
        );
    }

    #[test]
    fn long_options() {
        let parsed = options(&[
            "--verbose",
            "--showFound",
            "--showDirectFound",
            "--runTime",
            "--no-color",
            "app.exe",
        ]);
        assert!(
            parsed.verbose
                && parsed.show_found
                && parsed.show_direct_found
                && parsed.run_time
                && !parsed.color
        );
    }

    #[test]
    fn options_may_follow_the_file() {
        assert!(options(&["app.exe", "-d"]).show_direct_found);
    }

    #[test]
    fn help_and_version_need_no_file() {
        assert_eq!(parse(&["--help"]), Ok(Command::Help));
        assert_eq!(parse(&["--version"]), Ok(Command::Version));
        assert_eq!(parse(&["-vh"]), Ok(Command::Help));
        assert_eq!(parse(&["-sV", "app.exe"]), Ok(Command::Version));
    }

    #[test]
    fn lone_dash_is_a_file() {
        assert_eq!(options(&["-"]).target, PathBuf::from("-"));
    }

    #[cfg(windows)]
    #[test]
    fn non_unicode_argument_is_a_file() {
        use std::os::windows::ffi::OsStringExt;

        // A lone surrogate has no UTF-8 form, so the argument cannot be matched against options.
        let path = OsString::from_wide(&[0xD800, u16::from(b'x')]);
        match parse_args(std::slice::from_ref(&path)) {
            Ok(Command::Run(options)) => assert_eq!(options.target, PathBuf::from(path)),
            other => panic!("expected options, got {other:?}"),
        }
    }

    #[test]
    fn invalid_arguments_are_errors() {
        assert_eq!(
            parse(&["-vx", "app.exe"]),
            Err("unknown option '-x'".to_owned())
        );
        assert_eq!(
            parse(&["--showfound", "app.exe"]),
            Err("unknown option '--showfound'".to_owned())
        );
        assert_eq!(
            parse(&["a.exe", "b.exe"]),
            Err("only one file can be inspected at a time".to_owned())
        );
        assert_eq!(parse(&[]), Err("no file to inspect".to_owned()));
        assert!(parse(&["-v"]).is_err());
    }
}
