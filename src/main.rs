//! `dllchecker` recursively lists the DLL dependencies of a Windows `.exe` or `.dll`
//! and reports the ones that cannot be found.
//!
//! Each step lives in its own module: [`cli`] parses the arguments, [`pe`] reads the import
//! tables, [`walker`] resolves every import through a [`resolver::Resolve`] implementation into
//! a [`walker::Report`], and [`render`] prints that report.

mod cli;
mod pe;
mod render;
mod resolver;
mod walker;

#[cfg(test)]
mod test_support;

use std::env;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;

use cli::{Command, Options};
use render::{Palette, Root};
use resolver::Resolver;

/// Every checked DLL was found.
const EXIT_SUCCESS: u8 = 0;
/// At least one checked DLL was not found.
const EXIT_MISSING: u8 = 1;
/// Invalid arguments, a file that cannot be inspected, or output that cannot be written.
const EXIT_ERROR: u8 = 2;

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let code = match cli::parse_args(&args) {
        Ok(Command::Help) => {
            println!("{}", cli::HELP);
            EXIT_SUCCESS
        }
        Ok(Command::Version) => {
            println!("dllchecker {}", env!("CARGO_PKG_VERSION"));
            EXIT_SUCCESS
        }
        Ok(Command::Run(options)) => {
            let stdout = io::stdout();
            let is_terminal = stdout.is_terminal();
            check(&options, is_terminal, &mut BufWriter::new(stdout.lock()))
        }
        Err(message) => {
            eprintln!("error: {message}\n{}", cli::USAGE);
            EXIT_ERROR
        }
    };
    ExitCode::from(code)
}

/// Inspects `options.target`, writes the report to `out`, and returns the exit code.
/// Errors are printed to stderr.
fn check(options: &Options, stdout_is_terminal: bool, out: &mut impl Write) -> u8 {
    let target = std::path::absolute(&options.target).unwrap_or_else(|_| options.target.clone());
    let info = match pe::parse_file(&target) {
        Ok(info) => info,
        Err(err) => {
            eprintln!("error: cannot inspect '{}': {err}", target.display());
            return EXIT_ERROR;
        }
    };

    let name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let resolver = Resolver::new(target.parent().unwrap_or(Path::new(".")), info.is_64bit);
    let report = match walker::walk(&name, &info, &resolver, options.run_time) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("error: cannot inspect '{}': {err}", target.display());
            return EXIT_ERROR;
        }
    };

    let no_color = env::var_os("NO_COLOR");
    let palette = Palette::new(render::use_color(
        options.color,
        stdout_is_terminal,
        no_color.as_deref(),
    ));
    let root = Root {
        name: &name,
        path: &target,
        is_64bit: info.is_64bit,
    };
    match render::render(out, &palette, options, &root, &report) {
        // A reader that stops early (e.g. `| more`) does not change the result of the check.
        Err(err) if err.kind() != io::ErrorKind::BrokenPipe => {
            eprintln!("error: {err}");
            EXIT_ERROR
        }
        _ if report.missing.is_empty() => EXIT_SUCCESS,
        _ => EXIT_MISSING,
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;
    use crate::test_support::{TempDir, pe_image};

    /// Checks `app.exe` in `dir` with extra `flags`, returning the exit code and the output.
    fn check_app(dir: &TempDir, flags: &[&str]) -> (u8, String) {
        let mut args: Vec<OsString> = flags.iter().map(OsString::from).collect();
        args.push(dir.path().join("app.exe").into());
        let Ok(Command::Run(options)) = cli::parse_args(&args) else {
            panic!("invalid arguments {args:?}");
        };
        let mut out = Vec::new();
        let code = check(&options, false, &mut out);
        (code, String::from_utf8(out).unwrap())
    }

    #[test]
    fn all_dependencies_found_exits_with_success() {
        let dir = TempDir::new("check-all-found");
        dir.write(
            "app.exe",
            &pe_image(
                true,
                &["dep-5f3a.dll", "api-ms-win-core-file-l1-1-0.dll"],
                &[],
            ),
        );
        dir.write("dep-5f3a.dll", &pe_image(true, &[], &[]));

        let (code, output) = check_app(&dir, &["-s"]);
        assert_eq!(code, EXIT_SUCCESS);
        assert!(
            output.ends_with(&format!(
                "Found (2): api-ms-win-core-file-l1-1-0.dll, dep-5f3a.dll\n{}\n",
                render::ALL_FOUND_MESSAGE
            )),
            "{output}"
        );
    }

    #[test]
    fn missing_indirect_dependency_exits_with_missing() {
        let dir = TempDir::new("check-missing");
        dir.write("app.exe", &pe_image(true, &["dep-5f3a.dll"], &[]));
        dir.write("dep-5f3a.dll", &pe_image(true, &["gone-5f3a.dll"], &[]));

        let (code, output) = check_app(&dir, &[]);
        assert_eq!(code, EXIT_MISSING);
        assert!(
            output.contains("Not found (1): gone-5f3a.dll\n"),
            "{output}"
        );
    }

    #[test]
    fn missing_delay_loaded_dll_counts_only_with_run_time() {
        let dir = TempDir::new("check-delay");
        dir.write("app.exe", &pe_image(true, &[], &["gone-5f3a.dll"]));

        assert_eq!(check_app(&dir, &[]).0, EXIT_SUCCESS);
        assert_eq!(check_app(&dir, &["-r"]).0, EXIT_MISSING);
    }

    #[test]
    fn dll_of_the_other_bitness_is_not_found() {
        let dir = TempDir::new("check-bitness");
        dir.write("app.exe", &pe_image(false, &["dep-5f3a.dll"], &[]));
        dir.write("dep-5f3a.dll", &pe_image(true, &[], &[]));

        let (code, output) = check_app(&dir, &["-v"]);
        assert_eq!(code, EXIT_MISSING);
        assert!(
            output.contains("(32-bit)\n└── dep-5f3a.dll  NOT FOUND\n"),
            "{output}"
        );
    }

    #[test]
    fn dependency_tree_too_deep_exits_with_error() {
        let dir = TempDir::new("check-too-deep");
        dir.write("app.exe", &pe_image(true, &["d0.dll"], &[]));
        for i in 0..walker::MAX_DEPTH {
            let next = format!("d{}.dll", i + 1);
            dir.write(&format!("d{i}.dll"), &pe_image(true, &[&next], &[]));
        }
        let (code, output) = check_app(&dir, &[]);
        assert_eq!(code, EXIT_ERROR);
        assert!(output.is_empty(), "{output}");
    }

    #[test]
    fn file_that_cannot_be_inspected_exits_with_error() {
        let dir = TempDir::new("check-invalid");
        assert_eq!(check_app(&dir, &[]).0, EXIT_ERROR); // app.exe does not exist

        dir.write("app.exe", b"not an executable");
        assert_eq!(check_app(&dir, &[]).0, EXIT_ERROR);
    }
}
