use std::{env, ffi::OsString, process::ExitCode};

use aegis_sdk::{decrypt_file_with_password, encrypt_file_with_password, FileOptions};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("aegis: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args_os().skip(1);
    let command = args.next().ok_or_else(usage)?;
    match command.to_str() {
        Some("-h" | "--help" | "help") => {
            println!("{}", usage());
            return Ok(());
        }
        Some("-V" | "--version" | "version") => {
            println!("aegis {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => {}
    }
    let input = args.next().ok_or_else(usage)?;
    let output = args.next().ok_or_else(usage)?;
    if args.next().is_some() {
        return Err(usage());
    }
    let password = env::var_os("AEGIS_PASSWORD").ok_or_else(|| {
        "set AEGIS_PASSWORD using a secret manager or protected process environment".to_owned()
    })?;
    let password = Zeroizing::new(password_bytes(password)?);
    if password.is_empty() || password.len() > 1024 {
        return Err("password must contain 1 to 1024 UTF-8 bytes".to_owned());
    }

    match command.to_str() {
        Some("encrypt") => {
            encrypt_file_with_password(input, output, &password, &FileOptions::default())
        }
        Some("decrypt") => decrypt_file_with_password(input, output, &password),
        _ => return Err(usage()),
    }
    .map(|report| {
        println!(
            "completed: {} file(s), {} plaintext byte(s)",
            report.files, report.plaintext_bytes
        );
    })
    .map_err(|error| error.to_string())
}

#[cfg(unix)]
fn password_bytes(value: OsString) -> Result<Vec<u8>, String> {
    use std::os::unix::ffi::OsStrExt;
    Ok(value.as_os_str().as_bytes().to_vec())
}

#[cfg(windows)]
fn password_bytes(value: OsString) -> Result<Vec<u8>, String> {
    value
        .into_string()
        .map(String::into_bytes)
        .map_err(|_| "password environment value must be valid Unicode".to_owned())
}

#[cfg(not(any(unix, windows)))]
fn password_bytes(value: OsString) -> Result<Vec<u8>, String> {
    value
        .into_string()
        .map(String::into_bytes)
        .map_err(|_| "password environment value must be valid Unicode".to_owned())
}

fn usage() -> String {
    format!(
        "aegis {version}\n\
         Controlled-release file encryption CLI (password profile, single file).\n\
         \n\
         usage:\n\
         \x20 AEGIS_PASSWORD=<secret> aegis encrypt <input> <output>\n\
         \x20 AEGIS_PASSWORD=<secret> aegis decrypt <input> <output>\n\
         \x20 aegis --version\n\
         \x20 aegis --help\n\
         \n\
         The destination must not already exist. This release candidate has not\n\
         passed independent security review; do not use it for irreplaceable data.\n\
         See docs/USER_GUIDE.md and docs/SUPPORT_MATRIX.md.",
        version = env!("CARGO_PKG_VERSION")
    )
}
