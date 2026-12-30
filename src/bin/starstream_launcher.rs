//! Minimal fixed launcher for `Starstream.app/Contents/MacOS/starstream-browser`.
//!
//! Intentionally avoids depending on `starstream_browser` so no Objective-C classes from the
//! macOS bridge are linked into the launcher executable. Exactly one core `.dylib` is mapped and
//! initialized per process.

#[cfg_attr(not(test), expect(dead_code))]
#[path = "../runtime_loader.rs"]
mod runtime_loader;

#[cfg(unix)]
mod unix_loader {
    use std::{
        ffi::{CStr, CString, c_char, c_int, c_void},
        os::unix::ffi::OsStrExt,
        path::Path,
    };

    use super::runtime_loader::{
        CORE_ABI_VERSION, bundled_core_path, resolve_runtime_dir, select_core_candidates,
    };

    #[cfg(target_os = "macos")]
    const RTLD_FLAGS: c_int = 0x2 | 0x4; // RTLD_NOW | RTLD_LOCAL
    #[cfg(not(target_os = "macos"))]
    const RTLD_FLAGS: c_int = 0x2; // RTLD_NOW | RTLD_LOCAL (0 on Linux/BSD)

    type AbiVersionFn = unsafe extern "C" fn() -> u32;
    type VersionCstrFn = unsafe extern "C" fn() -> *const c_char;
    type CoreEntryFn = unsafe extern "C" fn(c_int, *const *const c_char) -> c_int;

    // SAFETY: Standard POSIX dynamic loader entry points provided by libSystem (macOS) or libdl/libc.
    #[cfg_attr(target_os = "linux", link(name = "dl"))]
    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
        fn dlclose(handle: *mut c_void) -> c_int;
    }

    fn last_dlerror() -> String {
        // SAFETY: `dlerror` returns either NULL or a NUL-terminated static diagnostic string.
        let ptr = unsafe { dlerror() };
        if ptr.is_null() {
            return "unknown dynamic loader error".to_owned();
        }
        // SAFETY: Non-null `dlerror` pointers are valid C strings until the next `dl*` call.
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }

    fn path_to_cstring(path: &Path) -> Result<CString, String> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| format!("path contains interior NUL byte: {}", path.display()))
    }

    fn collect_argv() -> Result<Vec<CString>, String> {
        let mut args = Vec::new();
        for arg in std::env::args_os() {
            let cstr = CString::new(arg.as_bytes())
                .map_err(|_| "command-line argument contains interior NUL byte".to_owned())?;
            args.push(cstr);
        }
        if args.is_empty() {
            args.push(CString::new("starstream-browser").map_err(|e| e.to_string())?);
        }
        Ok(args)
    }

    fn lookup_symbol(handle: *mut c_void, name: &CStr) -> Result<*mut c_void, String> {
        // SAFETY: `handle` is a valid non-null handle returned by `dlopen`, and `name` is NUL-terminated.
        let sym = unsafe { dlsym(handle, name.as_ptr()) };
        if sym.is_null() {
            return Err(format!(
                "missing symbol {}: {}",
                name.to_string_lossy(),
                last_dlerror()
            ));
        }
        Ok(sym)
    }

    fn invoke_mapped_core(handle: *mut c_void) -> Result<i32, String> {
        let abi_ptr = lookup_symbol(handle, c"starstream_core_abi_version")?;
        let ver_ptr = lookup_symbol(handle, c"starstream_core_version_cstr")?;
        let entry_ptr = lookup_symbol(handle, c"starstream_core_entry")?;

        // SAFETY: Symbol addresses resolved by `dlsym` match the core C ABI signatures exported by
        // `libstarstream_core.dylib`.
        let abi_fn: AbiVersionFn = unsafe { std::mem::transmute(abi_ptr) };
        // SAFETY: Same C ABI contract as above.
        let ver_fn: VersionCstrFn = unsafe { std::mem::transmute(ver_ptr) };
        // SAFETY: Same C ABI contract as above.
        let entry_fn: CoreEntryFn = unsafe { std::mem::transmute(entry_ptr) };

        // SAFETY: `starstream_core_abi_version` has no preconditions and returns the ABI number.
        let abi = unsafe { abi_fn() };
        if abi != CORE_ABI_VERSION {
            return Err(format!(
                "unsupported core ABI version {abi} (expected {CORE_ABI_VERSION})"
            ));
        }
        // SAFETY: `starstream_core_version_cstr` returns a static NUL-terminated version string.
        let version_ptr = unsafe { ver_fn() };
        if version_ptr.is_null() {
            return Err("core version string pointer is null".to_owned());
        }

        let argv_owned = collect_argv()?;
        let argv_ptrs: Vec<*const c_char> = argv_owned.iter().map(|s| s.as_ptr()).collect();
        let argc = c_int::try_from(argv_ptrs.len())
            .map_err(|_| "too many command-line arguments".to_owned())?;

        // SAFETY: `argv_ptrs` stays valid and NUL-terminated for the entire `starstream_core_entry` call.
        let status = unsafe { entry_fn(argc, argv_ptrs.as_ptr()) };
        Ok(status)
    }

    pub fn launch() -> Result<i32, String> {
        let exe =
            std::env::current_exe().map_err(|e| format!("failed to resolve launcher path: {e}"))?;
        let bundled = bundled_core_path(&exe).ok_or_else(|| {
            format!(
                "cannot resolve bundled core path from launcher {}",
                exe.display()
            )
        })?;
        let runtime_dir = resolve_runtime_dir();
        let candidates = select_core_candidates(&runtime_dir, env!("CARGO_PKG_VERSION"), &bundled);

        let mut last_error = String::new();
        for candidate in candidates {
            let c_path = match path_to_cstring(&candidate.path) {
                Ok(p) => p,
                Err(err) => {
                    last_error = err;
                    continue;
                }
            };
            // SAFETY: `c_path` is a valid NUL-terminated filesystem path; `RTLD_NOW | RTLD_LOCAL`
            // binds symbols eagerly and keeps them isolated to the loaded core image.
            let handle = unsafe { dlopen(c_path.as_ptr(), RTLD_FLAGS) };
            if handle.is_null() {
                last_error = format!(
                    "dlopen failed for {}: {}",
                    candidate.path.display(),
                    last_dlerror()
                );
                continue;
            }
            // Never `dlopen` a second core image in the same process once one has mapped, so
            // Objective-C classes from the macOS bridge cannot be registered twice.
            return match invoke_mapped_core(handle) {
                Ok(code) => Ok(code),
                Err(err) => {
                    // SAFETY: `handle` is non-null and failed before core initialization.
                    unsafe {
                        let _ = dlclose(handle);
                    }
                    Err(format!(
                        "core ABI check failed for {}: {err}",
                        candidate.path.display()
                    ))
                }
            };
        }

        Err(if last_error.is_empty() {
            "no core library candidate could be loaded".to_owned()
        } else {
            last_error
        })
    }
}

fn main() {
    #[cfg(unix)]
    match unix_loader::launch() {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("starstream-launcher error: {err}");
            std::process::exit(1);
        }
    }

    #[cfg(not(unix))]
    {
        eprintln!("starstream-launcher requires a Unix dynamic loader");
        std::process::exit(1);
    }
}
