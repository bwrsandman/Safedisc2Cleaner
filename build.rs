use std::path::Path;
use std::process::Command;

fn main() {
    let target = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target != "windows" {
        return;
    }

    let rc_path = Path::new("res/safedisc2cleaner.rc");
    let res_out = Path::new(&std::env::var("OUT_DIR").unwrap()).join("safedisc2cleaner.res");

    // Compile .rc -> .res with llvm-rc (available on Linux when cross-compiling).
    // Fall back to the pre-built res if compilation fails.
    // Use absolute paths for both args since current_dir is set to "res" (so a
    // relative rc_path like "res/safedisc2cleaner.rc" would look for "res/res/...").
    let rc_abs  = std::env::current_dir().unwrap().join(rc_path);
    let res_abs = res_out.clone();
    let compiled = Command::new("llvm-rc")
        .args([
            "/fo",
            res_abs.to_str().unwrap(),
            rc_abs.to_str().unwrap(),
        ])
        .current_dir("res")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    let res_path = if compiled {
        res_out
    } else {
        // Use the pre-built binary resource file.
        Path::new("build/safedisc2cleaner.res").to_path_buf()
    };

    // Link the .res file into the final binary.
    println!("cargo:rustc-link-arg={}", res_path.display());

    // YY-Thunks WinXP obj: provides static implementations of SRWLock and other
    // Vista+ APIs backed by CRITICAL_SECTION etc.  Linked as an obj so its
    // local symbols win over kernel32 imports (linker resolves to YY-Thunks's
    // impl, no kernel32 import generated for those functions).
    let yy = Path::new("build/yy-thunks/YY_Thunks_for_WinXP.obj");
    if yy.exists() {
        println!("cargo:rustc-link-arg={}", yy.display());
    }

    // YY-Thunks ships a full set of XP-flavored import libs (kernel32, user32,
    // gdi32, ole32, etc.) under build/yy-thunks/lib-5.1.  Add to linker search
    // path so cross-compile builds don't require a separately-installed Win SDK.
    let yy_libdir = Path::new("build/yy-thunks/lib-5.1");
    if yy_libdir.exists() {
        let abs = std::env::current_dir().unwrap().join(yy_libdir);
        println!("cargo:rustc-link-search=native={}", abs.display());
    }

    println!("cargo:rerun-if-changed=res/safedisc2cleaner.rc");
    println!("cargo:rerun-if-changed=res/icon.ico");
    println!("cargo:rerun-if-changed=res/bm130.bmp");
    println!("cargo:rerun-if-changed=res/bm131.bmp");
    println!("cargo:rerun-if-changed=res/bm132.bmp");
    println!("cargo:rerun-if-changed=build/yy-thunks/YY_Thunks_for_WinXP.obj");
}
