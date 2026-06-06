use std::path::{Path, PathBuf};

fn main() {
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let target = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    // Parse MASM db-format source and write binary blobs for include_bytes!.
    // strings_as_bytes: shellcode has real embedded strings; big_table has
    // annotation-only string literals that must be skipped.
    for (src, out, strings_as_bytes) in [
        ("src/data/shellcode.asm",    "shellcode.bin",    true),
        ("src/data/big_table.asm",    "big_table.bin",    false),
        ("src/data/patches_data.asm", "patches_data.bin", true),
    ] {
        let bytes = parse_masm_db(Path::new(src), strings_as_bytes);
        std::fs::write(out_dir.join(out), &bytes).expect("write blob");
        println!("cargo:rerun-if-changed={}", src);
    }

    if target != "windows" {
        return;
    }

    // (No resources: the CLI tool has no GUI. The shared res/ files belong to the
    // asm build, which compiles them via build.py.)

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

    println!("cargo:rerun-if-changed=build/yy-thunks/YY_Thunks_for_WinXP.obj");
}

// Parse a MASM db-format .asm file and return the raw bytes.
// Each `db <args>` line contributes bytes; other lines are ignored.
// If strings_as_bytes is true, single-quoted string literals like 'ABC' are
// emitted as their ASCII bytes (used for shellcode). If false, string literals
// are skipped (used for big_table where they are documentation annotations).
fn parse_masm_db(path: &Path, strings_as_bytes: bool) -> Vec<u8> {
    let src = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("parse_masm_db: cannot read {}: {}", path.display(), e));
    let mut out = Vec::new();
    for line in src.lines() {
        let t = line.trim();
        if !t.starts_with("db\t") && !t.starts_with("db ") {
            continue;
        }
        let rest = &t[2..];
        // Tokenize: split by comma, but not inside single-quoted strings.
        let mut tokens: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut in_str = false;
        for c in rest.chars() {
            if c == ';' && !in_str {
                break;
            }
            if c == '\'' {
                if in_str {
                    cur.push(c);
                    tokens.push(cur.clone());
                    cur.clear();
                    in_str = false;
                } else {
                    let trimmed = cur.trim().to_string();
                    if !trimmed.is_empty() {
                        tokens.push(trimmed);
                    }
                    cur.clear();
                    cur.push(c);
                    in_str = true;
                }
            } else if c == ',' && !in_str {
                let trimmed = cur.trim().to_string();
                if !trimmed.is_empty() {
                    tokens.push(trimmed);
                }
                cur.clear();
            } else {
                cur.push(c);
            }
        }
        let trimmed = cur.trim().to_string();
        if !trimmed.is_empty() {
            tokens.push(trimmed);
        }
        for tok in &tokens {
            if tok.starts_with('\'') && tok.ends_with('\'') && tok.len() >= 2 {
                if strings_as_bytes {
                    out.extend_from_slice(&tok[1..tok.len() - 1].as_bytes());
                }
            } else {
                let lo = tok.to_ascii_lowercase();
                if lo.ends_with('h') {
                    let hex = tok[..tok.len() - 1].trim_start_matches('0');
                    let hex = if hex.is_empty() { "0" } else { hex };
                    if let Ok(b) = u8::from_str_radix(hex, 16) {
                        out.push(b);
                    }
                } else if let Ok(b) = tok.parse::<u8>() {
                    out.push(b);
                }
            }
        }
    }
    out
}
