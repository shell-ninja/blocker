use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn emit_embedded_signed_xpi() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let xpi_rel = PathBuf::from("../../assets/shield.xpi");
    println!("cargo:rerun-if-changed={}", xpi_rel.display());

    let embedded_rs = out_dir.join("embedded_xpi.rs");
    if let Ok(abs_xpi) = xpi_rel.canonicalize() {
        let len = fs::metadata(&abs_xpi).map(|m| m.len()).unwrap_or(0);
        if len > 0 {
            let raw = abs_xpi.to_string_lossy();
            let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
            let escaped = trimmed.replace('\\', "/");
            fs::write(
                &embedded_rs,
                format!("pub const EMBEDDED_SIGNED_XPI: Option<&[u8]> = Some(include_bytes!(\"{}\" ));\n", escaped),
            )
            .unwrap();
            return;
        }
    }
    println!("cargo:warning=assets/shield.xpi not found; /shield.xpi will return 503 unless an adjacent shield.xpi exists at runtime");
    fs::write(&embedded_rs, "pub const EMBEDDED_SIGNED_XPI: Option<&[u8]> = None;\n").unwrap();
}

fn main() {
    emit_embedded_signed_xpi();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let ico = PathBuf::from("../../src-tauri/icons/icon.ico")
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from("../../src-tauri/icons/icon.ico"));
    println!("cargo:rerun-if-changed={}", ico.display());

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_path = out_dir.join("daemon_res.rc");
    let res_obj = out_dir.join("daemon_res.o");
    let mut rc = String::new();
    if ico.exists() {
        rc.push_str(&format!("1 ICON \"{}\"\n", ico.to_string_lossy().replace('\\', "/")));
    }
    rc.push_str(
        r#"1 VERSIONINFO
FILEVERSION 2,0,0,0
PRODUCTVERSION 2,0,0,0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "Shell Ninja"
      VALUE "FileDescription", "Blocker DNS & Browser Shield Service"
      VALUE "FileVersion", "2.0.0.0"
      VALUE "InternalName", "blocker-daemon"
      VALUE "LegalCopyright", "Copyright (c) 2026 Shell Ninja"
      VALUE "OriginalFilename", "blocker-daemon.exe"
      VALUE "ProductName", "Blocker"
      VALUE "ProductVersion", "2.0.0.0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#,
    );
    fs::write(&rc_path, rc).unwrap();

    for tool in ["x86_64-w64-mingw32-windres", "llvm-windres", "windres"] {
        if let Ok(st) = Command::new(tool)
            .args([
                rc_path.to_str().unwrap(),
                "-O",
                "coff",
                "-o",
                res_obj.to_str().unwrap(),
            ])
            .status()
        {
            if st.success() {
                println!("cargo:rustc-link-arg-bin=blocker-daemon={}", res_obj.display());
                break;
            }
        }
    }
}
