use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn stage_asset(src: &Path, dst: &Path) {
    if src.exists() {
        fs::copy(src, dst)
            .unwrap_or_else(|e| panic!("failed to stage {}: {}", src.display(), e));
    } else {
        fs::write(dst, b"").unwrap();
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=BLOCKER_STAGE_DIR");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let stage_dir = env::var("BLOCKER_STAGE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));

    for (src_name, dst_name) in [
        ("blocker-daemon.exe", "daemon.bin"),
        ("blocker-gui.exe", "gui.bin"),
        ("WebView2Loader.dll", "webview2loader.bin"),
        ("blocker.ico", "icon.bin"),
    ] {
        let src = stage_dir.join(src_name);
        println!("cargo:rerun-if-changed={}", src.display());
        stage_asset(&src, &out_dir.join(dst_name));
    }

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "windows" {
        let manifest_path = out_dir.join("setup.manifest");
        fs::write(
            &manifest_path,
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
"#,
        )
        .unwrap();

        let ico_path = stage_dir.join("blocker.ico");
        let rc_path = out_dir.join("setup.rc");
        let mut rc = format!(
            "1 24 \"{}\"
",
            manifest_path.to_string_lossy().replace('\\', "/")
        );
        if ico_path.exists() {
            rc.push_str(&format!(
                "1 ICON \"{}\"
",
                ico_path.to_string_lossy().replace('\\', "/")
            ));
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
      VALUE "FileDescription", "Blocker Desktop Installer"
      VALUE "FileVersion", "2.0.0.0"
      VALUE "InternalName", "blocker-win-setup"
      VALUE "LegalCopyright", "Copyright (c) 2026 Shell Ninja"
      VALUE "OriginalFilename", "blocker-win-setup.exe"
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

        let res_obj = out_dir.join("setup_res.o");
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
                    println!("cargo:rustc-link-arg={}", res_obj.display());
                    break;
                }
            }
        }
    }
}
