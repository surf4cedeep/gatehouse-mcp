use std::path::Path;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(has_embedded_core)");
    println!("cargo:rerun-if-changed=embedded/gatehouse-core.exe");
    println!("cargo:rerun-if-changed=embedded/gatehouse-core.sha256");

    let exe = Path::new("embedded/gatehouse-core.exe");
    let sha = Path::new("embedded/gatehouse-core.sha256");
    if exe.is_file() && sha.is_file() {
        println!("cargo:rustc-cfg=has_embedded_core");
    }

    // Register every app command in the Tauri v2 ACL manifest so remote local UI
    // (http://127.0.0.1:1934/*) can invoke them via explicit capability permissions.
    let attrs = tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "set_ui_lang",
            "open_tailscale_login",
            "pick_folder",
            "pick_backup_save_path",
            "pick_backup_open_file",
            "win_minimize",
            "win_toggle_maximize",
            "win_close",
            "win_quit",
            "set_close_to_tray",
            "win_start_drag",
            "win_is_maximized",
        ]),
    );
    tauri_build::try_build(attrs).expect("failed to run tauri-build");
}
