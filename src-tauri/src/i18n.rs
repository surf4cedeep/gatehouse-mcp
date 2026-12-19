//! Shell language. The tray, the native dialogs and the startup error
//! page follow the panel language. Before the panel answers, the saved choice in
//! `ui_state.json` decides; with no saved choice, the Windows display language does
//! (Portuguese → PT-BR, anything else → English). The panel then calls `set_ui_lang`.
//!
//! Texts written in place use `l("pt", "en")`. Errors are written in Portuguese where
//! they happen and `msg()` rewrites them through `PAIRS` for display (`{}` = a runtime
//! value). `gatehouse/i18n_scan.py` fails the suite when a Portuguese shell text has no pair.

use std::sync::atomic::{AtomicBool, Ordering};

static EN: AtomicBool = AtomicBool::new(false);

pub fn init(home: &std::path::Path) {
    let saved = std::fs::read_to_string(home.join("ui_state.json"))
        .ok()
        .and_then(|raw| saved_lang_is_en(&raw));
    EN.store(saved.unwrap_or_else(|| !system_is_pt()), Ordering::Relaxed);
}

pub fn set(lang: &str) {
    EN.store(lang.trim().eq_ignore_ascii_case("en"), Ordering::Relaxed);
}

pub fn en() -> bool {
    EN.load(Ordering::Relaxed)
}

pub fn l(pt: &'static str, en: &'static str) -> &'static str {
    if self::en() {
        en
    } else {
        pt
    }
}

/// `Some(true)` = English saved, `Some(false)` = Portuguese saved, `None` = follow the system.
pub fn saved_lang_is_en(ui_state_json: &str) -> Option<bool> {
    let v: serde_json::Value = serde_json::from_str(ui_state_json).ok()?;
    match v.get("lang").and_then(|x| x.as_str()).map(str::trim) {
        Some("en") => Some(true),
        Some("pt") => Some(false),
        _ => None,
    }
}

#[cfg(windows)]
fn system_is_pt() -> bool {
    // LANG_PORTUGUESE = 0x16 (primary language id: low 10 bits of the LANGID)
    unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() & 0x3ff == 0x16 }
}

#[cfg(not(windows))]
fn system_is_pt() -> bool {
    std::env::var("LANG").map(|v| v.to_ascii_lowercase().starts_with("pt")).unwrap_or(false)
}

pub fn msg(s: &str) -> String {
    if en() {
        translate(s)
    } else {
        s.to_string()
    }
}

pub fn translate(s: &str) -> String {
    for (pt, en) in PAIRS {
        if let Some(vals) = match_tpl(pt, s) {
            return fill(en, &vals);
        }
    }
    s.to_string()
}

fn match_tpl(tpl: &str, s: &str) -> Option<Vec<String>> {
    let parts: Vec<&str> = tpl.split("{}").collect();
    if parts.len() == 1 {
        return (tpl == s).then(Vec::new);
    }
    let mut rest = s.strip_prefix(parts[0])?;
    let mut vals = Vec::new();
    let last = parts.len() - 1;
    for (i, lit) in parts.iter().enumerate().skip(1) {
        if i == last {
            let v = if lit.is_empty() { rest } else { rest.strip_suffix(lit)? };
            vals.push(v.to_string());
            rest = "";
        } else {
            let idx = rest.find(lit)?;
            vals.push(rest[..idx].to_string());
            rest = &rest[idx + lit.len()..];
        }
    }
    rest.is_empty().then_some(vals)
}

fn fill(en: &str, vals: &[String]) -> String {
    let mut it = vals.iter();
    let mut parts = en.split("{}");
    let mut out = parts.next().unwrap_or("").to_string();
    for p in parts {
        out.push_str(it.next().map(String::as_str).unwrap_or(""));
        out.push_str(p);
    }
    out
}

const PAIRS: &[(&str, &str)] = &[
    ("Parado", "Stopped"),
    ("o núcleo abriu na porta {}, que não é a do painel", "the core opened on port {}, which is not the panel's"),
    ("Ligado · 1 pendente", "On · 1 pending"),
    ("Ligado · {} pendentes", "On · {} pending"),
    ("Edição incompatível entre casca ({}) e núcleo ({}). Use o pacote correspondente à sua edição.", "Incompatible edition between shell ({}) and core ({}). Use the package for your edition."),
    ("Endereço de login Tailscale inválido (GH-NET-01).", "Invalid Tailscale sign-in address (GH-NET-01)."),
    ("Falha ao abrir janela de login (GH-NET-01): {}", "Failed to open the sign-in window (GH-NET-01): {}"),
    ("Falha ao arrastar janela: {}", "Failed to drag the window: {}"),
    ("Falha ao maximizar janela: {}", "Failed to maximize the window: {}"),
    ("Falha ao minimizar janela: {}", "Failed to minimize the window: {}"),
    ("Falha ao restaurar janela: {}", "Failed to restore the window: {}"),
    ("Handshake de edição falhou: núcleo não informou edição (casca {}).", "Edition handshake failed: the core did not report its edition (shell {})."),
    ("Handshake de versão falhou: núcleo não informou versão (casca {}).", "Version handshake failed: the core did not report its version (shell {})."),
    ("JSON inválido do núcleo ({}): {}", "Invalid JSON from the core ({}): {}"),
    ("URL interna inválida (GH-NET-01): {}", "Invalid internal URL (GH-NET-01): {}"),
    ("Versão incompatível entre casca ({}) e núcleo ({}). Reinstale ou atualize o pacote completo.", "Incompatible version between shell ({}) and core ({}). Reinstall or update the full package."),
    ("falha ao abrir seletor de arquivo de backup: {}", "failed to open the backup file picker: {}"),
    ("falha ao abrir seletor de destino do backup: {}", "failed to open the backup destination picker: {}"),
    ("falha ao abrir seletor de pasta: {}", "failed to open the folder picker: {}"),
    ("falha ao iniciar núcleo: {}", "failed to start the core: {}"),
    ("falha ao ler anúncio do núcleo: {}", "failed to read the core's announcement: {}"),
    ("stdout do núcleo indisponível", "the core's stdout is unavailable"),
    ("Checagem final de integridade do runtime falhou.", "Final runtime integrity check failed."),
    ("Falha ao criar pasta runtime ({}): {}", "Failed to create the runtime folder ({}): {}"),
    ("Falha ao escrever bytes do runtime: {}", "Failed to write the runtime bytes: {}"),
    ("Falha ao gravar runtime temporário: {}", "Failed to write the temporary runtime: {}"),
    ("Falha ao instalar runtime em {}: {}", "Failed to install the runtime in {}: {}"),
    ("Falha ao sincronizar runtime em disco: {}", "Failed to sync the runtime to disk: {}"),
    ("Falha ao verificar hash do runtime gravado: {}", "Failed to check the hash of the written runtime: {}"),
    ("Falha na checagem final do runtime: {}", "Final runtime check failed: {}"),
    ("Hash do arquivo extraído não confere com o esperado.", "The extracted file's hash does not match the expected one."),
    ("Integridade do runtime embutido falhou (esperado {}, obtido {}).", "Embedded runtime integrity failed (expected {}, got {})."),
    ("Runtime embutido ausente e gatehouse-core.exe não encontrado (esperado em {}).", "Embedded runtime missing and gatehouse-core.exe not found (expected at {})."),
    ("SHA-256 esperado inválido para o runtime embutido.", "Invalid expected SHA-256 for the embedded runtime."),
    ("assinatura com tamanho errado", "signature with the wrong size"),
    ("assinatura oficial inválida", "invalid official signature"),
    ("aviso de atualização expirado", "expired update notice"),
    ("chave de atualização com tamanho errado", "update key with the wrong size"),
    ("chave de atualização fora do subgrupo primo", "update key outside the prime subgroup"),
    ("chave de atualização fraca (ordem pequena)", "weak update key (small order)"),
    ("chave de atualização inválida (hex)", "invalid update key (hex)"),
    ("chave de atualização não é um ponto válido", "update key is not a valid point"),
    ("edição do pacote não corresponde", "package edition does not match"),
    ("integridade do arquivo não confere", "file integrity does not match"),
    ("tamanho do arquivo não confere", "file size does not match"),
    ("versão inválida", "invalid version"),
    ("versão não é mais nova que a instalada", "version is not newer than the installed one"),
];

#[cfg(test)]
mod tests {
    use super::*;

    /// The language read through windows-sys is the one .NET reports.
    #[cfg(windows)]
    #[test]
    fn winsys_locale_matches_what_windows_reports_elsewhere() {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", "(Get-UICulture).TwoLetterISOLanguageName"])
            .creation_flags(crate::job::CREATE_NO_WINDOW)
            .output()
            .expect("powershell");
        let lang = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert_eq!(lang.len(), 2, "unexpected answer: {lang:?}");
        assert_eq!(system_is_pt(), lang == "pt", "Windows says {lang}");
    }

    #[test]
    fn templates_rewrite_runtime_values_and_unknown_text_stays() {
        assert_eq!(
            translate("Versão incompatível entre casca (1.0.0) e núcleo (0.9.9). Reinstale ou atualize o pacote completo."),
            "Incompatible version between shell (1.0.0) and core (0.9.9). Reinstall or update the full package."
        );
        assert_eq!(translate("falha ao iniciar núcleo: acesso negado"), "failed to start the core: acesso negado");
        assert_eq!(translate("texto sem par"), "texto sem par");
        assert_eq!(saved_lang_is_en(r#"{"lang":"en"}"#), Some(true));
        assert_eq!(saved_lang_is_en(r#"{"lang":"pt"}"#), Some(false));
        assert_eq!(saved_lang_is_en(r#"{"lang":""}"#), None);
        assert_eq!(saved_lang_is_en("not json"), None);
    }
}
