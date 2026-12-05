//! Peticiones HTTP a través de Tor (proxy SOCKS5 local).
//!
//! El navegador (la webview) no deja elegir proxy, así que las consultas del
//! auditor de exposición cuántica las hace este comando desde Rust.
//!
//! - `socks5h://` (con "h"): el NOMBRE del servidor lo resuelve Tor. Con
//!   `socks5://` la consulta DNS saldría por tu conexión normal (fuga de DNS) y
//!   las direcciones `.onion` ni siquiera resolverían.
//! - Aislamiento de circuitos: Tor (IsolateSOCKSAuth, activo por defecto) usa un
//!   circuito distinto para cada pareja usuario/contraseña SOCKS. El frontend
//!   manda una `isolation_key` aleatoria por dirección y la usamos como usuario.
//! - Solo GET, solo http/https y solo hacia un proxy en localhost: el comando no
//!   puede convertirse en un "haz peticiones a donde quieras con lo que quieras".

use serde::Serialize;
use std::time::Duration;

const MAX_BODY: usize = 16 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Serialize)]
pub struct HttpResult {
    status: u16,
    body: String,
}

/// El proxy tiene que ser un Tor local: 127.0.0.1:<puerto> o localhost:<puerto>.
fn validate_proxy(proxy: &str) -> Result<(), String> {
    let (host, port) = proxy
        .rsplit_once(':')
        .ok_or_else(|| format!("Proxy inválido «{proxy}»: se espera host:puerto"))?;
    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return Err(format!("El proxy debe estar en esta máquina (127.0.0.1), no en «{host}»"));
    }
    port.parse::<u16>()
        .map_err(|_| format!("Puerto de proxy inválido «{port}»"))?;
    Ok(())
}

/// Credenciales SOCKS solo como etiqueta de aislamiento: alfanuméricas y cortas.
fn isolation_user(key: Option<String>) -> String {
    key.map(|k| k.chars().filter(|c| c.is_ascii_alphanumeric()).take(32).collect::<String>())
        .filter(|k| !k.is_empty())
        .unwrap_or_else(|| "btc-wallet".to_string())
}

#[tauri::command]
pub async fn tor_get(
    url: String,
    proxy: String,
    isolation_key: Option<String>,
) -> Result<HttpResult, String> {
    let target = reqwest::Url::parse(&url).map_err(|e| format!("URL inválida: {e}"))?;
    if !matches!(target.scheme(), "http" | "https") {
        return Err("Solo se permiten URLs http/https".into());
    }
    validate_proxy(&proxy)?;

    let user = isolation_user(isolation_key);
    let proxy_url = format!("socks5h://{user}:x@{proxy}");
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy_url).map_err(|e| format!("Proxy: {e}"))?)
        .timeout(TIMEOUT)
        .build()
        .map_err(|e| format!("Cliente HTTP: {e}"))?;

    let resp = client.get(target).send().await.map_err(|e| {
        format!("Fallo a través de Tor ({e}). ¿Está Tor arrancado y escuchando en {proxy}?")
    })?;
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.map_err(|e| format!("Leyendo la respuesta: {e}"))?;
    if bytes.len() > MAX_BODY {
        return Err(format!("Respuesta demasiado grande ({} bytes)", bytes.len()));
    }

    Ok(HttpResult {
        status,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_solo_local() {
        assert!(validate_proxy("127.0.0.1:9050").is_ok());
        assert!(validate_proxy("localhost:9150").is_ok());
        assert!(validate_proxy("10.0.0.5:9050").is_err());
        assert!(validate_proxy("evil.example:9050").is_err());
        assert!(validate_proxy("127.0.0.1:nope").is_err());
        assert!(validate_proxy("127.0.0.1").is_err());
    }

    #[test]
    fn credenciales_saneadas() {
        assert_eq!(isolation_user(Some("ab12cd34".into())), "ab12cd34");
        assert_eq!(isolation_user(Some("a:b@c/d".into())), "abcd");
        assert_eq!(isolation_user(Some(":::".into())), "btc-wallet");
        assert_eq!(isolation_user(None), "btc-wallet");
    }
}
