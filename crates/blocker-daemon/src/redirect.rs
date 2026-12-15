use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use blocker_core::config::Config;

pub struct RedirectorState {
    pub v4: AtomicBool,
    pub v6: AtomicBool,
    pub served: AtomicU64,
    pub target_url: RwLock<String>,
}

impl RedirectorState {
    pub fn new(url: String) -> Self {
        Self {
            v4: AtomicBool::new(false),
            v6: AtomicBool::new(false),
            served: AtomicU64::new(0),
            target_url: RwLock::new(url),
        }
    }

    pub fn update_url(&self, url: String) {
        *self.target_url.write().unwrap() = url;
    }
}

fn html_attr(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '"' => o.push_str("&quot;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            _ => o.push(c),
        }
    }
    o
}

pub const CLAY_BLOCK_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Blocked by Blocker</title>
<style>
  :root {
    --bg: radial-gradient(circle at 12% 14%, #ece8ff 0%, #f3f4fa 45%, #e6f6f5 100%);
    --card: #ffffff;
    --ink: #161826;
    --sub: #6b728e;
    --shadow: 0 18px 36px -10px rgba(124,134,178,.24), inset 0 3px 6px rgba(255,255,255,.95), inset 0 -6px 12px rgba(196,202,226,.3);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: radial-gradient(circle at 12% 14%, #1b1933 0%, #121420 50%, #122329 100%);
      --card: #1c2032;
      --ink: #f1f3fa;
      --sub: #949bb8;
      --shadow: 0 20px 38px -10px rgba(0,0,0,.6), inset 0 2px 4px rgba(255,255,255,.08), inset 0 -6px 12px rgba(8,10,18,.6);
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: grid; place-items: center;
    background: var(--bg); color: var(--ink);
    font-family: "Plus Jakarta Sans", Inter, system-ui, -apple-system, sans-serif;
    padding: 24px;
  }
  .card {
    max-width: 460px; width: 100%; padding: 36px 32px; border-radius: 28px;
    background: var(--card); box-shadow: var(--shadow); text-align: center;
  }
  .badge {
    width: 72px; height: 72px; margin: 0 auto 20px; border-radius: 22px;
    display: grid; place-items: center;
    background: linear-gradient(135deg, #7c5cfa 0%, #a855f7 100%);
    box-shadow: 0 12px 22px rgba(139,92,246,.35), inset 0 2px 4px rgba(255,255,255,.45);
  }
  h1 { margin: 0 0 10px; font-size: 24px; font-weight: 700; letter-spacing: -0.02em; }
  p { margin: 0; font-size: 15px; line-height: 1.6; color: var(--sub); }
</style>
</head>
<body>
  <main class="card">
    <div class="badge">
      <svg width="36" height="36" viewBox="0 0 36 36" fill="none">
        <path d="M18 4L6 9v8.5c0 7.4 5.1 14.2 12 16 6.9-1.8 12-8.6 12-16V9L18 4z" fill="rgba(255,255,255,0.22)" stroke="#fff" stroke-width="2.2" stroke-linejoin="round"/>
        <path d="M13 18.2l3.4 3.4 6.8-6.8" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
    </div>
    <h1>Stay Focused</h1>
    <p>This destination is protected by <strong>Blocker</strong>. Take a breath, return to what matters, and keep your momentum going.</p>
  </main>
</body>
</html>
"##;

pub fn build_redirect_response(url: &str, head_only: bool) -> Vec<u8> {
    if url == "local://blocked" || url.is_empty() || url.contains("youtu.be/") {
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\n\
             Cache-Control: no-store, max-age=0\r\n\
             Content-Type: text/html; charset=utf-8\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            CLAY_BLOCK_HTML.len()
        )
        .into_bytes();
        if !head_only {
            resp.extend_from_slice(CLAY_BLOCK_HTML.as_bytes());
        }
        return resp;
    }

    let esc = html_attr(url);
    let body = format!(
        "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url={}\"><title>Redirecting</title><a href=\"{}\">Continue</a>\n",
        esc, esc
    );
    let mut resp = format!(
        "HTTP/1.1 302 Found\r\n\
         Location: {}\r\n\
         Cache-Control: no-store, max-age=0\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        url,
        body.len()
    )
    .into_bytes();
    if !head_only {
        resp.extend_from_slice(body.as_bytes());
    }
    resp
}

pub async fn start_redirector(cfg: &Config, state: Arc<RedirectorState>) -> Result<(), String> {
    if !cfg.redirect {
        return Ok(());
    }
    let addr4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), cfg.redirect_port);
    let l4 = TcpListener::bind(addr4)
        .await
        .map_err(|e| format!("{}: {}", addr4, e))?;
    state.v4.store(true, Ordering::Relaxed);
    spawn_accept_loop(l4, state.clone());

    let addr6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), cfg.redirect_port);
    if let Ok(l6) = TcpListener::bind(addr6).await {
        state.v6.store(true, Ordering::Relaxed);
        spawn_accept_loop(l6, state);
    }

    Ok(())
}

fn spawn_accept_loop(listener: TcpListener, state: Arc<RedirectorState>) {
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            };
            let st = state.clone();
            tokio::spawn(async move {
                handle_conn(stream, st).await;
            });
        }
    });
}

async fn handle_conn(mut stream: TcpStream, state: Arc<RedirectorState>) {
    let mut in_buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout(deadline - now, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                in_buf.extend_from_slice(&chunk[..n]);
                if let Some(&first) = in_buf.first() {
                    if !first.is_ascii_alphabetic() {
                        // TLS ClientHello or binary garbage: drop silently
                        return;
                    }
                }
                if in_buf.windows(4).any(|w| w == b"\r\n\r\n")
                    || in_buf.windows(2).any(|w| w == b"\n\n")
                    || in_buf.len() >= 8192
                {
                    break;
                }
            }
            _ => break,
        }
    }

    if in_buf.first().is_none_or(|b| !b.is_ascii_alphabetic()) {
        return;
    }
    let head_only = in_buf.len() >= 5 && in_buf[..5].eq_ignore_ascii_case(b"HEAD ");
    let url = state.target_url.read().unwrap().clone();
    let resp = build_redirect_response(&url, head_only);
    if stream.write_all(&resp).await.is_ok() {
        state.served.fetch_add(1, Ordering::Relaxed);
        let _ = stream.shutdown().await;
        // Brief drain to avoid RST before browser reads HTTP 302/200
        let mut drain = [0u8; 512];
        let _ = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut drain)).await;
    }
}
