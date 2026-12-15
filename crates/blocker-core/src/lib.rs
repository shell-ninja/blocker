pub mod analytics;
pub mod config;
pub mod curfew;
pub mod dns;
pub mod embedded;
pub mod ipc;
pub mod lock;
pub mod paths;
pub mod rules;
pub mod shield;
pub mod vault;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn safesearch_target(host: &str, enabled: bool) -> Option<&'static str> {
    if !enabled {
        return None;
    }
    if is_google_search_host(host) {
        return Some("forcesafesearch.google.com");
    }
    if host == "bing.com" || host == "www.bing.com" {
        return Some("strict.bing.com");
    }
    if host == "duckduckgo.com" || host == "www.duckduckgo.com" || host == "start.duckduckgo.com" {
        return Some("safe.duckduckgo.com");
    }
    if host == "pixabay.com" || host == "www.pixabay.com" {
        return Some("safesearch.pixabay.com");
    }
    None
}

fn is_cctld(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| b.is_ascii_lowercase())
}

fn is_google_search_host(host: &str) -> bool {
    let h = host.strip_prefix("www.").unwrap_or(host);
    let Some(rest) = h.strip_prefix("google.") else {
        return false;
    };
    if rest == "com" || is_cctld(rest) {
        return true;
    }
    if let Some((a, b)) = rest.split_once('.') {
        return (a == "co" || a == "com") && is_cctld(b);
    }
    false
}
