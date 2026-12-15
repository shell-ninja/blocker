use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use blocker_core::analytics::{Analytics, QueryOutcome};
use blocker_core::config::Config;
use blocker_core::dns::{
    self, is_truncated, make_query, min_ttl, parse_query_into, patch_ttls, rcode_of,
    reply_addrs, reply_cname, reply_formerr, reply_rcode, reply_sinkhole, reply_truncated,
    response_matches, ParseStatus, QueryMeta, RC_NOERROR, RC_NOTIMP, RC_NXDOMAIN, RC_SERVFAIL,
    T_A, T_AAAA, T_CNAME, T_HTTPS,
};
use blocker_core::rules::RuleSet;
use blocker_core::safesearch_target;

use crate::notify::Notifier;
use crate::redirect::RedirectorState;

#[derive(Default)]
pub struct Stats {
    pub total: AtomicU64,
    pub blocked: AtomicU64,
    pub cached: AtomicU64,
    pub forwarded: AtomicU64,
    pub safesearch: AtomicU64,
    pub failed: AtomicU64,
    pub redirected: AtomicU64,
}

struct CacheEntry {
    resp: Vec<u8>,
    stored: Instant,
    ttl: u32,
}

const CACHE_SHARDS: usize = 16;

pub struct DnsCache {
    shards: Vec<Mutex<HashMap<Vec<u8>, CacheEntry>>>,
    per_shard: usize,
    max_ttl: u32,
}

impl DnsCache {
    pub fn new(max_entries: usize, max_ttl: u32) -> Self {
        let mut shards = Vec::with_capacity(CACHE_SHARDS);
        for _ in 0..CACHE_SHARDS {
            shards.push(Mutex::new(HashMap::new()));
        }
        Self {
            shards,
            per_shard: max_entries / CACHE_SHARDS,
            max_ttl,
        }
    }

    fn shard_idx(key: &[u8]) -> usize {
        let mut h: u64 = 0xcbf29ce484222325;
        for &b in key {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
        (h as usize) % CACHE_SHARDS
    }

    pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        if self.per_shard == 0 {
            return None;
        }
        let idx = Self::shard_idx(key);
        let mut map = self.shards[idx].lock().unwrap();
        let entry = map.get(key)?;
        let elapsed = entry.stored.elapsed().as_secs();
        if elapsed >= u64::from(entry.ttl) {
            map.remove(key);
            return None;
        }
        let mut out = entry.resp.clone();
        patch_ttls(&mut out, elapsed as u32);
        Some(out)
    }

    pub fn put(&self, key: Vec<u8>, resp: Vec<u8>) {
        if self.per_shard == 0 || self.max_ttl == 0 {
            return;
        }
        let rc = rcode_of(&resp);
        if (rc != RC_NOERROR && rc != RC_NXDOMAIN) || is_truncated(&resp) {
            return;
        }
        let Some(mut ttl) = min_ttl(&resp) else {
            return;
        };
        if ttl == 0 {
            return;
        }
        ttl = ttl.min(self.max_ttl);
        let idx = Self::shard_idx(&key);
        let mut map = self.shards[idx].lock().unwrap();
        if map.len() >= self.per_shard {
            map.retain(|_, v| v.stored.elapsed().as_secs() < u64::from(v.ttl));
            if map.len() >= self.per_shard {
                map.clear();
            }
        }
        map.insert(
            key,
            CacheEntry {
                resp,
                stored: Instant::now(),
                ttl,
            },
        );
    }

    pub fn clear(&self) {
        for s in &self.shards {
            s.lock().unwrap().clear();
        }
    }
}

pub struct DnsEngine {
    cfg: RwLock<Config>,
    cache: DnsCache,
    rules: RwLock<Arc<RuleSet>>,
    pref: AtomicUsize,
    exempt: RwLock<Vec<String>>,
    force_sinkhole: AtomicBool,
    pub stats: Stats,
    pub analytics: Arc<Analytics>,
    redirect_state: Option<Arc<RedirectorState>>,
    notifier: Option<Arc<Notifier>>,
}

impl DnsEngine {
    pub fn new(
        cfg: Config,
        analytics: Arc<Analytics>,
        redirect_state: Option<Arc<RedirectorState>>,
        notifier: Option<Arc<Notifier>>,
    ) -> Self {
        let cache = DnsCache::new(cfg.cache_entries, cfg.cache_max_ttl);
        Self {
            cfg: RwLock::new(cfg),
            cache,
            rules: RwLock::new(RuleSet::build(&[], &[])),
            pref: AtomicUsize::new(0),
            exempt: RwLock::new(Vec::new()),
            force_sinkhole: AtomicBool::new(false),
            stats: Stats::default(),
            analytics,
            redirect_state,
            notifier,
        }
    }

    pub fn config(&self) -> Config {
        self.cfg.read().unwrap().clone()
    }

    pub fn update_config(&self, cfg: Config) {
        *self.cfg.write().unwrap() = cfg;
        self.cache.clear();
    }

    pub fn set_rules(&self, rs: Arc<RuleSet>) {
        *self.rules.write().unwrap() = rs;
    }

    pub fn rules(&self) -> Arc<RuleSet> {
        self.rules.read().unwrap().clone()
    }

    pub fn set_exempt(&self, hosts: Vec<String>) {
        *self.exempt.write().unwrap() = hosts;
    }

    pub fn set_force_sinkhole(&self, active: bool) {
        self.force_sinkhole.store(active, Ordering::Relaxed);
    }

    pub fn is_force_sinkhole(&self) -> bool {
        self.force_sinkhole.load(Ordering::Relaxed)
    }

    fn is_exempt(&self, name: &str) -> bool {
        let guard = self.exempt.read().unwrap();
        for h in guard.iter() {
            if name == h
                || (name.len() > h.len()
                    && name.as_bytes()[name.len() - h.len() - 1] == b'.'
                    && name.ends_with(h.as_str()))
            {
                return true;
            }
        }
        false
    }

    fn build_cache_key(pkt: &[u8], q: &QueryMeta) -> Vec<u8> {
        let mut k = Vec::with_capacity((q.qend - 12) + 2);
        for &b in &pkt[12..q.qend] {
            k.push(b.to_ascii_lowercase());
        }
        k.push(if q.edns.present {
            if q.edns.do_bit {
                2
            } else {
                1
            }
        } else {
            0
        });
        let rd = ((q.flags >> 8) & 1) as u8;
        let cd = (((q.flags >> 4) & 1) << 1) as u8;
        k.push(rd | cd);
        k
    }

    async fn udp_exchange(
        up: SocketAddr,
        pkt: &[u8],
        q: &QueryMeta,
        timeout_ms: u64,
    ) -> Option<Vec<u8>> {
        let bind_addr: SocketAddr = match up {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let sock = UdpSocket::bind(bind_addr).await.ok()?;
        sock.connect(up).await.ok()?;
        sock.send(pkt).await.ok()?;

        let mut buf = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return None;
            }
            let rem = deadline - now;
            match tokio::time::timeout(rem, sock.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    if response_matches(pkt, q, &buf[..n]) {
                        return Some(buf[..n].to_vec());
                    }
                }
                _ => return None,
            }
        }
    }

    async fn tcp_exchange(
        up: SocketAddr,
        pkt: &[u8],
        q: &QueryMeta,
        timeout_ms: u64,
    ) -> Option<Vec<u8>> {
        let timeout = Duration::from_millis(timeout_ms);
        let mut stream = tokio::time::timeout(timeout, TcpStream::connect(up))
            .await
            .ok()?
            .ok()?;

        let len_hdr = (pkt.len() as u16).to_be_bytes();
        tokio::time::timeout(timeout, async {
            stream.write_all(&len_hdr).await?;
            stream.write_all(pkt).await?;
            let mut rlen = [0u8; 2];
            stream.read_exact(&mut rlen).await?;
            let n = u16::from_be_bytes(rlen) as usize;
            if n < 12 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "short tcp dns reply",
                ));
            }
            let mut out = vec![0u8; n];
            stream.read_exact(&mut out).await?;
            Ok::<Vec<u8>, std::io::Error>(out)
        })
        .await
        .ok()?
        .ok()
        .filter(|out| response_matches(pkt, q, out))
    }

    async fn upstream_query(
        &self,
        pkt: &[u8],
        q: &QueryMeta,
        tcp: bool,
    ) -> Option<Vec<u8>> {
        let (upstreams, timeout_ms) = {
            let cfg = self.cfg.read().unwrap();
            (cfg.upstreams.clone(), cfg.upstream_timeout_ms)
        };
        let n = upstreams.len();
        if n == 0 {
            return None;
        }
        let start = self.pref.load(Ordering::Relaxed) % n;
        for k in 0..n {
            let idx = (start + k) % n;
            let up = upstreams[idx];
            let resp = if tcp {
                Self::tcp_exchange(up, pkt, q, timeout_ms).await
            } else {
                Self::udp_exchange(up, pkt, q, timeout_ms).await
            };
            if let Some(r) = resp {
                self.pref.store(idx, Ordering::Relaxed);
                return Some(r);
            }
        }
        None
    }

    async fn forward_cached(
        &self,
        pkt: &[u8],
        q: &QueryMeta,
        tcp: bool,
    ) -> (Option<Vec<u8>>, bool) {
        let key = Self::build_cache_key(pkt, q);
        if let Some(mut resp) = self.cache.get(&key) {
            resp[0] = (q.id >> 8) as u8;
            resp[1] = q.id as u8;
            self.stats.cached.fetch_add(1, Ordering::Relaxed);
            return (Some(resp), true);
        }
        match self.upstream_query(pkt, q, tcp).await {
            Some(resp) => {
                self.stats.forwarded.fetch_add(1, Ordering::Relaxed);
                self.cache.put(key, resp.clone());
                (Some(resp), false)
            }
            None => {
                self.stats.failed.fetch_add(1, Ordering::Relaxed);
                (None, false)
            }
        }
    }

    async fn safesearch_reply(&self, pkt: &[u8], q: &QueryMeta, target: &str) -> Vec<u8> {
        if q.qtype != T_A && q.qtype != T_AAAA && q.qtype != T_CNAME {
            return reply_rcode(pkt, q, RC_NOERROR);
        }
        let mut addrs = Vec::new();
        let mut ttl = 300u32;
        if q.qtype != T_CNAME {
            let id: u16 = rand::random();
            let Some(tq) = make_query(target, q.qtype, id) else {
                return reply_rcode(pkt, q, RC_SERVFAIL);
            };
            let mut tbuf = [0u8; 256];
            let Ok((tmeta, _)) = parse_query_into(&tq, &mut tbuf) else {
                return reply_rcode(pkt, q, RC_SERVFAIL);
            };
            let (resp_opt, _) = self.forward_cached(&tq, &tmeta, false).await;
            let Some(resp) = resp_opt else {
                return reply_rcode(pkt, q, RC_SERVFAIL);
            };
            if rcode_of(&resp) != RC_NOERROR {
                return reply_rcode(pkt, q, RC_SERVFAIL);
            }
            addrs = dns::extract_addrs(&resp, q.qtype);
            for a in &addrs {
                ttl = ttl.min(a.ttl.max(1));
            }
            for a in &mut addrs {
                a.ttl = ttl;
            }
        }
        reply_cname(pkt, q, target, ttl, &addrs)
    }

    pub async fn handle(&self, pkt: &[u8], tcp: bool) -> Option<Vec<u8>> {
        let start = Instant::now();
        self.stats.total.fetch_add(1, Ordering::Relaxed);

        let mut name_buf = [0u8; 256];
        let (meta, name) = match parse_query_into(pkt, &mut name_buf) {
            Ok(pair) => pair,
            Err(ParseStatus::Drop) => return None,
            Err(ParseStatus::FormErr) => return Some(reply_formerr(pkt)),
            Err(ParseStatus::Ok) => unreachable!(),
        };

        if ((meta.flags >> 11) & 0xF) != 0 {
            return Some(reply_rcode(pkt, &meta, RC_NOTIMP));
        }

        let cfg = self.cfg.read().unwrap().clone();
        let mut outcome = QueryOutcome::Failed;
        let mut reply: Option<Vec<u8>> = None;

        if meta.qclass == 1 && !name.is_empty() {
            if self.force_sinkhole.load(Ordering::Relaxed) && !self.is_exempt(name) {
                self.stats.blocked.fetch_add(1, Ordering::Relaxed);
                outcome = QueryOutcome::Blocked {
                    builtin_doh: false,
                    redirected: false,
                };
                reply = Some(reply_sinkhole(pkt, &meta, 30));
            } else if cfg.block_doh && name == "use-application-dns.net" {
                self.stats.blocked.fetch_add(1, Ordering::Relaxed);
                outcome = QueryOutcome::Blocked {
                    builtin_doh: true,
                    redirected: false,
                };
                reply = Some(reply_rcode(pkt, &meta, RC_NXDOMAIN));
            } else {
                let rs = self.rules();
                let mut v = rs.check(name);
                if v.blocked && !v.builtin && self.is_exempt(name) {
                    v.blocked = false;
                }
                if v.blocked {
                    self.stats.blocked.fetch_add(1, Ordering::Relaxed);
                    if cfg.log_blocked {
                        if cfg.hide_rules {
                            eprintln!("[INFO] BLOCKED {} type={}", name, meta.qtype);
                        } else {
                            eprintln!("[INFO] BLOCKED {} type={} ({})", name, meta.qtype, v.reason);
                        }
                    }
                    if let Some(ref notifier) = self.notifier {
                        if cfg.popup
                            && !v.builtin
                            && (meta.qtype == T_A || meta.qtype == T_AAAA || meta.qtype == T_HTTPS)
                        {
                            notifier.notify_blocked(name);
                        }
                    }
                    let redir_v4 = self
                        .redirect_state
                        .as_ref()
                        .map(|r| r.v4.load(Ordering::Relaxed))
                        .unwrap_or(false);
                    let redir_v6 = self
                        .redirect_state
                        .as_ref()
                        .map(|r| r.v6.load(Ordering::Relaxed))
                        .unwrap_or(false);

                    if !v.builtin && redir_v4 {
                        if meta.qtype == T_A || meta.qtype == T_AAAA {
                            self.stats.redirected.fetch_add(1, Ordering::Relaxed);
                        }
                        outcome = QueryOutcome::Blocked {
                            builtin_doh: false,
                            redirected: true,
                        };
                        let lo4 = [127u8, 0, 0, 1];
                        let lo6 = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
                        reply = Some(reply_addrs(
                            pkt,
                            &meta,
                            60,
                            Some(&lo4),
                            if redir_v6 { Some(&lo6) } else { None },
                        ));
                    } else {
                        outcome = QueryOutcome::Blocked {
                            builtin_doh: v.builtin,
                            redirected: false,
                        };
                        reply = Some(reply_sinkhole(pkt, &meta, 60));
                    }
                } else if let Some(target) = safesearch_target(name, cfg.safesearch) {
                    self.stats.safesearch.fetch_add(1, Ordering::Relaxed);
                    outcome = QueryOutcome::SafeSearch;
                    reply = Some(self.safesearch_reply(pkt, &meta, target).await);
                }
            }
        }

        if reply.is_none() {
            if cfg.log_queries {
                eprintln!("[INFO] query {} type={}", name, meta.qtype);
            }
            let (resp_opt, from_cache) = self.forward_cached(pkt, &meta, tcp).await;
            outcome = if resp_opt.is_some() {
                if from_cache {
                    QueryOutcome::CacheHit
                } else {
                    QueryOutcome::Forwarded
                }
            } else {
                QueryOutcome::Failed
            };
            reply = resp_opt;
        }

        let latency_us = start.elapsed().as_micros() as u64;
        self.analytics
            .record_query(name, meta.qtype, outcome, latency_us);

        let mut final_reply = reply.unwrap_or_else(|| reply_rcode(pkt, &meta, RC_SERVFAIL));
        if !tcp {
            let max_udp = if meta.edns.present {
                usize::from(meta.edns.udp_size)
            } else {
                512
            };
            if final_reply.len() > max_udp {
                final_reply = reply_truncated(&final_reply, meta.qend);
            }
        }
        Some(final_reply)
    }
}

pub async fn start_dns_server(engine: Arc<DnsEngine>, listen: SocketAddr) -> Result<(), String> {
    let udp = Arc::new(
        UdpSocket::bind(listen)
            .await
            .map_err(|e| format!("cannot bind UDP {}: {}", listen, e))?,
    );
    let tcp = TcpListener::bind(listen)
        .await
        .map_err(|e| format!("cannot bind TCP {}: {}", listen, e))?;

    spawn_udp_listener(engine.clone(), udp);
    spawn_tcp_listener(engine.clone(), tcp);

    // Best-effort IPv6 loopback listener on the same port when IPv4 loopback is configured
    if listen.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) {
        let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), listen.port());
        if let Ok(udp6) = UdpSocket::bind(v6_addr).await {
            spawn_udp_listener(engine.clone(), Arc::new(udp6));
        }
        if let Ok(tcp6) = TcpListener::bind(v6_addr).await {
            spawn_tcp_listener(engine, tcp6);
        }
    }

    Ok(())
}

fn spawn_udp_listener(engine: Arc<DnsEngine>, sock: Arc<UdpSocket>) {
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, src)) => {
                    let pkt = buf[..n].to_vec();
                    let eng = engine.clone();
                    let s = sock.clone();
                    tokio::spawn(async move {
                        if let Some(reply) = eng.handle(&pkt, false).await {
                            let _ = s.send_to(&reply, src).await;
                        }
                    });
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    });
}

fn spawn_tcp_listener(engine: Arc<DnsEngine>, listener: TcpListener) {
    let active_conns = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            if active_conns.load(Ordering::Relaxed) >= 128 {
                continue;
            }
            active_conns.fetch_add(1, Ordering::Relaxed);
            let eng = engine.clone();
            let counter = active_conns.clone();
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                loop {
                    let read_res = tokio::time::timeout(
                        Duration::from_secs(5),
                        stream.read_exact(&mut len_buf),
                    )
                    .await;
                    if !matches!(read_res, Ok(Ok(_))) {
                        break;
                    }
                    let n = u16::from_be_bytes(len_buf) as usize;
                    if n < 12 {
                        break;
                    }
                    let mut pkt = vec![0u8; n];
                    if tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut pkt))
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .is_none()
                    {
                        break;
                    }
                    let Some(reply) = eng.handle(&pkt, true).await else {
                        break;
                    };
                    if reply.len() > 65535 {
                        break;
                    }
                    let rlen = (reply.len() as u16).to_be_bytes();
                    if stream.write_all(&rlen).await.is_err()
                        || stream.write_all(&reply).await.is_err()
                    {
                        break;
                    }
                }
                counter.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });
}
