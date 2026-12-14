use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use flate2::read::DeflateDecoder;
use std::io::Read;
use zeroize::Zeroize;

mod generated {
    include!(concat!(env!("OUT_DIR"), "/embedded_generated.rs"));
}

fn reconstruct_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    for i in 0..32 {
        key[i] = generated::KEY_SHARE_A[i]
            ^ generated::KEY_SHARE_B[i]
            ^ generated::KEY_MASK[i]
            ^ ((i as u8).wrapping_mul(29).wrapping_add(17));
    }
    key
}

fn decrypt_and_decompress(payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() > 12, "invalid embedded payload");
    let mut key = reconstruct_key();
    let cipher = Aes256Gcm::new_from_slice(&key).expect("AES-256 key");
    key.zeroize();

    let nonce = Nonce::from_slice(&payload[..12]);
    let compressed = cipher
        .decrypt(nonce, &payload[12..])
        .expect("embedded payload decrypt");

    let mut decoder = DeflateDecoder::new(&compressed[..]);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .expect("embedded payload inflate");
    out
}

pub fn default_keywords() -> String {
    let bytes = decrypt_and_decompress(generated::ENC_DEFAULT_KEYWORDS);
    String::from_utf8(bytes).expect("valid utf8 default keywords")
}

pub fn default_whitelist() -> String {
    let bytes = decrypt_and_decompress(generated::ENC_DEFAULT_WHITELIST);
    String::from_utf8(bytes).expect("valid utf8 default whitelist")
}

pub fn policy_hosts() -> Vec<String> {
    let bytes = decrypt_and_decompress(generated::ENC_POLICY_HOSTS);
    let text = String::from_utf8(bytes).expect("valid utf8 policy hosts");
    text.lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

pub fn reddit_nsfw_subreddits() -> Vec<String> {
    let bytes = decrypt_and_decompress(generated::ENC_REDDIT_SUBS);
    let text = String::from_utf8(bytes).expect("valid utf8 reddit subs");
    text.lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

pub fn extension_assets() -> Vec<(&'static str, Vec<u8>)> {
    generated::EXTENSION_ASSETS
        .iter()
        .map(|(name, enc)| (*name, decrypt_and_decompress(enc)))
        .collect()
}

pub const SYSTEMD_SERVICE: &str = r#"[Unit]
Description=Blocker - system-wide DNS & browser-shield filter (tamper resistant)
After=network-pre.target local-fs.target
Before=nss-lookup.target
Wants=nss-lookup.target
RefuseManualStop=yes
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=/usr/local/sbin/blocker-daemon daemon
Restart=always
RestartSec=1s
RestartPreventExitStatus=42
SuccessExitStatus=42
TimeoutStopSec=10s
User=root
RuntimeDirectory=blocker
RuntimeDirectoryMode=0711
RuntimeDirectoryPreserve=yes
StateDirectory=blocker
StateDirectoryMode=0711
OOMScoreAdjust=-900
LimitNOFILE=65536
NoNewPrivileges=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK

[Install]
WantedBy=multi-user.target
"#;

pub const SYSTEMD_GUARD_SERVICE: &str = r#"[Unit]
Description=Blocker watchdog (resurrects blocker.service if disabled, killed or frozen)
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/blocker-daemon guard
User=root
"#;

pub const SYSTEMD_GUARD_TIMER: &str = r#"[Unit]
Description=Run the blocker watchdog every 15 seconds

[Timer]
OnBootSec=20s
OnActiveSec=15s
OnUnitActiveSec=15s
AccuracySec=1s
Unit=blocker-guard.service

[Install]
WantedBy=timers.target
"#;
