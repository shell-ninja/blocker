//! Minimal, fast RFC 1035 / RFC 6891 DNS wire-format parser and reply builder.

pub const T_A: u16 = 1;
pub const T_CNAME: u16 = 5;
pub const T_AAAA: u16 = 28;
pub const T_OPT: u16 = 41;
pub const T_SVCB: u16 = 64;
pub const T_HTTPS: u16 = 65;

pub const RC_NOERROR: u8 = 0;
pub const RC_FORMERR: u8 = 1;
pub const RC_SERVFAIL: u8 = 2;
pub const RC_NXDOMAIN: u8 = 3;
pub const RC_NOTIMP: u8 = 4;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Edns {
    pub present: bool,
    pub do_bit: bool,
    pub udp_size: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub flags: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub qend: usize,
    pub edns: Edns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseStatus {
    Ok,
    Drop,
    FormErr,
}

#[derive(Debug, Clone, Copy)]
pub struct Rr {
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub ttl_off: usize,
    pub rdata_off: usize,
    pub rdlen: u16,
    pub section: u8, // 0 = answer, 1 = authority, 2 = additional
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addr {
    pub rtype: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
}

#[inline]
pub fn rd16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

#[inline]
pub fn rd32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
pub fn put16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

#[inline]
pub fn put32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

#[inline]
fn sanitize_label_byte(c: u8) -> u8 {
    match c {
        b'A'..=b'Z' => c + 32,
        b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => c,
        _ => b'_',
    }
}

fn skip_name(b: &[u8], pos: &mut usize) -> bool {
    for _ in 0..130 {
        if *pos >= b.len() {
            return false;
        }
        let l = b[*pos];
        if l == 0 {
            *pos += 1;
            return true;
        }
        if (l & 0xC0) == 0xC0 {
            if *pos + 2 > b.len() {
                return false;
            }
            *pos += 2;
            return true;
        }
        if (l & 0xC0) != 0 {
            return false;
        }
        *pos += 1 + usize::from(l);
        if *pos > b.len() {
            return false;
        }
    }
    false
}

pub fn walk_records(b: &[u8], out: &mut Vec<Rr>) -> bool {
    out.clear();
    if b.len() < 12 {
        return false;
    }
    let qd = rd16(&b[4..6]);
    let an = rd16(&b[6..8]);
    let ns = rd16(&b[8..10]);
    let ar = rd16(&b[10..12]);
    let mut pos = 12usize;
    for _ in 0..qd {
        if !skip_name(b, &mut pos) || pos + 4 > b.len() {
            return false;
        }
        pos += 4;
    }
    let an_n = usize::from(an);
    let ns_n = usize::from(ns);
    let total = an_n + ns_n + usize::from(ar);
    for i in 0..total {
        if !skip_name(b, &mut pos) || pos + 10 > b.len() {
            return false;
        }
        let rtype = rd16(&b[pos..pos + 2]);
        let class = rd16(&b[pos + 2..pos + 4]);
        let ttl_off = pos + 4;
        let ttl = rd32(&b[pos + 4..pos + 8]);
        let rdlen = rd16(&b[pos + 8..pos + 10]);
        let rdata_off = pos + 10;
        if rdata_off + usize::from(rdlen) > b.len() {
            return false;
        }
        let section = if i < an_n {
            0
        } else if i < an_n + ns_n {
            1
        } else {
            2
        };
        out.push(Rr {
            rtype,
            class,
            ttl,
            ttl_off,
            rdata_off,
            rdlen,
            section,
        });
        pos = rdata_off + usize::from(rdlen);
    }
    true
}

/// Zero-allocation question parser writing the sanitized lower-case hostname into `name_buf`.
/// Returns `(ParseStatus, name_len, QueryHeader)` without heap allocations on the fast path.
#[derive(Debug, Clone, Copy)]
pub struct QueryMeta {
    pub id: u16,
    pub flags: u16,
    pub qtype: u16,
    pub qclass: u16,
    pub qend: usize,
    pub edns: Edns,
}

pub fn parse_query_into<'a>(
    b: &[u8],
    name_buf: &'a mut [u8; 256],
) -> Result<(QueryMeta, &'a str), ParseStatus> {
    if b.len() < 12 {
        return Err(ParseStatus::Drop);
    }
    let id = rd16(&b[0..2]);
    let flags = rd16(&b[2..4]);
    if (flags & 0x8000) != 0 {
        return Err(ParseStatus::Drop);
    }
    if rd16(&b[4..6]) != 1 {
        return Err(ParseStatus::FormErr);
    }

    let mut pos = 12usize;
    let mut total_wire = 0usize;
    let mut name_len = 0usize;

    loop {
        if pos >= b.len() {
            return Err(ParseStatus::FormErr);
        }
        let len = b[pos];
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || len > 63 || pos + usize::from(len) > b.len() {
            return Err(ParseStatus::FormErr);
        }
        total_wire += usize::from(len) + 1;
        if total_wire > 255 {
            return Err(ParseStatus::FormErr);
        }
        if name_len > 0 {
            if name_len >= name_buf.len() {
                return Err(ParseStatus::FormErr);
            }
            name_buf[name_len] = b'.';
            name_len += 1;
        }
        for &ch in &b[pos..pos + usize::from(len)] {
            if name_len >= name_buf.len() {
                return Err(ParseStatus::FormErr);
            }
            name_buf[name_len] = sanitize_label_byte(ch);
            name_len += 1;
        }
        pos += usize::from(len);
    }

    if pos + 4 > b.len() {
        return Err(ParseStatus::FormErr);
    }
    let qtype = rd16(&b[pos..pos + 2]);
    let qclass = rd16(&b[pos + 2..pos + 4]);
    let qend = pos + 4;

    let mut edns = Edns::default();
    if qend < b.len() {
        let mut rrs = Vec::with_capacity(4);
        if walk_records(b, &mut rrs) {
            for r in rrs {
                if r.rtype == T_OPT && r.section == 2 {
                    edns.present = true;
                    edns.udp_size = r.class.max(512);
                    edns.do_bit = (r.ttl & 0x8000) != 0;
                }
            }
        }
    }

    let name = std::str::from_utf8(&name_buf[..name_len]).map_err(|_| ParseStatus::FormErr)?;
    Ok((
        QueryMeta {
            id,
            flags,
            qtype,
            qclass,
            qend,
            edns,
        },
        name,
    ))
}

pub fn parse_query(b: &[u8]) -> Result<Query, ParseStatus> {
    let mut buf = [0u8; 256];
    let (meta, name) = parse_query_into(b, &mut buf)?;
    Ok(Query {
        id: meta.id,
        flags: meta.flags,
        name: name.to_string(),
        qtype: meta.qtype,
        qclass: meta.qclass,
        qend: meta.qend,
        edns: meta.edns,
    })
}

pub fn extract_addrs(b: &[u8], want_type: u16) -> Vec<Addr> {
    let mut out = Vec::new();
    let mut rrs = Vec::new();
    if !walk_records(b, &mut rrs) {
        return out;
    }
    let need = if want_type == T_A { 4usize } else { 16usize };
    for r in rrs {
        if r.section == 0
            && r.rtype == want_type
            && r.class == 1
            && usize::from(r.rdlen) == need
            && out.len() < 16
        {
            out.push(Addr {
                rtype: want_type,
                ttl: r.ttl,
                data: b[r.rdata_off..r.rdata_off + usize::from(r.rdlen)].to_vec(),
            });
        }
    }
    out
}

fn reply_head(pkt: &[u8], q: &QueryMeta, rcode: u8, ancount: u16) -> Vec<u8> {
    let mut r = Vec::with_capacity(q.qend + 64);
    put16(&mut r, q.id);
    let fl = 0x8000 | (q.flags & 0x7800) | (q.flags & 0x0100) | 0x0080 | (q.flags & 0x0010) | u16::from(rcode);
    put16(&mut r, fl);
    put16(&mut r, 1);
    put16(&mut r, ancount);
    put16(&mut r, 0);
    put16(&mut r, 0);
    r.extend_from_slice(&pkt[12..q.qend]);
    r
}

pub fn reply_sinkhole(pkt: &[u8], q: &QueryMeta, ttl: u32) -> Vec<u8> {
    let is_a = q.qtype == T_A;
    let is_aaaa = q.qtype == T_AAAA;
    let mut r = reply_head(pkt, q, RC_NOERROR, if is_a || is_aaaa { 1 } else { 0 });
    if is_a || is_aaaa {
        put16(&mut r, 0xC00C);
        put16(&mut r, q.qtype);
        put16(&mut r, 1);
        put32(&mut r, ttl);
        let len = if is_a { 4usize } else { 16usize };
        put16(&mut r, len as u16);
        r.resize(r.len() + len, 0);
    }
    r
}

pub fn reply_addrs(
    pkt: &[u8],
    q: &QueryMeta,
    ttl: u32,
    v4: Option<&[u8; 4]>,
    v6: Option<&[u8; 16]>,
) -> Vec<u8> {
    let addr: Option<&[u8]> = if q.qtype == T_A {
        v4.map(|x| x.as_slice())
    } else if q.qtype == T_AAAA {
        v6.map(|x| x.as_slice())
    } else {
        None
    };
    let mut r = reply_head(pkt, q, RC_NOERROR, if addr.is_some() { 1 } else { 0 });
    if let Some(bytes) = addr {
        put16(&mut r, 0xC00C);
        put16(&mut r, q.qtype);
        put16(&mut r, 1);
        put32(&mut r, ttl);
        put16(&mut r, bytes.len() as u16);
        r.extend_from_slice(bytes);
    }
    r
}

pub fn reply_rcode(pkt: &[u8], q: &QueryMeta, rcode: u8) -> Vec<u8> {
    reply_head(pkt, q, rcode, 0)
}

pub fn reply_formerr(pkt: &[u8]) -> Vec<u8> {
    if pkt.len() < 2 {
        return Vec::new();
    }
    let mut r = Vec::with_capacity(12);
    r.extend_from_slice(&pkt[0..2]);
    put16(&mut r, 0x8000 | 0x0080 | u16::from(RC_FORMERR));
    put16(&mut r, 0);
    put16(&mut r, 0);
    put16(&mut r, 0);
    put16(&mut r, 0);
    r
}

pub fn encode_name(name: &str, out: &mut Vec<u8>) -> bool {
    if name.len() > 253 {
        return false;
    }
    if name.is_empty() {
        out.push(0);
        return true;
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    true
}

pub fn make_query(name: &str, qtype: u16, id: u16) -> Option<Vec<u8>> {
    let mut r = Vec::with_capacity(name.len() + 18);
    put16(&mut r, id);
    put16(&mut r, 0x0100); // RD
    put16(&mut r, 1);
    put16(&mut r, 0);
    put16(&mut r, 0);
    put16(&mut r, 0);
    if !encode_name(name, &mut r) {
        return None;
    }
    put16(&mut r, qtype);
    put16(&mut r, 1);
    Some(r)
}

pub fn reply_cname(
    pkt: &[u8],
    q: &QueryMeta,
    target: &str,
    ttl: u32,
    addrs: &[Addr],
) -> Vec<u8> {
    let mut enc = Vec::new();
    if !encode_name(target, &mut enc) {
        return reply_rcode(pkt, q, RC_SERVFAIL);
    }
    let mut r = reply_head(pkt, q, RC_NOERROR, (1 + addrs.len()) as u16);
    put16(&mut r, 0xC00C);
    put16(&mut r, T_CNAME);
    put16(&mut r, 1);
    put32(&mut r, ttl);
    put16(&mut r, enc.len() as u16);
    let target_off = r.len();
    r.extend_from_slice(&enc);
    for a in addrs {
        if target_off > 0x3FFF {
            return reply_rcode(pkt, q, RC_SERVFAIL);
        }
        put16(&mut r, 0xC000 | (target_off as u16));
        put16(&mut r, a.rtype);
        put16(&mut r, 1);
        put32(&mut r, a.ttl);
        put16(&mut r, a.data.len() as u16);
        r.extend_from_slice(&a.data);
    }
    r
}

pub fn reply_truncated(full: &[u8], qend: usize) -> Vec<u8> {
    if full.len() < 12 {
        return full.to_vec();
    }
    let end = if qend > full.len() || qend < 12 { 12 } else { qend };
    let mut r = full[..end].to_vec();
    r[2] |= 0x02; // TC
    if end == 12 {
        r[4] = 0;
        r[5] = 0;
    }
    for b in &mut r[6..12] {
        *b = 0;
    }
    r
}

pub fn response_matches(qpkt: &[u8], q: &QueryMeta, resp: &[u8]) -> bool {
    if resp.len() < 12 || rd16(&resp[0..2]) != q.id || (resp[2] & 0x80) == 0 || rd16(&resp[4..6]) != 1 {
        return false;
    }
    let ql = q.qend - 12;
    if resp.len() < 12 + ql {
        return false;
    }
    for i in 0..ql {
        let a = qpkt[12 + i].to_ascii_lowercase();
        let b = resp[12 + i].to_ascii_lowercase();
        if a != b {
            return false;
        }
    }
    true
}

#[inline]
pub fn rcode_of(r: &[u8]) -> u8 {
    if r.len() >= 4 {
        r[3] & 0x0F
    } else {
        RC_SERVFAIL
    }
}

#[inline]
pub fn is_truncated(r: &[u8]) -> bool {
    r.len() >= 4 && (r[2] & 0x02) != 0
}

pub fn min_ttl(msg: &[u8]) -> Option<u32> {
    let mut rrs = Vec::new();
    if !walk_records(msg, &mut rrs) {
        return None;
    }
    let mut best: Option<u32> = None;
    for r in rrs {
        if r.rtype == T_OPT {
            continue;
        }
        best = Some(match best {
            Some(cur) => cur.min(r.ttl),
            None => r.ttl,
        });
    }
    best
}

pub fn patch_ttls(msg: &mut [u8], elapsed: u32) {
    if elapsed == 0 {
        return;
    }
    let mut rrs = Vec::new();
    if !walk_records(msg, &mut rrs) {
        return;
    }
    for r in rrs {
        if r.rtype == T_OPT {
            continue;
        }
        let t = if r.ttl > elapsed { r.ttl - elapsed } else { 1 }.max(1);
        let bytes = t.to_be_bytes();
        msg[r.ttl_off..r.ttl_off + 4].copy_from_slice(&bytes);
    }
}
