//! **MemNet Subway DNS exit** — RFC 1035 `A` wire helpers, the compact `SVC_GATEWAY_RESP`
//! passenger, and the two bounded 16-slot pending tables that make a guest VM DNS lookup ride
//! `0x8B08` Subway Cars end to end (`#![no_std]`, `#![forbid(unsafe_code)]`, zero floats,
//! zero heap allocation in this module).
//!
//! # Round trip
//!
//! 1. Requester: [`extract_vm_dns_query`] recognises a guest `A` query, [`RequesterDnsTable`]
//!    assigns a Subway txid and [`encode_gateway_dns_req`] builds the `SVC_GATEWAY_REQ` payload.
//! 2. Gateway exit: [`GatewayDnsTable::admit`] parks the request, [`build_upstream_dns_query`]
//!    emits the real RFC 1035 query for the WAN resolver, and
//!    [`parse_upstream_dns_a_answer`] reads the reply.
//! 3. Gateway exit: [`encode_gateway_dns_resp`] builds the 12-byte `SVC_GATEWAY_RESP` payload.
//! 4. Requester: [`RequesterDnsTable::complete`] matches it and
//!    [`synthesize_vm_dns_reply_frame`] builds the Ethernet/IPv4/UDP/DNS frame for the guest.
//!
//! # Honest limits
//!
//! - Only standard `A`/`IN` queries with a single question are handled. Everything else
//!   (`AAAA`, `HTTPS`, `PTR`, TCP DNS, DoT, DoH) is left to the caller's legacy path.
//! - The reply carries the first `A` record only; CNAME chains are flattened to that address.
//! - The answer is as trustworthy as the gateway's upstream resolver. There is no DNSSEC here.

/// Longest dotted ASCII QNAME carried in a `SVC_GATEWAY_REQ` passenger.
pub const MAX_GATEWAY_QNAME: usize = 88;
/// Exact byte length of a compact `SVC_GATEWAY_RESP` DNS passenger payload.
pub const GATEWAY_DNS_RESP_BYTES: usize = 12;
/// Slots in each pending table (C64 discipline: fixed, no heap).
pub const DNS_PENDING_SLOTS: usize = 16;
/// A pending lookup older than this is answered `SERVFAIL` (gateway) or dropped (requester).
pub const DNS_PENDING_TIMEOUT_MS: u64 = 5_000;

/// First local UDP source port a gateway exit uses for upstream queries.
pub const GATEWAY_DNS_PORT_BASE: u16 = 38_000;
/// Number of source ports in the gateway-exit range (`38000..=39023`). Each lookup draws one,
/// so an off-path spoofer must guess the port as well as the 16-bit transaction id.
pub const GATEWAY_DNS_PORT_COUNT: u16 = 1024;

pub const DNS_RCODE_NOERROR: u8 = 0;
pub const DNS_RCODE_FORMERR: u8 = 1;
pub const DNS_RCODE_SERVFAIL: u8 = 2;
pub const DNS_RCODE_NXDOMAIN: u8 = 3;
pub const DNS_RCODE_NOTIMP: u8 = 4;

const DNS_TYPE_A: u16 = 1;
const DNS_CLASS_IN: u16 = 1;
const DNS_HEADER_BYTES: usize = 12;
const ETH_HEADER_BYTES: usize = 14;
const IPV4_MIN_HEADER_BYTES: usize = 20;
const UDP_HEADER_BYTES: usize = 8;
/// Upper bound on resource records walked in one upstream reply.
const MAX_ANSWER_RECORDS: usize = 32;
/// Upper bound on labels walked while skipping one encoded name.
const MAX_NAME_LABELS: usize = 128;

/// Bit 7 of `SVC_GATEWAY_RESP` byte `[2]` (`rcode` field): upstream reply had RFC 1035 `TC=1`
/// (truncated). Per RFC 2181 §9, truncated answers MUST NOT be cached or returned as complete;
/// the guest stub resolver receives `TC=1, ANCOUNT=0` so it retries cleanly over TCP.
pub const GATEWAY_RESP_FLAG_TC: u8 = 0x80;
/// Mask for the 4-bit DNS RCODE inside `GatewayDnsResp::rcode`.
pub const GATEWAY_RESP_RCODE_MASK: u8 = 0x0F;

/// Decoded compact `SVC_GATEWAY_RESP` DNS passenger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GatewayDnsResp {
    pub txid: u16,
    /// Low 4 bits carry the RFC 1035 RCODE; bit 7 ([`GATEWAY_RESP_FLAG_TC`]) carries `TC=1`.
    pub rcode: u8,
    pub ipv4: Option<[u8; 4]>,
    pub ttl_secs: u32,
}

/// Encode a 12-byte `SVC_GATEWAY_RESP` payload:
/// `[txid:2 BE, rcode_flags:1 (bit 7 = TC, low 4 bits = RCODE), addr_len:1 (0 or 4), ipv4:4, ttl:4 BE]`.
///
/// Per RFC 2181 §9, whenever `GATEWAY_RESP_FLAG_TC` is set, any partial IPv4 answer is suppressed
/// (`addr_len = 0, ttl = 0`) so no downstream station can mistake a truncated reply for complete.
pub fn encode_gateway_dns_resp(
    txid: u16,
    rcode: u8,
    ipv4: Option<[u8; 4]>,
    ttl_secs: u32,
    out: &mut [u8],
) -> Option<usize> {
    let dst = out.get_mut(..GATEWAY_DNS_RESP_BYTES)?;
    let truncated = (rcode & GATEWAY_RESP_FLAG_TC) != 0;
    dst[0..2].copy_from_slice(&txid.to_be_bytes());
    dst[2] = (rcode & GATEWAY_RESP_RCODE_MASK) | if truncated { GATEWAY_RESP_FLAG_TC } else { 0 };
    let effective_ip = if truncated { None } else { ipv4 };
    match effective_ip {
        Some(ip) => {
            dst[3] = 4;
            dst[4..8].copy_from_slice(&ip);
        }
        None => {
            dst[3] = 0;
            dst[4..8].copy_from_slice(&[0; 4]);
        }
    }
    let effective_ttl = if truncated { 0 } else { ttl_secs };
    dst[8..12].copy_from_slice(&effective_ttl.to_be_bytes());
    Some(GATEWAY_DNS_RESP_BYTES)
}

/// Decode a compact `SVC_GATEWAY_RESP` payload (exactly 12 bytes; anything else is rejected).
#[must_use]
pub fn decode_gateway_dns_resp(data: &[u8]) -> Option<GatewayDnsResp> {
    if data.len() != GATEWAY_DNS_RESP_BYTES {
        return None;
    }
    let ipv4 = match data[3] {
        0 => None,
        4 => Some([data[4], data[5], data[6], data[7]]),
        _ => return None,
    };
    if (data[2] & !(GATEWAY_RESP_RCODE_MASK | GATEWAY_RESP_FLAG_TC)) != 0 {
        return None;
    }
    // Fail closed on a contradictory truncated payload that still claims an IPv4 answer.
    if (data[2] & GATEWAY_RESP_FLAG_TC) != 0 && ipv4.is_some() {
        return None;
    }
    Some(GatewayDnsResp {
        txid: u16::from_be_bytes([data[0], data[1]]),
        rcode: data[2],
        ipv4,
        ttl_secs: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
    })
}

/// Encode a `SVC_GATEWAY_REQ` DNS payload `[txid:2 BE, qtype:2 BE, ascii_qname]`
/// (same layout PR #36 put on the wire).
pub fn encode_gateway_dns_req(
    txid: u16,
    qtype: u16,
    domain: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let domain = normalized_domain(domain)?;
    if domain.len() > MAX_GATEWAY_QNAME {
        return None;
    }
    let total = 4 + domain.len();
    let dst = out.get_mut(..total)?;
    dst[0..2].copy_from_slice(&txid.to_be_bytes());
    dst[2..4].copy_from_slice(&qtype.to_be_bytes());
    dst[4..].copy_from_slice(domain);
    Some(total)
}

/// A hostname byte we are willing to carry: letters, digits, `-` and `_`.
#[inline]
const fn is_hostname_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Strip one trailing dot and validate a dotted name (labels `1..=63` bytes, hostname bytes
/// only, whole name `1..=253` bytes).
fn normalized_domain(domain: &[u8]) -> Option<&[u8]> {
    let d = match domain.split_last() {
        Some((b'.', rest)) => rest,
        _ => domain,
    };
    if d.is_empty() || d.len() > 253 {
        return None;
    }
    let mut label_len = 0usize;
    for &b in d {
        if b == b'.' {
            if label_len == 0 {
                return None;
            }
            label_len = 0;
        } else {
            if !is_hostname_byte(b) {
                return None;
            }
            label_len += 1;
            if label_len > 63 {
                return None;
            }
        }
    }
    if label_len == 0 {
        return None;
    }
    Some(d)
}

/// `true` when `domain` is a dotted hostname this module will carry.
#[must_use]
pub fn is_valid_gateway_domain(domain: &[u8]) -> bool {
    matches!(normalized_domain(domain), Some(d) if d.len() <= MAX_GATEWAY_QNAME)
}

/// Write `domain` as RFC 1035 length-prefixed labels plus the root label. Returns bytes written.
fn write_qname_labels(domain: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut pos = 0usize;
    for label in domain.split(|&b| b == b'.') {
        let end = pos.checked_add(1 + label.len())?;
        let dst = out.get_mut(pos..end)?;
        dst[0] = label.len() as u8;
        dst[1..].copy_from_slice(label);
        pos = end;
    }
    *out.get_mut(pos)? = 0;
    Some(pos + 1)
}

/// Build a standard recursive RFC 1035 `A`/`IN` query for `domain` (dotted ASCII).
/// Returns the packet length.
pub fn build_upstream_dns_query(txid: u16, domain: &[u8], out: &mut [u8]) -> Option<usize> {
    let domain = normalized_domain(domain)?;
    let hdr = out.get_mut(..DNS_HEADER_BYTES)?;
    hdr[0..2].copy_from_slice(&txid.to_be_bytes());
    hdr[2] = 0x01; // RD
    hdr[3] = 0x00;
    hdr[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    hdr[6..12].copy_from_slice(&[0; 6]);
    let name_len = write_qname_labels(domain, &mut out[DNS_HEADER_BYTES..])?;
    let tail_at = DNS_HEADER_BYTES + name_len;
    let tail = out.get_mut(tail_at..tail_at + 4)?;
    tail[0..2].copy_from_slice(&DNS_TYPE_A.to_be_bytes());
    tail[2..4].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Some(tail_at + 4)
}

/// Skip one encoded name starting at `pos`. A compression pointer ends the name, so pointers are
/// never followed and cannot loop. Returns the offset just past the name.
fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..MAX_NAME_LABELS {
        let len = *pkt.get(pos)?;
        match len & 0xC0 {
            0xC0 => {
                pkt.get(pos + 1)?;
                return Some(pos + 2);
            }
            0x00 => {
                if len == 0 {
                    return Some(pos + 1);
                }
                pos = pos.checked_add(1 + len as usize)?;
            }
            _ => return None, // 0x40 / 0x80 label types are not valid here
        }
    }
    None
}

/// Parse an upstream RFC 1035 reply. Returns `(txid, rcode, first_a_record, ttl_secs)`.
///
/// `None` means the packet is not a well-formed response at all. A well-formed response with no
/// `A` record (NXDOMAIN, NODATA, truncated) returns `Some((txid, rcode, None, 0))`.
#[must_use]
pub fn parse_upstream_dns_a_answer(dns_payload: &[u8]) -> Option<(u16, u8, Option<[u8; 4]>, u32)> {
    if dns_payload.len() < DNS_HEADER_BYTES {
        return None;
    }
    let txid = u16::from_be_bytes([dns_payload[0], dns_payload[1]]);
    if dns_payload[2] & 0x80 == 0 {
        return None; // QR must say "response"
    }
    let truncated = (dns_payload[2] & 0x02) != 0;
    let rcode = (dns_payload[3] & 0x0F) | if truncated { GATEWAY_RESP_FLAG_TC } else { 0 };
    if truncated {
        // RFC 2181 §9: never extract or return a partial RR set from a truncated UDP reply.
        return Some((txid, rcode, None, 0));
    }
    let qdcount = u16::from_be_bytes([dns_payload[4], dns_payload[5]]) as usize;
    let ancount = u16::from_be_bytes([dns_payload[6], dns_payload[7]]) as usize;
    if qdcount > 4 {
        return None;
    }
    let mut pos = DNS_HEADER_BYTES;
    for _ in 0..qdcount {
        pos = skip_dns_name(dns_payload, pos)?.checked_add(4)?;
        if pos > dns_payload.len() {
            return None;
        }
    }
    for _ in 0..ancount.min(MAX_ANSWER_RECORDS) {
        let Some(after_name) = skip_dns_name(dns_payload, pos) else {
            break;
        };
        let Some(fixed) = dns_payload.get(after_name..after_name + 10) else {
            break;
        };
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let rclass = u16::from_be_bytes([fixed[2], fixed[3]]);
        let ttl = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
        let rdlen = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        let rdata_at = after_name + 10;
        let Some(rdata) = dns_payload.get(rdata_at..rdata_at + rdlen) else {
            break;
        };
        if rtype == DNS_TYPE_A && rclass == DNS_CLASS_IN && rdlen == 4 {
            return Some((txid, rcode, Some([rdata[0], rdata[1], rdata[2], rdata[3]]), ttl));
        }
        pos = rdata_at + rdlen;
    }
    Some((txid, rcode, None, 0))
}

/// Everything needed to answer an intercepted guest VM `A` query without touching the LAN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmDnsIntercept {
    pub guest_mac: [u8; 6],
    pub router_mac: [u8; 6],
    pub guest_ip: [u8; 4],
    pub dns_dst_ip: [u8; 4],
    pub guest_udp_port: u16,
    pub txid: u16,
    /// Recursion-desired bit of the query, echoed in the reply.
    pub recursion_desired: bool,
    /// Dotted ASCII QNAME, case preserved exactly as the guest sent it.
    pub qname_buf: [u8; MAX_GATEWAY_QNAME],
    pub qname_len: usize,
}

impl VmDnsIntercept {
    /// Dotted ASCII QNAME bytes.
    #[inline]
    #[must_use]
    pub fn qname(&self) -> &[u8] {
        &self.qname_buf[..self.qname_len.min(MAX_GATEWAY_QNAME)]
    }

    /// Dotted QNAME as `&str` (always valid: only hostname bytes and dots are admitted).
    #[inline]
    #[must_use]
    pub fn qname_str(&self) -> &str {
        core::str::from_utf8(self.qname()).unwrap_or("")
    }
}

/// Inspect a guest Ethernet II frame. Returns `Some` only for an unfragmented IPv4 UDP datagram
/// to port 53 holding one standard `A`/`IN` question (`QR==0`, opcode 0, `QDCOUNT==1`,
/// no answer or authority records). Every length is bounds-checked against the frame.
#[must_use]
pub fn extract_vm_dns_query(eth_frame: &[u8]) -> Option<VmDnsIntercept> {
    if eth_frame.len() < ETH_HEADER_BYTES {
        return None;
    }
    if u16::from_be_bytes([eth_frame[12], eth_frame[13]]) != 0x0800 {
        return None;
    }
    let router_mac =
        [eth_frame[0], eth_frame[1], eth_frame[2], eth_frame[3], eth_frame[4], eth_frame[5]];
    let guest_mac =
        [eth_frame[6], eth_frame[7], eth_frame[8], eth_frame[9], eth_frame[10], eth_frame[11]];
    extract_vm_dns_query_ipv4(&eth_frame[ETH_HEADER_BYTES..], guest_mac, router_mac)
}

/// Same as [`extract_vm_dns_query`] for a bare IPv4 packet (the form the AyeVM vswitch queues
/// toward the WAN). The MACs are only carried through to the synthesized reply.
#[must_use]
pub fn extract_vm_dns_query_ipv4(
    ipv4_pkt: &[u8],
    guest_mac: [u8; 6],
    router_mac: [u8; 6],
) -> Option<VmDnsIntercept> {
    if ipv4_pkt.len() < IPV4_MIN_HEADER_BYTES || (ipv4_pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ipv4_pkt[0] & 0x0F) as usize) * 4;
    let total_len = u16::from_be_bytes([ipv4_pkt[2], ipv4_pkt[3]]) as usize;
    if ihl < IPV4_MIN_HEADER_BYTES
        || total_len < ihl + UDP_HEADER_BYTES
        || total_len > ipv4_pkt.len()
    {
        return None;
    }
    // Reject fragments: More-Fragments set or a non-zero fragment offset.
    if u16::from_be_bytes([ipv4_pkt[6], ipv4_pkt[7]]) & 0x3FFF != 0 {
        return None;
    }
    if ipv4_pkt[9] != 17 {
        return None;
    }
    let guest_ip = [ipv4_pkt[12], ipv4_pkt[13], ipv4_pkt[14], ipv4_pkt[15]];
    let dns_dst_ip = [ipv4_pkt[16], ipv4_pkt[17], ipv4_pkt[18], ipv4_pkt[19]];

    let udp = &ipv4_pkt[ihl..total_len];
    let guest_udp_port = u16::from_be_bytes([udp[0], udp[1]]);
    if u16::from_be_bytes([udp[2], udp[3]]) != 53 || guest_udp_port == 0 {
        return None;
    }
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < UDP_HEADER_BYTES + DNS_HEADER_BYTES || udp_len > udp.len() {
        return None;
    }
    let dns = &udp[UDP_HEADER_BYTES..udp_len];

    let txid = u16::from_be_bytes([dns[0], dns[1]]);
    // QR == 0 (query) and OPCODE == 0 (standard query).
    if dns[2] & 0xF8 != 0 {
        return None;
    }
    let recursion_desired = dns[2] & 0x01 != 0;
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
    let ancount = u16::from_be_bytes([dns[6], dns[7]]);
    let nscount = u16::from_be_bytes([dns[8], dns[9]]);
    if qdcount != 1 || ancount != 0 || nscount != 0 {
        return None;
    }

    let mut qname_buf = [0u8; MAX_GATEWAY_QNAME];
    let mut qname_len = 0usize;
    let mut pos = DNS_HEADER_BYTES;
    loop {
        let label_len = *dns.get(pos)? as usize;
        pos += 1;
        if label_len == 0 {
            break;
        }
        // A query QNAME never legitimately uses compression pointers or extended label types.
        if label_len > 63 {
            return None;
        }
        let label = dns.get(pos..pos + label_len)?;
        if !label.iter().all(|&b| is_hostname_byte(b)) {
            return None;
        }
        if qname_len > 0 {
            *qname_buf.get_mut(qname_len)? = b'.';
            qname_len += 1;
        }
        qname_buf.get_mut(qname_len..qname_len + label_len)?.copy_from_slice(label);
        qname_len += label_len;
        pos += label_len;
    }
    if qname_len == 0 {
        return None;
    }
    let tail = dns.get(pos..pos + 4)?;
    if u16::from_be_bytes([tail[0], tail[1]]) != DNS_TYPE_A
        || u16::from_be_bytes([tail[2], tail[3]]) != DNS_CLASS_IN
    {
        return None;
    }

    Some(VmDnsIntercept {
        guest_mac,
        router_mac,
        guest_ip,
        dns_dst_ip,
        guest_udp_port,
        txid,
        recursion_desired,
        qname_buf,
        qname_len,
    })
}

/// RFC 1071 ones-complement sum of `data` folded into `acc` (odd trailing byte padded with zero).
fn ones_complement_add(mut acc: u32, data: &[u8]) -> u32 {
    let (chunks, remainder) = data.as_chunks::<2>();
    for pair in chunks {
        acc += u32::from(u16::from_be_bytes(*pair));
    }
    if let [last] = remainder {
        acc += u32::from(*last) << 8;
    }
    acc
}

/// Fold a 32-bit ones-complement accumulator and return the 16-bit checksum.
fn ones_complement_finish(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    !(acc as u16)
}

/// RFC 1071 Internet checksum of `data`.
#[must_use]
pub fn internet_checksum(data: &[u8]) -> u16 {
    ones_complement_finish(ones_complement_add(0, data))
}

/// Synthesize the complete Ethernet II + IPv4 + UDP + DNS `A` response frame for an intercepted
/// guest query. The IPv4 header checksum and the UDP checksum are both exact. The reply comes
/// "from" the resolver address the guest asked (`dns_dst_ip`). Returns the frame length.
///
/// An answer record is emitted only when `rcode == 0` and `ipv4` is `Some`; otherwise the reply
/// carries the question alone with the given `rcode`.
pub fn synthesize_vm_dns_reply_frame(
    req: &VmDnsIntercept,
    rcode: u8,
    ipv4: Option<[u8; 4]>,
    ttl: u32,
    out: &mut [u8],
) -> Option<usize> {
    let qname = normalized_domain(req.qname())?;
    let truncated = (rcode & GATEWAY_RESP_FLAG_TC) != 0;
    let raw_rcode = rcode & GATEWAY_RESP_RCODE_MASK;
    let answer = if !truncated && raw_rcode == DNS_RCODE_NOERROR { ipv4 } else { None };

    let ip_at = ETH_HEADER_BYTES;
    let udp_at = ip_at + IPV4_MIN_HEADER_BYTES;
    let dns_at = udp_at + UDP_HEADER_BYTES;

    // DNS message.
    let hdr = out.get_mut(dns_at..dns_at + DNS_HEADER_BYTES)?;
    hdr[0..2].copy_from_slice(&req.txid.to_be_bytes());
    hdr[2] = 0x80 | if truncated { 0x02 } else { 0x00 } | u8::from(req.recursion_desired); // QR (+ TC if truncated + RD echoed)
    hdr[3] = 0x80 | raw_rcode; // RA + RCODE
    hdr[4..6].copy_from_slice(&1u16.to_be_bytes());
    hdr[6..8].copy_from_slice(&u16::from(answer.is_some()).to_be_bytes());
    hdr[8..12].copy_from_slice(&[0; 4]);
    let mut pos = dns_at + DNS_HEADER_BYTES;
    pos += write_qname_labels(qname, out.get_mut(pos..)?)?;
    let qtail = out.get_mut(pos..pos + 4)?;
    qtail[0..2].copy_from_slice(&DNS_TYPE_A.to_be_bytes());
    qtail[2..4].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
    pos += 4;
    if let Some(addr) = answer {
        let rr = out.get_mut(pos..pos + 16)?;
        rr[0..2].copy_from_slice(&[0xC0, DNS_HEADER_BYTES as u8]); // pointer to the question name
        rr[2..4].copy_from_slice(&DNS_TYPE_A.to_be_bytes());
        rr[4..6].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
        rr[6..10].copy_from_slice(&ttl.to_be_bytes());
        rr[10..12].copy_from_slice(&4u16.to_be_bytes());
        rr[12..16].copy_from_slice(&addr);
        pos += 16;
    }
    let frame_len = pos;
    let udp_len = u16::try_from(frame_len - udp_at).ok()?;
    let ip_len = u16::try_from(frame_len - ip_at).ok()?;

    // Ethernet II.
    out[0..6].copy_from_slice(&req.guest_mac);
    out[6..12].copy_from_slice(&req.router_mac);
    out[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    // IPv4 (20 bytes, DF, TTL 64, UDP).
    {
        let ip = &mut out[ip_at..udp_at];
        ip[0] = 0x45;
        ip[1] = 0x00;
        ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
        ip[4..6].copy_from_slice(&req.txid.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[10..12].copy_from_slice(&[0, 0]);
        ip[12..16].copy_from_slice(&req.dns_dst_ip);
        ip[16..20].copy_from_slice(&req.guest_ip);
        let csum = internet_checksum(ip);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());
    }

    // UDP with exact checksum over the pseudo-header.
    {
        let udp = &mut out[udp_at..frame_len];
        udp[0..2].copy_from_slice(&53u16.to_be_bytes());
        udp[2..4].copy_from_slice(&req.guest_udp_port.to_be_bytes());
        udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
        udp[6..8].copy_from_slice(&[0, 0]);
    }
    let mut acc = ones_complement_add(0, &req.dns_dst_ip);
    acc = ones_complement_add(acc, &req.guest_ip);
    acc += 17;
    acc += u32::from(udp_len);
    acc = ones_complement_add(acc, &out[udp_at..frame_len]);
    let mut udp_csum = ones_complement_finish(acc);
    if udp_csum == 0 {
        udp_csum = 0xFFFF; // RFC 768: a computed zero is transmitted as all ones
    }
    out[udp_at + 6..udp_at + 8].copy_from_slice(&udp_csum.to_be_bytes());

    Some(frame_len)
}

// -------------------------------------------------------------------------------------------
// Gateway-exit side: 16-slot ring of lookups in flight toward the WAN resolver.
// -------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GwState {
    Free,
    /// Admitted, upstream query not yet handed to the WAN.
    Queued,
    /// Upstream query handed out, waiting for the reply.
    Sent,
    /// Upstream reply parsed, waiting to be boarded as `SVC_GATEWAY_RESP`.
    Done,
}

#[derive(Clone, Copy, Debug)]
struct GwSlot {
    state: GwState,
    via_slot: u8,
    orig_station: u8,
    orig_txid: u16,
    wan_txid: u16,
    wan_sport: u16,
    rx_ms: u64,
    sent_us: u64,
    qname: [u8; MAX_GATEWAY_QNAME],
    qname_len: u8,
    rcode: u8,
    ipv4: Option<[u8; 4]>,
    ttl_secs: u32,
}

impl GwSlot {
    const EMPTY: Self = Self {
        state: GwState::Free,
        via_slot: 0,
        orig_station: 0,
        orig_txid: 0,
        wan_txid: 0,
        wan_sport: 0,
        rx_ms: 0,
        sent_us: 0,
        qname: [0; MAX_GATEWAY_QNAME],
        qname_len: 0,
        rcode: 0,
        ipv4: None,
        ttl_secs: 0,
    };
}

/// A finished gateway lookup, ready to ride back as a `SVC_GATEWAY_RESP` passenger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GatewayDnsCompletion {
    /// 1-byte local slot the request arrived on (board the reply onto this hop).
    pub via_slot: u8,
    /// Station tag that sent the request car (address the reply to this tag).
    pub orig_station: u8,
    pub resp: GatewayDnsResp,
    /// `true` when no upstream reply arrived within [`DNS_PENDING_TIMEOUT_MS`].
    pub timed_out: bool,
}

/// Bounded gateway-exit pending table (`CAP_GATEWAY_EXIT` stations).
#[derive(Clone, Debug)]
pub struct GatewayDnsTable {
    slots: [GwSlot; DNS_PENDING_SLOTS],
    cursor: usize,
    txid_seed: u64,
    /// Lookups answered by the upstream resolver with an `A` record.
    pub resolved: u64,
    /// Lookups that ended without an address (NXDOMAIN, NODATA, timeout, overwritten).
    pub failed: u64,
    /// Subset of `failed`: no upstream reply within the timeout.
    pub timeouts: u64,
    /// Upstream queries handed to the WAN.
    pub upstream_queries: u64,
    /// Microseconds between handing out the last answered query and parsing its reply.
    pub last_upstream_rtt_us: u64,
}

impl Default for GatewayDnsTable {
    fn default() -> Self {
        Self::new()
    }
}

impl GatewayDnsTable {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [GwSlot::EMPTY; DNS_PENDING_SLOTS],
            cursor: 0,
            txid_seed: 0x8B08_D115_0000_0001,
            resolved: 0,
            failed: 0,
            timeouts: 0,
            upstream_queries: 0,
            last_upstream_rtt_us: 0,
        }
    }

    /// Number of lookups admitted but not yet completed.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.slots.iter().filter(|s| matches!(s.state, GwState::Queued | GwState::Sent)).count()
    }

    fn fresh_wan_txid(&mut self, entropy: u64) -> u16 {
        loop {
            self.txid_seed = crate::subway::splitmix64(self.txid_seed ^ entropy);
            let candidate = (self.txid_seed >> 24) as u16;
            let clash =
                self.slots.iter().any(|s| s.state != GwState::Free && s.wan_txid == candidate);
            if candidate != 0 && !clash {
                return candidate;
            }
        }
    }

    /// Park a decoded `SVC_GATEWAY_REQ`. Uses a free slot when there is one; otherwise the ring
    /// overwrites its oldest entry (counted as failed). `entropy` should be a timestamp or other
    /// value an off-path attacker cannot predict; it seeds the upstream transaction id.
    /// Returns `false` when `domain` is not a hostname this module carries.
    pub fn admit(
        &mut self,
        via_slot: u8,
        orig_station: u8,
        orig_txid: u16,
        domain: &[u8],
        now_ms: u64,
        entropy: u64,
    ) -> bool {
        let Some(domain) = normalized_domain(domain) else {
            return false;
        };
        if domain.len() > MAX_GATEWAY_QNAME {
            return false;
        }
        let idx = match self.slots.iter().position(|s| s.state == GwState::Free) {
            Some(free) => free,
            None => {
                let victim = self.cursor % DNS_PENDING_SLOTS;
                self.cursor = (victim + 1) % DNS_PENDING_SLOTS;
                if self.slots[victim].state != GwState::Done {
                    self.failed = self.failed.saturating_add(1);
                }
                victim
            }
        };
        let wan_txid = self.fresh_wan_txid(entropy);
        let wan_sport =
            GATEWAY_DNS_PORT_BASE + ((self.txid_seed >> 44) as u16) % GATEWAY_DNS_PORT_COUNT;
        let mut qname = [0u8; MAX_GATEWAY_QNAME];
        qname[..domain.len()].copy_from_slice(domain);
        self.slots[idx] = GwSlot {
            state: GwState::Queued,
            via_slot,
            orig_station,
            orig_txid,
            wan_txid,
            wan_sport,
            rx_ms: now_ms,
            sent_us: 0,
            qname,
            qname_len: domain.len() as u8,
            rcode: 0,
            ipv4: None,
            ttl_secs: 0,
        };
        true
    }

    /// Build the next not-yet-sent upstream RFC 1035 query into `out` and mark it sent.
    /// Returns `(packet_len, local_udp_source_port)`, or `None` when nothing is waiting.
    pub fn next_upstream_query(&mut self, now_us: u64, out: &mut [u8]) -> Option<(usize, u16)> {
        let slot = self.slots.iter_mut().find(|s| s.state == GwState::Queued)?;
        let len =
            build_upstream_dns_query(slot.wan_txid, &slot.qname[..slot.qname_len as usize], out)?;
        slot.state = GwState::Sent;
        slot.sent_us = now_us;
        self.upstream_queries = self.upstream_queries.saturating_add(1);
        Some((len, slot.wan_sport))
    }

    /// Feed one upstream DNS reply payload that arrived on local UDP port `local_port`.
    /// Returns `true` when both the port and the transaction id match a sent lookup.
    pub fn on_upstream_reply(&mut self, dns_payload: &[u8], local_port: u16, now_us: u64) -> bool {
        let Some((txid, rcode, ipv4, ttl)) = parse_upstream_dns_a_answer(dns_payload) else {
            return false;
        };
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.state == GwState::Sent && s.wan_txid == txid && s.wan_sport == local_port)
        else {
            return false;
        };
        slot.state = GwState::Done;
        slot.rcode = rcode;
        slot.ipv4 = if rcode == DNS_RCODE_NOERROR { ipv4 } else { None };
        slot.ttl_secs = ttl;
        self.last_upstream_rtt_us = now_us.saturating_sub(slot.sent_us);
        if slot.ipv4.is_some() {
            self.resolved = self.resolved.saturating_add(1);
        } else {
            self.failed = self.failed.saturating_add(1);
        }
        true
    }

    /// Pop one finished lookup: an answered one, or one that has waited past the timeout
    /// (returned as `SERVFAIL` so the requester is not left hanging). Call until `None`.
    pub fn take_completed(&mut self, now_ms: u64) -> Option<GatewayDnsCompletion> {
        for slot in &mut self.slots {
            let timed_out = match slot.state {
                GwState::Done => false,
                GwState::Queued | GwState::Sent
                    if now_ms.saturating_sub(slot.rx_ms) >= DNS_PENDING_TIMEOUT_MS =>
                {
                    true
                }
                _ => continue,
            };
            let completion = GatewayDnsCompletion {
                via_slot: slot.via_slot,
                orig_station: slot.orig_station,
                resp: GatewayDnsResp {
                    txid: slot.orig_txid,
                    rcode: if timed_out { DNS_RCODE_SERVFAIL } else { slot.rcode },
                    ipv4: if timed_out { None } else { slot.ipv4 },
                    ttl_secs: if timed_out { 0 } else { slot.ttl_secs },
                },
                timed_out,
            };
            *slot = GwSlot::EMPTY;
            if timed_out {
                self.failed = self.failed.saturating_add(1);
                self.timeouts = self.timeouts.saturating_add(1);
            }
            return Some(completion);
        }
        None
    }
}

// -------------------------------------------------------------------------------------------
// Requester side: 16-slot table of lookups waiting for a `SVC_GATEWAY_RESP`.
// -------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct ReqSlot {
    subway_txid: u16,
    hop_slot: u8,
    start_ms: u64,
    start_us: u64,
    qname: [u8; MAX_GATEWAY_QNAME],
    qname_len: u8,
    vm: Option<VmDnsIntercept>,
}

/// A matched requester lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequesterDnsCompletion {
    pub qname_buf: [u8; MAX_GATEWAY_QNAME],
    pub qname_len: usize,
    /// `Some` when the lookup was an intercepted guest VM query.
    pub vm: Option<VmDnsIntercept>,
    pub resp: GatewayDnsResp,
    /// Microseconds from registering the request to matching the response.
    pub rtt_us: u64,
}

impl RequesterDnsCompletion {
    #[inline]
    #[must_use]
    pub fn qname(&self) -> &[u8] {
        &self.qname_buf[..self.qname_len.min(MAX_GATEWAY_QNAME)]
    }
}

/// Bounded requester pending table (console `subway dns` lookups and intercepted VM queries).
#[derive(Clone, Debug)]
pub struct RequesterDnsTable {
    slots: [Option<ReqSlot>; DNS_PENDING_SLOTS],
    txid_seed: u64,
    /// Requests dropped unanswered (timed out, or evicted to make room).
    pub expired: u64,
}

impl Default for RequesterDnsTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RequesterDnsTable {
    #[must_use]
    pub const fn new() -> Self {
        Self { slots: [None; DNS_PENDING_SLOTS], txid_seed: 0x8B08_5245_5100_0001, expired: 0 }
    }

    /// Number of requests still waiting for a response.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Drop requests older than [`DNS_PENDING_TIMEOUT_MS`].
    pub fn expire(&mut self, now_ms: u64) {
        for slot in &mut self.slots {
            if matches!(slot, Some(s) if now_ms.saturating_sub(s.start_ms) >= DNS_PENDING_TIMEOUT_MS)
            {
                *slot = None;
                self.expired = self.expired.saturating_add(1);
            }
        }
    }

    /// Register a lookup bound for the gateway on `hop_slot` and return its Subway txid.
    /// When all 16 slots are busy the oldest request is evicted. Returns `None` when `domain`
    /// is not a hostname this module carries.
    pub fn register(
        &mut self,
        domain: &[u8],
        vm: Option<VmDnsIntercept>,
        hop_slot: u8,
        now_ms: u64,
        now_us: u64,
    ) -> Option<u16> {
        let domain = normalized_domain(domain)?;
        if domain.len() > MAX_GATEWAY_QNAME {
            return None;
        }
        self.expire(now_ms);
        let idx = match self.slots.iter().position(Option::is_none) {
            Some(free) => free,
            None => {
                let oldest = self
                    .slots
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, s)| s.map_or(u64::MAX, |s| s.start_us))
                    .map_or(0, |(i, _)| i);
                self.expired = self.expired.saturating_add(1);
                oldest
            }
        };
        let subway_txid = loop {
            self.txid_seed = crate::subway::splitmix64(self.txid_seed ^ now_us);
            let candidate = (self.txid_seed >> 20) as u16;
            let clash =
                self.slots.iter().any(|s| matches!(s, Some(s) if s.subway_txid == candidate));
            if candidate != 0 && !clash {
                break candidate;
            }
        };
        let mut qname = [0u8; MAX_GATEWAY_QNAME];
        qname[..domain.len()].copy_from_slice(domain);
        self.slots[idx] = Some(ReqSlot {
            subway_txid,
            hop_slot,
            start_ms: now_ms,
            start_us: now_us,
            qname,
            qname_len: domain.len() as u8,
            vm,
        });
        Some(subway_txid)
    }

    /// Forget a request that could not be boarded after all.
    pub fn cancel(&mut self, subway_txid: u16) {
        for slot in &mut self.slots {
            if matches!(slot, Some(s) if s.subway_txid == subway_txid) {
                *slot = None;
            }
        }
    }

    /// Match a decoded `SVC_GATEWAY_RESP` that arrived on `via_slot`. A response only matches the
    /// hop the request was sent to, so another neighbor cannot answer on the gateway's behalf.
    pub fn complete(
        &mut self,
        resp: &GatewayDnsResp,
        via_slot: u8,
        now_us: u64,
    ) -> Option<RequesterDnsCompletion> {
        let slot = self.slots.iter_mut().find(
            |s| matches!(s, Some(s) if s.subway_txid == resp.txid && s.hop_slot == via_slot),
        )?;
        let taken = slot.take()?;
        Some(RequesterDnsCompletion {
            qname_buf: taken.qname,
            qname_len: taken.qname_len as usize,
            vm: taken.vm,
            resp: *resp,
            rtt_us: now_us.saturating_sub(taken.start_us),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subway::{
        decode_gateway_dns_passenger, derive_cluster_link_key, dest_tag16, Passenger,
        SubwayStation, CAP_CARRIAGE_READY, CAP_ETH_L2, CAP_GATEWAY_EXIT, MAX_SUBWAY_TTL,
        SVC_GATEWAY_REQ, SVC_GATEWAY_RESP, SVC_PING,
    };
    use alloc::vec::Vec;

    const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x8B, 0x15, 0x02];
    const ROUTER_MAC: [u8; 6] = [0x02, 0x8B, 0x15, 0x00, 0x00, 0x01];
    const GUEST_IP: [u8; 4] = [10, 47, 110, 2];
    const RESOLVER_IP: [u8; 4] = [8, 8, 8, 8];
    const GOOGLE_IP: [u8; 4] = [142, 250, 80, 46];

    fn labels(domain: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for l in domain.split('.') {
            out.push(l.len() as u8);
            out.extend_from_slice(l.as_bytes());
        }
        out.push(0);
        out
    }

    /// Ethernet II + IPv4 + UDP + DNS query exactly as an unmodified guest emits it.
    fn guest_dns_frame(domain: &str, txid: u16, sport: u16, qtype: u16) -> Vec<u8> {
        let mut dns = Vec::new();
        dns.extend_from_slice(&txid.to_be_bytes());
        dns.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        dns.extend_from_slice(&labels(domain));
        dns.extend_from_slice(&qtype.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        let udp_len = (8 + dns.len()) as u16;
        let ip_len = 20 + udp_len;
        let mut f = Vec::new();
        f.extend_from_slice(&ROUTER_MAC);
        f.extend_from_slice(&GUEST_MAC);
        f.extend_from_slice(&[0x08, 0x00]);
        f.extend_from_slice(&[0x45, 0x00]);
        f.extend_from_slice(&ip_len.to_be_bytes());
        f.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x40, 17, 0x00, 0x00]);
        f.extend_from_slice(&GUEST_IP);
        f.extend_from_slice(&RESOLVER_IP);
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&53u16.to_be_bytes());
        f.extend_from_slice(&udp_len.to_be_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&dns);
        f
    }

    /// What a real recursive resolver sends back: question echoed, then a CNAME and an `A`
    /// record whose owner names are compression pointers.
    fn upstream_reply(query: &[u8], cname_first: bool, addr: [u8; 4], ttl: u32) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&query[0..2]);
        r.extend_from_slice(&[0x81, 0x80, 0, 1]);
        r.extend_from_slice(&(if cname_first { 2u16 } else { 1u16 }).to_be_bytes());
        r.extend_from_slice(&[0, 0, 0, 0]);
        r.extend_from_slice(&query[12..]);
        if cname_first {
            // CNAME rdata: "www" + pointer back to the question name.
            r.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6]);
            r.extend_from_slice(&[3, b'w', b'w', b'w', 0xC0, 0x0C]);
        }
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&[0, 4]);
        r.extend_from_slice(&addr);
        r
    }

    #[test]
    fn gateway_resp_is_exactly_twelve_bytes_and_roundtrips() {
        let mut buf = [0u8; 16];
        let n = encode_gateway_dns_resp(0xBEEF, 0, Some(GOOGLE_IP), 300, &mut buf).unwrap();
        assert_eq!(n, 12);
        assert_eq!(&buf[..n], &[0xBE, 0xEF, 0, 4, 142, 250, 80, 46, 0, 0, 0x01, 0x2C]);
        assert_eq!(
            decode_gateway_dns_resp(&buf[..n]),
            Some(GatewayDnsResp { txid: 0xBEEF, rcode: 0, ipv4: Some(GOOGLE_IP), ttl_secs: 300 })
        );

        let n = encode_gateway_dns_resp(7, DNS_RCODE_NXDOMAIN, None, 0, &mut buf).unwrap();
        let d = decode_gateway_dns_resp(&buf[..n]).unwrap();
        assert_eq!((d.rcode, d.ipv4), (DNS_RCODE_NXDOMAIN, None));

        // Fail closed: short output buffer, wrong length, bogus address length.
        assert_eq!(encode_gateway_dns_resp(1, 0, None, 0, &mut [0u8; 11]), None);
        assert_eq!(decode_gateway_dns_resp(&buf[..11]), None);
        assert_eq!(decode_gateway_dns_resp(&[0u8; 13]), None);
        let mut bad = [0u8; 12];
        bad[3] = 16;
        assert_eq!(decode_gateway_dns_resp(&bad), None);
    }

    #[test]
    fn extract_accepts_only_standard_unfragmented_a_queries() {
        let frame = guest_dns_frame("Google.com", 0x1337, 55_555, 1);
        let q = extract_vm_dns_query(&frame).expect("standard A query");
        assert_eq!(q.guest_mac, GUEST_MAC);
        assert_eq!(q.router_mac, ROUTER_MAC);
        assert_eq!(q.guest_ip, GUEST_IP);
        assert_eq!(q.dns_dst_ip, RESOLVER_IP);
        assert_eq!(q.guest_udp_port, 55_555);
        assert_eq!(q.txid, 0x1337);
        assert!(q.recursion_desired);
        assert_eq!(q.qname_str(), "Google.com", "guest 0x20 case must be preserved");

        // Trailing Ethernet padding past the IPv4 total length is ignored.
        let mut padded = frame.clone();
        padded.extend_from_slice(&[0u8; 6]);
        assert_eq!(extract_vm_dns_query(&padded), Some(q));

        // An EDNS0 OPT record in the additional section does not disqualify the query.
        let mut edns = frame.clone();
        edns[14 + 20 + 8 + 11] = 1; // ARCOUNT = 1
        edns.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
        let extra = 11u16;
        let ip_len = u16::from_be_bytes([edns[16], edns[17]]) + extra;
        edns[16..18].copy_from_slice(&ip_len.to_be_bytes());
        let udp_len = u16::from_be_bytes([edns[38], edns[39]]) + extra;
        edns[38..40].copy_from_slice(&udp_len.to_be_bytes());
        assert_eq!(extract_vm_dns_query(&edns).map(|q| q.txid), Some(0x1337));

        // AAAA is left to the legacy path.
        assert_eq!(extract_vm_dns_query(&guest_dns_frame("google.com", 1, 4000, 28)), None);

        let mutate = |at: usize, val: u8| {
            let mut f = frame.clone();
            f[at] = val;
            extract_vm_dns_query(&f)
        };
        assert_eq!(mutate(12, 0x86), None, "not IPv4 ethertype");
        assert_eq!(mutate(14 + 9, 6), None, "TCP");
        assert_eq!(mutate(14 + 6, 0x20), None, "More-Fragments set");
        assert_eq!(mutate(14 + 7, 0x08), None, "non-zero fragment offset");
        assert_eq!(mutate(14 + 20 + 3, 54), None, "not port 53");
        assert_eq!(mutate(14 + 28 + 2, 0x81), None, "QR set: this is a response");
        assert_eq!(mutate(14 + 28 + 2, 0x29), None, "non-zero opcode");
        assert_eq!(mutate(14 + 28 + 5, 2), None, "QDCOUNT != 1");
        assert_eq!(mutate(14 + 28 + 7, 1), None, "ANCOUNT != 0");
        assert_eq!(mutate(14 + 28 + 12, 0xC0), None, "compression pointer in QNAME");
        assert_eq!(mutate(14 + 28 + 12, 60), None, "label runs past the packet");
        assert_eq!(mutate(14 + 28 + 14, b'.'), None, "dot inside a label");
        assert_eq!(mutate(14 + 28 + 14, b'/'), None, "non-hostname byte");
        assert_eq!(mutate(14 + 3, 0xFF), None, "IPv4 total length past the frame");
        assert_eq!(mutate(14 + 20 + 5, 0xFF), None, "UDP length past the datagram");
        assert_eq!(mutate(14, 0x44), None, "IHL below 20 bytes");

        // Every truncation of a valid frame is rejected without panicking.
        for cut in 0..frame.len() {
            assert_eq!(extract_vm_dns_query(&frame[..cut]), None, "cut at {cut}");
        }

        // A name longer than the 88-byte carriage limit is refused.
        let long = "a23456789012345678901234567890.b23456789012345678901234567890.\
                    c23456789012345678901234567890.example";
        assert!(long.len() > MAX_GATEWAY_QNAME);
        assert_eq!(extract_vm_dns_query(&guest_dns_frame(long, 1, 4000, 1)), None);
    }

    #[test]
    fn upstream_query_is_valid_rfc1035_and_rejects_bad_names() {
        let mut buf = [0u8; 64];
        let n = build_upstream_dns_query(0xABCD, b"google.com.", &mut buf).unwrap();
        assert_eq!(
            &buf[..n],
            &[
                0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 6, b'g', b'o', b'o', b'g', b'l',
                b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1
            ]
        );
        for bad in [&b""[..], b".", b"a..b", b".a", b"a b.com", b"a/b.com", b"\xC0\x0C"] {
            assert_eq!(build_upstream_dns_query(1, bad, &mut buf), None, "{bad:?}");
        }
        let label64 = [b'a'; 64];
        assert_eq!(build_upstream_dns_query(1, &label64, &mut buf), None);
        assert_eq!(build_upstream_dns_query(1, b"google.com", &mut [0u8; 27]), None);
    }

    #[test]
    fn upstream_answer_parser_handles_compression_and_hostile_packets() {
        let mut q = [0u8; 64];
        let qn = build_upstream_dns_query(0x4242, b"google.com", &mut q).unwrap();
        let query = &q[..qn];

        let plain = upstream_reply(query, false, GOOGLE_IP, 300);
        assert_eq!(parse_upstream_dns_a_answer(&plain), Some((0x4242, 0, Some(GOOGLE_IP), 300)));
        // CNAME first, with a compressed name inside its rdata: the A record is still found.
        let chained = upstream_reply(query, true, GOOGLE_IP, 77);
        assert_eq!(parse_upstream_dns_a_answer(&chained), Some((0x4242, 0, Some(GOOGLE_IP), 77)));

        // A query (QR clear) is not an answer.
        assert_eq!(parse_upstream_dns_a_answer(query), None);

        // NXDOMAIN with no answers.
        let mut nx = Vec::new();
        nx.extend_from_slice(&[0x42, 0x42, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0]);
        nx.extend_from_slice(&query[12..]);
        assert_eq!(parse_upstream_dns_a_answer(&nx), Some((0x4242, DNS_RCODE_NXDOMAIN, None, 0)));

        // A self-referencing compression pointer as the owner name must not loop: pointers are
        // skipped, never followed, so the record is read normally.
        let mut selfptr = plain.clone();
        let owner_at = 12 + (qn - 12);
        selfptr[owner_at] = 0xC0;
        selfptr[owner_at + 1] = owner_at as u8;
        assert_eq!(parse_upstream_dns_a_answer(&selfptr), Some((0x4242, 0, Some(GOOGLE_IP), 300)));

        // ANCOUNT lies (claims 65535 records): the walk stops at the end of the packet.
        let mut lying = plain.clone();
        lying[6] = 0xFF;
        lying[7] = 0xFF;
        assert_eq!(parse_upstream_dns_a_answer(&lying), Some((0x4242, 0, Some(GOOGLE_IP), 300)));

        // RDLENGTH runs past the packet: no address, no panic.
        let mut overrun = plain.clone();
        let rdlen_at = overrun.len() - 6;
        overrun[rdlen_at] = 0x7F;
        assert_eq!(parse_upstream_dns_a_answer(&overrun), Some((0x4242, 0, None, 0)));

        // Reserved label type in the question name: malformed.
        let mut reserved = plain.clone();
        reserved[12] = 0x80;
        assert_eq!(parse_upstream_dns_a_answer(&reserved), None);

        // Every truncation is handled without panicking and never invents an address.
        for cut in 0..plain.len() {
            if let Some((_, _, addr, _)) = parse_upstream_dns_a_answer(&plain[..cut]) {
                assert_eq!(addr, None, "cut at {cut}");
            }
        }
        // Arbitrary bytes never panic.
        let mut junk = [0u8; 96];
        let mut x = 0x8B08u64;
        for round in 0..2000 {
            for b in &mut junk {
                x = crate::subway::splitmix64(x);
                *b = x as u8;
            }
            junk[2] |= 0x80;
            let _ = parse_upstream_dns_a_answer(&junk[..(round % 97)]);
            let _ = extract_vm_dns_query(&junk[..(round % 97)]);
        }
    }

    /// Verify an IPv4 header checksum and a UDP checksum the way a receiving stack does.
    fn assert_frame_checksums_valid(frame: &[u8]) {
        let ip = &frame[14..34];
        assert_eq!(internet_checksum(ip), 0, "IPv4 header checksum must verify");
        let ip_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        assert_eq!(14 + ip_len, frame.len());
        let udp = &frame[34..];
        let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        assert_eq!(udp_len, udp.len());
        assert_ne!(&udp[6..8], &[0, 0], "UDP checksum must be present");
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&ip[12..20]);
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
        pseudo.extend_from_slice(udp);
        assert_eq!(internet_checksum(&pseudo), 0, "UDP checksum must verify");
    }

    #[test]
    fn synthesized_reply_frame_has_exact_checksums_and_valid_a_record() {
        let q = extract_vm_dns_query(&guest_dns_frame("google.com", 0x1337, 55_555, 1)).unwrap();
        let mut out = [0u8; 256];
        let n = synthesize_vm_dns_reply_frame(&q, 0, Some(GOOGLE_IP), 300, &mut out).unwrap();
        let frame = &out[..n];
        assert_eq!(n, 14 + 20 + 8 + 12 + 12 + 4 + 16);
        assert_eq!(&frame[0..6], &GUEST_MAC);
        assert_eq!(&frame[6..12], &ROUTER_MAC);
        assert_eq!(&frame[12..14], &[0x08, 0x00]);
        assert_eq!(&frame[26..30], &RESOLVER_IP, "reply comes from the resolver the guest asked");
        assert_eq!(&frame[30..34], &GUEST_IP);
        assert_eq!(&frame[34..36], &53u16.to_be_bytes());
        assert_eq!(&frame[36..38], &55_555u16.to_be_bytes());
        assert_frame_checksums_valid(frame);

        let dns = &frame[42..];
        assert_eq!(&dns[..12], &[0x13, 0x37, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        assert_eq!(&dns[12..24], &labels("google.com")[..]);
        assert_eq!(&dns[24..28], &[0, 1, 0, 1]);
        assert_eq!(&dns[28..], &[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0x01, 0x2C, 0, 4, 142, 250, 80, 46]);
        // Our own parser reads it back as a resolver reply.
        assert_eq!(parse_upstream_dns_a_answer(dns), Some((0x1337, 0, Some(GOOGLE_IP), 300)));

        // NXDOMAIN: question only, rcode 3, checksums still exact, address suppressed.
        let n =
            synthesize_vm_dns_reply_frame(&q, DNS_RCODE_NXDOMAIN, Some(GOOGLE_IP), 300, &mut out)
                .unwrap();
        assert_eq!(n, 14 + 20 + 8 + 12 + 12 + 4);
        assert_frame_checksums_valid(&out[..n]);
        assert_eq!(&out[42 + 2..42 + 8], &[0x81, 0x83, 0, 1, 0, 0]);

        // Odd-length UDP payload exercises the checksum's trailing-byte path.
        let odd = extract_vm_dns_query(&guest_dns_frame("8b.is", 9, 4000, 1)).unwrap();
        let n = synthesize_vm_dns_reply_frame(&odd, 0, Some([1, 2, 3, 4]), 5, &mut out).unwrap();
        assert_eq!((n - 34) % 2, 1);
        assert_frame_checksums_valid(&out[..n]);

        // Output buffer one byte short: refused, not truncated.
        let need = synthesize_vm_dns_reply_frame(&q, 0, Some(GOOGLE_IP), 300, &mut out).unwrap();
        assert_eq!(
            synthesize_vm_dns_reply_frame(&q, 0, Some(GOOGLE_IP), 300, &mut out[..need - 1]),
            None
        );
    }

    #[test]
    fn gateway_table_times_out_to_servfail_ignores_spoofs_and_stays_bounded() {
        let mut gw = GatewayDnsTable::new();
        assert!(!gw.admit(1, 230, 5, b"bad name", 0, 1));
        assert!(gw.admit(1, 230, 0x0005, b"google.com", 1_000, 0xFEED));
        assert_eq!(gw.in_flight(), 1);

        let mut q = [0u8; 128];
        let (n, sport) = gw.next_upstream_query(10, &mut q).unwrap();
        assert!((GATEWAY_DNS_PORT_BASE..GATEWAY_DNS_PORT_BASE + GATEWAY_DNS_PORT_COUNT)
            .contains(&sport));
        assert_eq!(gw.next_upstream_query(11, &mut q), None, "each lookup is sent once");
        let wan_txid = u16::from_be_bytes([q[0], q[1]]);
        assert_ne!(wan_txid, 0x0005, "upstream txid is ours, not the requester's");

        // A reply with the wrong txid is ignored and changes nothing.
        let mut spoof = upstream_reply(&q[..n], false, [6, 6, 6, 6], 9);
        spoof[0] ^= 0xFF;
        assert!(!gw.on_upstream_reply(&spoof, sport, 20));
        // So is the right txid on the wrong local port.
        let real = upstream_reply(&q[..n], false, GOOGLE_IP, 300);
        assert!(!gw.on_upstream_reply(&real, sport ^ 1, 20));
        assert_eq!(gw.take_completed(1_100), None);

        // The real reply completes it exactly once.
        assert!(gw.on_upstream_reply(&real, sport, 1_510));
        assert!(!gw.on_upstream_reply(
            &upstream_reply(&q[..n], false, [6, 6, 6, 6], 9),
            sport,
            1_600
        ));
        assert_eq!(gw.last_upstream_rtt_us, 1_500);
        let done = gw.take_completed(1_200).unwrap();
        assert_eq!((done.via_slot, done.orig_station, done.timed_out), (1, 230, false));
        assert_eq!(
            done.resp,
            GatewayDnsResp { txid: 0x0005, rcode: 0, ipv4: Some(GOOGLE_IP), ttl_secs: 300 }
        );
        assert_eq!(gw.take_completed(1_200), None);
        assert_eq!((gw.resolved, gw.failed), (1, 0));

        // No upstream reply for 5 s -> SERVFAIL back to the requester.
        assert!(gw.admit(2, 99, 0x0A0A, b"slow.example", 10_000, 3));
        assert!(gw.next_upstream_query(0, &mut q).is_some());
        assert_eq!(gw.take_completed(14_999), None);
        let late = gw.take_completed(15_000).unwrap();
        assert!(late.timed_out);
        assert_eq!(
            late.resp,
            GatewayDnsResp { txid: 0x0A0A, rcode: DNS_RCODE_SERVFAIL, ipv4: None, ttl_secs: 0 }
        );
        assert_eq!((gw.failed, gw.timeouts), (1, 1));

        // 40 admissions into 16 slots: bounded, oldest overwritten, upstream txids all distinct.
        let mut gw = GatewayDnsTable::new();
        for i in 0..40u16 {
            assert!(gw.admit(1, 230, i, b"flood.example", 0, u64::from(i)));
        }
        assert_eq!(gw.in_flight(), DNS_PENDING_SLOTS);
        assert_eq!(gw.failed, 24);
        let mut seen = Vec::new();
        while let Some((n, _)) = gw.next_upstream_query(0, &mut q) {
            assert!(n > 12);
            let t = u16::from_be_bytes([q[0], q[1]]);
            assert!(t != 0 && !seen.contains(&t));
            seen.push(t);
        }
        assert_eq!(seen.len(), DNS_PENDING_SLOTS);
    }

    #[test]
    fn requester_table_matches_only_the_gateway_hop_and_expires() {
        let mut rq = RequesterDnsTable::new();
        assert_eq!(rq.register(b"no spaces.com", None, 1, 0, 0), None);
        let txid = rq.register(b"google.com", None, 3, 1_000, 1_000_000).unwrap();
        let resp = GatewayDnsResp { txid, rcode: 0, ipv4: Some(GOOGLE_IP), ttl_secs: 60 };

        // Same txid arriving from a different neighbor is not accepted.
        assert_eq!(rq.complete(&resp, 4, 1_000_500), None);
        assert_eq!(rq.in_flight(), 1);
        let done = rq.complete(&resp, 3, 1_002_345).unwrap();
        assert_eq!(done.qname(), b"google.com");
        assert_eq!(done.rtt_us, 2_345);
        assert_eq!(done.vm, None);
        assert_eq!(rq.complete(&resp, 3, 1_003_000), None, "a response is consumed once");

        // Unanswered requests are dropped after 5 s.
        let stale = rq.register(b"8b.is", None, 3, 2_000, 2_000_000).unwrap();
        rq.expire(6_999);
        assert_eq!(rq.in_flight(), 1);
        rq.expire(7_000);
        assert_eq!((rq.in_flight(), rq.expired), (0, 1));
        let late = GatewayDnsResp { txid: stale, rcode: 0, ipv4: Some([1, 1, 1, 1]), ttl_secs: 1 };
        assert_eq!(rq.complete(&late, 3, 9_000_000), None);

        // 20 registrations inside one timeout window: bounded at 16, oldest evicted, txids unique.
        let mut rq = RequesterDnsTable::new();
        let mut ids = Vec::new();
        for i in 0..20u64 {
            let id = rq.register(b"burst.example", None, 1, 100, 100 + i).unwrap();
            assert!(id != 0);
            ids.push(id);
        }
        assert_eq!(rq.in_flight(), DNS_PENDING_SLOTS);
        assert_eq!(rq.expired, 4);
        let first = GatewayDnsResp { txid: ids[0], rcode: 0, ipv4: None, ttl_secs: 0 };
        assert_eq!(rq.complete(&first, 1, 200), None, "evicted request no longer matches");
        let last = GatewayDnsResp { txid: ids[19], rcode: 0, ipv4: None, ttl_secs: 0 };
        assert!(rq.complete(&last, 1, 200).is_some());

        // cancel() frees the slot.
        let id = rq.register(b"cancel.example", None, 1, 100, 500).unwrap();
        let before = rq.in_flight();
        rq.cancel(id);
        assert_eq!(rq.in_flight(), before - 1);
    }

    #[test]
    fn passengers_per_car_histogram_counts_one_through_eight_plus() {
        let key = derive_cluster_link_key(b"hist-key");
        let mac_b = [0x02, 0, 0, 0, 0, 0x0B];
        for n in 1..=10usize {
            let mut a = SubwayStation::new(11, CAP_ETH_L2 | CAP_CARRIAGE_READY, key);
            let mut b = SubwayStation::new(22, CAP_ETH_L2 | CAP_CARRIAGE_READY, key);
            let slot = a.ingest_whisper(mac_b, &b.emit_whisper_2b(), 1).unwrap();
            for i in 0..n {
                a.board_direct(slot, SVC_PING, &[i as u8]).unwrap();
            }
            let cars = a.depart_carriages();
            assert_eq!(cars.len(), 1, "{n} one-byte passengers share one car");
            let mut want = [0u64; 8];
            want[n.min(8) - 1] = 1;
            assert_eq!(a.stats.passengers_per_car_hist, want, "n={n}");
            assert_eq!(a.stats.cars_tx, 1);
        }

        // Cumulative: cars of 1, 2, ..., 8 passengers fill every bucket exactly once, and the
        // bucket total always equals cars_tx.
        let mut a = SubwayStation::new(11, CAP_ETH_L2 | CAP_CARRIAGE_READY, key);
        let mut b = SubwayStation::new(22, CAP_ETH_L2 | CAP_CARRIAGE_READY, key);
        let slot = a.ingest_whisper(mac_b, &b.emit_whisper_2b(), 1).unwrap();
        for n in 1..=8usize {
            for i in 0..n {
                a.board_direct(slot, SVC_PING, &[i as u8]).unwrap();
            }
            assert_eq!(a.depart_carriages().len(), 1);
        }
        assert_eq!(a.stats.passengers_per_car_hist, [1; 8]);
        assert_eq!(a.stats.passengers_per_car_hist.iter().sum::<u64>(), a.stats.cars_tx);

        // Passengers too big to share split into two cars and are counted per car.
        a.board_direct(slot, SVC_PING, &[0u8; 60]).unwrap();
        a.board_direct(slot, SVC_PING, &[0u8; 60]).unwrap();
        assert_eq!(a.depart_carriages().len(), 2);
        assert_eq!(a.stats.passengers_per_car_hist[0], 3);
    }

    #[test]
    fn gateway_exit_disembarks_requests_for_names_outside_its_bloom() {
        let key = derive_cluster_link_key(b"terminus-key");
        let (mac_a, mac_g, mac_r) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3]);
        let name = "never-advertised.example";
        let tag = dest_tag16(name);

        let mut a = SubwayStation::new(230, CAP_ETH_L2 | CAP_CARRIAGE_READY, key);
        let mut g = SubwayStation::new(27, CAP_ETH_L2 | CAP_CARRIAGE_READY | CAP_GATEWAY_EXIT, key);
        let mut r = SubwayStation::new(50, CAP_ETH_L2 | CAP_CARRIAGE_READY, key);
        assert!(!g.matches_local_reach(tag), "test needs a name outside the gateway Bloom");

        let slot_g = a.ingest_whisper(mac_g, &g.emit_whisper_2b(), 100).unwrap();
        let slot_r = a.ingest_whisper(mac_r, &r.emit_whisper_2b(), 100).unwrap();
        g.ingest_whisper(mac_a, &a.emit_whisper_2b(), 100).unwrap();
        r.ingest_whisper(mac_a, &a.emit_whisper_2b(), 100).unwrap();

        assert_eq!(a.gateway_exit_slot(100, 20_000), Some(slot_g));
        assert_eq!(a.gateway_exit_slot(30_000, 20_000), None, "a silent gateway is not used");
        assert_eq!(r.gateway_exit_slot(100, 20_000), None);

        let req = |st: &SubwayStation| {
            Passenger::new(tag, SVC_GATEWAY_REQ, st.station_tag, MAX_SUBWAY_TTL, b"\0\x01\0\x01x.y")
                .unwrap()
        };
        // At the gateway exit it disembarks.
        a.board_for_slot(slot_g, req(&a)).unwrap();
        let (_, _, car) = a.depart_carriages()[0];
        let rep = g.receive_carriage(mac_a, &car, 110).unwrap();
        assert_eq!((rep.disembarked, rep.dropped_no_route), (1, 0));
        assert_eq!(g.inbox()[0].service, SVC_GATEWAY_REQ);

        // At an ordinary relay with no onward route it does not.
        a.board_for_slot(slot_r, req(&a)).unwrap();
        let (_, _, car) = a.depart_carriages()[0];
        let rep = r.receive_carriage(mac_a, &car, 110).unwrap();
        assert_eq!((rep.disembarked, rep.dropped_no_route), (0, 1));
    }

    #[test]
    fn end_to_end_vm_dns_rides_subway_cars_to_the_gateway_exit_and_back() {
        // node_92 hosts the guest VM; node_67 is the AyeFire gateway exit. The only frames
        // exchanged between them are 128-byte encrypted 0x8B08 cars.
        let key = derive_cluster_link_key(b"hue-family-subway-secret-key-2026");
        let mac_92 = [0x98, 0xFC, 0x84, 0xED, 0x70, 0xCC];
        let mac_67 = [0x58, 0x47, 0xCA, 0x7E, 0x83, 0x39];
        let mut node_92 = SubwayStation::new(230, CAP_ETH_L2 | CAP_CARRIAGE_READY, key);
        let mut node_67 =
            SubwayStation::new(27, CAP_ETH_L2 | CAP_CARRIAGE_READY | CAP_GATEWAY_EXIT, key);
        let mut requester = RequesterDnsTable::new();
        let mut gateway = GatewayDnsTable::new();

        node_92.ingest_whisper(mac_67, &node_67.emit_reach_whisper_10b(), 1_000).unwrap();
        node_67.ingest_whisper(mac_92, &node_92.emit_whisper_2b(), 1_000).unwrap();

        // 1. Guest emits a legacy 70-byte Ethernet/IPv4/UDP DNS query; node_92 intercepts it.
        let guest_frame = guest_dns_frame("google.com", 0x1337, 55_555, 1);
        assert_eq!(guest_frame.len(), 70);
        let intercept = extract_vm_dns_query(&guest_frame).unwrap();
        let hop = node_92.gateway_exit_slot(1_010, 20_000).unwrap();
        let subway_txid =
            requester.register(intercept.qname(), Some(intercept), hop, 1_010, 1_010_000).unwrap();
        let mut payload = [0u8; 96];
        let n = encode_gateway_dns_req(subway_txid, 1, intercept.qname(), &mut payload).unwrap();
        assert_eq!(n, 14, "56 B of IPv4+UDP+DNS become a 14 B passenger");
        let passenger = Passenger::new(
            dest_tag16(intercept.qname_str()),
            SVC_GATEWAY_REQ,
            node_92.station_tag,
            MAX_SUBWAY_TTL,
            &payload[..n],
        )
        .unwrap();
        node_92.board_for_slot(hop, passenger).unwrap();

        // 2. One 128-byte car leaves node_92; no plaintext name on the wire.
        let cars = node_92.depart_carriages();
        assert_eq!(cars.len(), 1);
        let (_, dst, car_req) = cars[0];
        assert_eq!(dst, mac_67);
        assert!(!car_req.windows(6).any(|w| w == b"google"));

        // 3. node_67 disembarks the request and parks it in the gateway table.
        let rep = node_67.receive_carriage(mac_92, &car_req, 1_020).unwrap();
        assert_eq!(rep.disembarked, 1);
        let arrived = node_67.inbox().last().unwrap().clone();
        assert_eq!(arrived.service, SVC_GATEWAY_REQ);
        let (txid, qtype, qname) = decode_gateway_dns_passenger(&arrived.payload).unwrap();
        assert_eq!((txid, qtype, qname), (subway_txid, 1, "google.com"));
        assert!(gateway.admit(
            arrived.via_slot,
            arrived.from_station,
            txid,
            qname.as_bytes(),
            1_020,
            0xC0FFEE
        ));

        // 4. node_67 emits a real RFC 1035 query on its WAN; the resolver answers.
        let mut wan_query = [0u8; 128];
        let (qn, wan_sport) = gateway.next_upstream_query(1_020_000, &mut wan_query).unwrap();
        assert_eq!(&wan_query[12..qn], &[&labels("google.com")[..], &[0, 1, 0, 1]].concat()[..]);
        let wan_reply = upstream_reply(&wan_query[..qn], true, GOOGLE_IP, 300);
        assert!(gateway.on_upstream_reply(&wan_reply, wan_sport, 1_038_000));
        assert_eq!(gateway.last_upstream_rtt_us, 18_000);

        // 5. The 12-byte answer boards a car back to node_92.
        let done = gateway.take_completed(1_040).unwrap();
        let mut resp_payload = [0u8; GATEWAY_DNS_RESP_BYTES];
        let rn = encode_gateway_dns_resp(
            done.resp.txid,
            done.resp.rcode,
            done.resp.ipv4,
            done.resp.ttl_secs,
            &mut resp_payload,
        )
        .unwrap();
        let back = Passenger::new(
            u16::from(done.orig_station),
            SVC_GATEWAY_RESP,
            node_67.station_tag,
            MAX_SUBWAY_TTL,
            &resp_payload[..rn],
        )
        .unwrap();
        node_67.board_for_slot(done.via_slot, back).unwrap();
        let cars = node_67.depart_carriages();
        assert_eq!(cars.len(), 1);
        let (_, dst, car_resp) = cars[0];
        assert_eq!(dst, mac_92);

        // 6. node_92 disembarks the answer and matches it to the waiting guest query.
        let rep = node_92.receive_carriage(mac_67, &car_resp, 1_045).unwrap();
        assert_eq!(rep.disembarked, 1);
        let answer = node_92.inbox().last().unwrap().clone();
        assert_eq!(answer.service, SVC_GATEWAY_RESP);
        let resp = decode_gateway_dns_resp(&answer.payload).unwrap();
        let matched = requester.complete(&resp, answer.via_slot, 1_045_000).unwrap();
        assert_eq!(matched.rtt_us, 35_000);
        assert_eq!(matched.resp.ipv4, Some(GOOGLE_IP));
        let vm = matched.vm.expect("this lookup came from the guest");

        // 7. The synthesized frame is what the guest's resolver expects to receive.
        let mut rx = [0u8; 256];
        let fl = synthesize_vm_dns_reply_frame(
            &vm,
            matched.resp.rcode,
            matched.resp.ipv4,
            matched.resp.ttl_secs,
            &mut rx,
        )
        .unwrap();
        let rx = &rx[..fl];
        assert_frame_checksums_valid(rx);
        assert_eq!(&rx[0..6], &GUEST_MAC);
        assert_eq!(&rx[26..30], &RESOLVER_IP);
        assert_eq!(&rx[30..34], &GUEST_IP);
        assert_eq!(&rx[36..38], &55_555u16.to_be_bytes());
        assert_eq!(
            parse_upstream_dns_a_answer(&rx[42..]),
            Some((0x1337, 0, Some(GOOGLE_IP), 300)),
            "guest txid restored, 142.250.80.46 delivered"
        );

        // Exactly two cars crossed the LAN, one passenger each.
        assert_eq!((node_92.stats.cars_tx, node_67.stats.cars_tx), (1, 1));
        assert_eq!(node_92.stats.passengers_per_car_hist[0], 1);
        assert_eq!(node_67.stats.passengers_per_car_hist[0], 1);
        assert_eq!((requester.in_flight(), gateway.in_flight()), (0, 0));
    }

    #[test]
    fn truncated_upstream_replies_preserve_tc_and_suppress_partial_answers() {
        // Codex RFC 2181 §9 regression catch: both a truncated empty reply AND a truncated reply
        // carrying a partial A record must propagate TC=1 over the 12-byte Subway response and
        // deliver TC=1, ANCOUNT=0 to the guest VM (never a fake complete empty or partial answer).
        let q_frame = guest_dns_frame("big-rrset.example", 0xCAFE, 54_321, 1);
        let req = extract_vm_dns_query(&q_frame).unwrap();
        let mut up_q = [0u8; 128];
        let up_q_len = build_upstream_dns_query(0x7777, b"big-rrset.example", &mut up_q).unwrap();

        // Case 1: Truncated upstream reply with 0 answers (TC=1, ANCOUNT=0).
        let mut tc_empty = alloc::vec::Vec::from(&up_q[..up_q_len]);
        tc_empty[2] = 0x83; // QR=1, TC=1, RD=1
        tc_empty[3] = 0x80; // RA=1, NOERROR
        let parsed_empty = parse_upstream_dns_a_answer(&tc_empty).unwrap();
        assert_eq!(parsed_empty, (0x7777, GATEWAY_RESP_FLAG_TC, None, 0));

        // Case 2: Truncated upstream reply with 1 partial A record (TC=1, ANCOUNT=1).
        let mut tc_partial = upstream_reply(&up_q[..up_q_len], false, GOOGLE_IP, 300);
        tc_partial[2] |= 0x02; // Set TC=1
        let parsed_partial = parse_upstream_dns_a_answer(&tc_partial).unwrap();
        assert_eq!(
            parsed_partial,
            (0x7777, GATEWAY_RESP_FLAG_TC, None, 0),
            "partial A record under TC=1 must be suppressed"
        );

        // Both ride the exact 12-byte SVC_GATEWAY_RESP wire payload and synthesize TC=1, ANCOUNT=0.
        for (_, rcode, ip, ttl) in [parsed_empty, parsed_partial] {
            let mut wire = [0u8; 16];
            let wn = encode_gateway_dns_resp(0xCAFE, rcode, ip, ttl, &mut wire).unwrap();
            assert_eq!(wn, GATEWAY_DNS_RESP_BYTES);
            let dec = decode_gateway_dns_resp(&wire[..wn]).unwrap();
            assert_eq!(dec.rcode, GATEWAY_RESP_FLAG_TC);
            assert_eq!(dec.ipv4, None);

            let mut rx = [0u8; 256];
            let fl =
                synthesize_vm_dns_reply_frame(&req, dec.rcode, dec.ipv4, dec.ttl_secs, &mut rx)
                    .unwrap();
            let rx = &rx[..fl];
            assert_frame_checksums_valid(rx);
            let dns = &rx[42..];
            assert_ne!(dns[2] & 0x02, 0, "guest DNS reply must have TC=1 set");
            assert_eq!(u16::from_be_bytes([dns[6], dns[7]]), 0, "ANCOUNT must be 0 when TC=1");
            assert_eq!(dns[3] & 0x0F, DNS_RCODE_NOERROR);
        }

        // Fail-closed wire check: a corrupted 12-byte payload claiming TC=1 + addr_len=4 is rejected.
        let bad_tc_ip = [0xCA, 0xFE, GATEWAY_RESP_FLAG_TC, 4, 1, 2, 3, 4, 0, 0, 0, 60];
        assert_eq!(decode_gateway_dns_resp(&bad_tc_ip), None);
        // Reserved flag bits (0x10..=0x70) are still rejected.
        let bad_flag = [0xCA, 0xFE, 0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(decode_gateway_dns_resp(&bad_flag), None);
    }
}
