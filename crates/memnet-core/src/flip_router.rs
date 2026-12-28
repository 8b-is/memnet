//! Bounded three-link routing. Costs are integer per-packet estimates.
//! Route adverts carry the complete path so receivers can reject cycles before installing it.
use crate::blake3_xof::{ct_eq, xof_keyed_xor_in_place, Hasher};
use crate::replay::ReplayWindow64;
use crate::resource_exchange::WorkloadPriority as Priority;
use alloc::{collections::VecDeque, vec::Vec};

pub const SVC_ROUTE_ADVERT: u8 = 0x0b;
pub const SVC_FLIP_CAR: u8 = 0x0c;
pub const MAX_HOPS: usize = 3;
pub const MAX_ROUTES: usize = 32;
pub const FRESH_MS: u64 = 20_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum TransportKind {
    MemNetL2,
    MemNetEspNow,
    FreeLoRa,
    FragTunnelWan,
    MeteredCellular,
}

#[derive(Clone, Copy, Debug)]
pub struct TransportProfile {
    pub monetary_cost_micro: u16,
    pub work_overhead_milli: u32,
    pub base_latency_ms: u16,
    pub energy_per_pkt_mj: u16,
    pub flip_encrypted: bool,
}
impl TransportKind {
    const ALL: [Self; 5] = [
        Self::MemNetL2,
        Self::MemNetEspNow,
        Self::FreeLoRa,
        Self::FragTunnelWan,
        Self::MeteredCellular,
    ];
    pub fn decode(v: u8) -> Option<Self> {
        Self::ALL.get(usize::from(v)).copied()
    }
    pub fn profile(self) -> TransportProfile {
        let (money, work, latency, energy) = match self {
            Self::MemNetL2 => (0, 100, 1, 1),
            Self::MemNetEspNow => (0, 150, 5, 1),
            Self::FreeLoRa => (0, 200, 400, 2),
            Self::FragTunnelWan => (10, 600, 35, 8),
            Self::MeteredCellular => (500, 900, 25, 40),
        };
        TransportProfile {
            monetary_cost_micro: money,
            work_overhead_milli: work,
            base_latency_ms: latency,
            energy_per_pkt_mj: energy,
            flip_encrypted: true,
        }
    }
}

pub fn valid_station(id: u8) -> bool {
    (1..=254).contains(&id)
}

/// Costs inclusive of all downstream links. Path starts at the next station and ends at dst.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteAdvert {
    pub path: [u8; MAX_HOPS],
    pub transport: TransportKind,
    pub hop_count: u8,
    pub rtt_ms: u16,
    pub path_cost_milli: u32,
    pub monetary_cost_micro: u16,
    pub defer_p3: bool,
}
impl RouteAdvert {
    pub fn direct(dst: u8, transport: TransportKind, rtt_ms: u16, money: u16) -> Option<Self> {
        valid_station(dst).then_some(Self {
            path: [dst, 0, 0],
            transport,
            hop_count: 1,
            rtt_ms,
            path_cost_milli: transport.profile().work_overhead_milli,
            monetary_cost_micro: money,
            defer_p3: false,
        })
    }
    pub fn dst(&self) -> u8 {
        self.path.get(usize::from(self.hop_count).wrapping_sub(1)).copied().unwrap_or(0)
    }
    pub fn via(&self) -> u8 {
        self.path[0]
    }
    pub fn egress(&self) -> TransportKind {
        if self.hop_count == 1 {
            self.transport
        } else {
            TransportKind::MemNetL2
        }
    }
    pub fn encode(self) -> [u8; 14] {
        let mut b = [0; 14];
        b[..3].copy_from_slice(&self.path);
        b[3] = self.transport as u8;
        b[4] = self.hop_count;
        b[5] = u8::from(self.defer_p3);
        b[6..8].copy_from_slice(&self.rtt_ms.to_le_bytes());
        b[8..12].copy_from_slice(&self.path_cost_milli.to_le_bytes());
        b[12..].copy_from_slice(&self.monetary_cost_micro.to_le_bytes());
        b
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let b: &[u8; 14] = bytes.try_into().ok()?;
        let n = usize::from(b[4]);
        if !(1..=MAX_HOPS).contains(&n) || b[5] > 1 || b[n..3].iter().any(|&x| x != 0) {
            return None;
        }
        for (i, &node) in b[..n].iter().enumerate() {
            if !valid_station(node) || b[..i].contains(&node) {
                return None;
            }
        }
        Some(Self {
            path: b[..3].try_into().ok()?,
            transport: TransportKind::decode(b[3])?,
            hop_count: b[4],
            defer_p3: b[5] != 0,
            rtt_ms: u16::from_le_bytes(b[6..8].try_into().ok()?),
            path_cost_milli: u32::from_le_bytes(b[8..12].try_into().ok()?),
            monetary_cost_micro: u16::from_le_bytes(b[12..14].try_into().ok()?),
        })
    }
    /// A receiver prepends its direct L2 link to the authenticated advertising station.
    pub fn learn(mut self, local: u8, inbound: RouteAdvert) -> Option<Self> {
        let sender = inbound.via();
        if inbound.hop_count != 1
            || inbound.transport != TransportKind::MemNetL2
            || !valid_station(sender)
            || sender == local
            || self.path.contains(&local)
            || self.path.contains(&sender)
            || usize::from(self.hop_count) >= MAX_HOPS
        {
            return None;
        }
        self.path.rotate_right(1);
        self.path[0] = sender;
        self.hop_count += 1;
        self.rtt_ms = self.rtt_ms.checked_add(inbound.rtt_ms)?;
        self.path_cost_milli = self.path_cost_milli.checked_add(inbound.path_cost_milli)?;
        self.monetary_cost_micro =
            self.monetary_cost_micro.checked_add(inbound.monetary_cost_micro)?;
        Some(self)
    }
    pub fn advertise(self, to: u8, relay_cost: u32, hot_or_battery: bool) -> Option<Self> {
        if self.path.contains(&to) || usize::from(self.hop_count) >= MAX_HOPS {
            return None;
        }
        Some(Self {
            path_cost_milli: self.path_cost_milli.checked_add(relay_cost)?,
            defer_p3: self.defer_p3 || hot_or_battery,
            ..self
        })
    }
    pub fn score_route_milli(self, p: Priority) -> Option<u64> {
        if self.defer_p3 && p == Priority::P3Opportunistic {
            return None;
        }
        let (latency, money, work) = match p {
            Priority::P0Interactive => (40, 1, 1),
            Priority::P1ActiveUser => (6, 4, 2),
            Priority::P2Background => (1, 64, 8),
            Priority::P3Opportunistic => (1, 128, 16),
        };
        Some(
            u64::from(self.rtt_ms) * latency
                + u64::from(self.monetary_cost_micro) * money
                + u64::from(self.path_cost_milli) * work
                + u64::from(self.hop_count) * 10,
        )
    }
}

#[derive(Default)]
pub struct RouteTable {
    entries: Vec<(RouteAdvert, Option<u64>)>,
}
impl RouteTable {
    pub fn expire(&mut self, now: u64) {
        self.entries.retain(|(_, until)| until.is_none_or(|t| now < t))
    }
    pub fn routes(&self, now: u64) -> impl Iterator<Item = RouteAdvert> + '_ {
        self.entries.iter().filter(move |(_, until)| until.is_none_or(|t| now < t)).map(|(r, _)| *r)
    }
    pub fn install(&mut self, route: RouteAdvert, expires: Option<u64>) -> bool {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|(r, _)| r.path == route.path && r.transport == route.transport)
        {
            // Retain an operator's explicit direct cost override through discovery ticks.
            if entry.1.is_some() || expires.is_none() {
                *entry = (route, expires)
            }
            return true;
        }
        if self.entries.len() >= MAX_ROUTES {
            return false;
        }
        self.entries.push((route, expires));
        true
    }
    pub fn best(
        &self,
        dst: u8,
        priority: Priority,
        exclude: Option<u8>,
        ttl: u8,
        now: u64,
    ) -> Option<(u64, RouteAdvert)> {
        self.routes(now)
            .filter(|r| {
                r.dst() == dst
                    && r.hop_count <= ttl
                    && !exclude.is_some_and(|id| r.path.contains(&id))
            })
            .filter_map(|r| Some((r.score_route_milli(priority)?, r)))
            .min_by_key(|(s, r)| (*s, r.hop_count, r.path, r.transport))
    }
}

type Key = [u8; 32];
pub type FlipPacket = [u8; 128];
pub type Nonce = [u8; 16];
pub const FLIP_MAGIC: [u8; 2] = [0x5c, SVC_FLIP_CAR];
pub const MAX_MESSAGE: usize = 55;
const INNER: usize = 23;
const INNER_TAG: usize = 96;
const OUTER_TAG: usize = 112;

/// The first eight nonce bytes identify the sender's boot session; the last eight
/// encode a monotonically increasing sequence number. Keep the last 64 active
/// source sessions, each with its own high-water mark and out-of-order window.
#[derive(Default)]
pub struct FlipReplay {
    sessions: VecDeque<((u8, [u8; 8]), ReplayWindow64)>,
}
#[derive(Clone, Copy)]
pub struct MessageId {
    session: (u8, [u8; 8]),
    seq: u64,
}
impl FlipReplay {
    pub fn check(&self, id: MessageId) -> bool {
        self.sessions
            .iter()
            .find(|(session, _)| *session == id.session)
            .is_none_or(|(_, window)| window.check(id.seq))
    }
    /// Call only after successful authentication and admission.
    pub fn commit(&mut self, id: MessageId) {
        let mut win =
            if let Some(i) = self.sessions.iter().position(|(session, _)| *session == id.session) {
                self.sessions.remove(i).expect("existing session").1
            } else {
                if self.sessions.len() == 64 {
                    self.sessions.pop_front();
                }
                ReplayWindow64::new()
            };
        win.commit(id.seq);
        self.sessions.push_back((id.session, win));
    }
}

fn digest(key: &Key, domain: &[u8], parts: &[&[u8]]) -> Key {
    let mut h = Hasher::new_keyed(key);
    h.update(domain);
    for part in parts {
        h.update(part);
    }
    h.finalize()
}
pub fn derive_pairwise_link_key(psk: &Key, a: u8, b: u8) -> Key {
    digest(psk, b"flip link v1", &[&[a.min(b), a.max(b)]])
}
/// The pair secret is separately provisioned on the two endpoints only.
/// Direction binding prevents reflections even when A and C share a single pair secret.
pub fn derive_e2e_key(pair_secret: &Key, src: u8, dst: u8) -> Key {
    digest(pair_secret, b"flip endpoint v1", &[&[src, dst]])
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum FlipError {
    Authentication,
    InvalidHeader,
    Expired,
    TooLarge,
    WrongDestination,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hop {
    pub receiver: u8,
    pub dst: u8,
    pub priority: Priority,
    pub ttl: u8,
    pub transport: TransportKind,
}

fn seal_hop(mut wire: FlipPacket, hop: Hop, key: &Key, nonce: Nonce) -> FlipPacket {
    wire[..2].copy_from_slice(&FLIP_MAGIC);
    wire[2..18].copy_from_slice(&nonce);
    wire[18..INNER].copy_from_slice(&[
        hop.receiver,
        hop.dst,
        hop.priority.code(),
        hop.ttl,
        hop.transport as u8,
    ]);
    xof_keyed_xor_in_place(key, b"flip header v1", &nonce, 0, &mut wire[18..INNER]);
    let mac = digest(key, b"flip hop mac v1", &[&wire[..OUTER_TAG]]);
    wire[OUTER_TAG..].copy_from_slice(&mac[..16]);
    wire
}
pub fn originate(
    src: u8,
    hop: Hop,
    payload: &[u8],
    endpoint: &Key,
    link: &Key,
    nonces: [Nonce; 2],
) -> Result<FlipPacket, FlipError> {
    if payload.len() > MAX_MESSAGE {
        return Err(FlipError::TooLarge);
    }
    if !valid_station(src)
        || !valid_station(hop.dst)
        || !valid_station(hop.receiver)
        || src == hop.dst
        || !(1..=3).contains(&hop.ttl)
    {
        return Err(FlipError::InvalidHeader);
    }
    let mut wire = [0; 128];
    wire[INNER] = src;
    wire[24..40].copy_from_slice(&nonces[0]);
    wire[40] = payload.len() as u8;
    wire[41..41 + payload.len()].copy_from_slice(payload);
    xof_keyed_xor_in_place(endpoint, b"flip message v1", &nonces[0], 0, &mut wire[40..INNER_TAG]);
    let mac = digest(
        endpoint,
        b"flip message mac v1",
        &[&[hop.dst, hop.priority.code()], &wire[INNER..INNER_TAG]],
    );
    wire[INNER_TAG..OUTER_TAG].copy_from_slice(&mac[..16]);
    Ok(seal_hop(wire, hop, link, nonces[1]))
}
/// Only constructed after authenticating the entire car under the incoming link key.
pub struct OpenHop<'a> {
    wire: &'a FlipPacket,
    hop: Hop,
}
pub fn open_hop<'a>(wire: &'a FlipPacket, local: u8, key: &Key) -> Result<OpenHop<'a>, FlipError> {
    let mac = digest(key, b"flip hop mac v1", &[&wire[..OUTER_TAG]]);
    if wire[..2] != FLIP_MAGIC || !ct_eq(&mac[..16], &wire[OUTER_TAG..]) {
        return Err(FlipError::Authentication);
    }
    let mut h = [0; 5];
    h.copy_from_slice(&wire[18..INNER]);
    xof_keyed_xor_in_place(key, b"flip header v1", &wire[2..18], 0, &mut h);
    if h[0] != local || !valid_station(h[1]) || !valid_station(wire[INNER]) {
        return Err(FlipError::InvalidHeader);
    }
    if !(1..=3).contains(&h[3]) {
        return Err(FlipError::Expired);
    }
    Ok(OpenHop {
        wire,
        hop: Hop {
            receiver: h[0],
            dst: h[1],
            priority: Priority::from_code(h[2]).ok_or(FlipError::InvalidHeader)?,
            ttl: h[3],
            transport: TransportKind::decode(h[4]).ok_or(FlipError::InvalidHeader)?,
        },
    })
}
impl OpenHop<'_> {
    pub fn header(&self) -> Hop {
        self.hop
    }
    pub fn source(&self) -> u8 {
        self.wire[INNER]
    }
    pub fn message_id(&self) -> MessageId {
        MessageId {
            session: (self.source(), self.wire[24..32].try_into().expect("session id")),
            seq: u64::from_le_bytes(self.wire[32..40].try_into().expect("sequence")),
        }
    }
    pub fn flip_forward(
        &self,
        next: u8,
        transport: TransportKind,
        key: &Key,
        nonce: Nonce,
    ) -> Result<FlipPacket, FlipError> {
        if self.hop.ttl <= 1 {
            return Err(FlipError::Expired);
        }
        if self.hop.dst == self.hop.receiver || !valid_station(next) || next == self.hop.receiver {
            return Err(FlipError::InvalidHeader);
        }
        Ok(seal_hop(
            *self.wire,
            Hop { receiver: next, ttl: self.hop.ttl - 1, transport, ..self.hop },
            key,
            nonce,
        ))
    }
    pub fn deliver_local(&self, key: &Key) -> Result<Vec<u8>, FlipError> {
        if self.hop.dst != self.hop.receiver {
            return Err(FlipError::WrongDestination);
        }
        let mac = digest(
            key,
            b"flip message mac v1",
            &[&[self.hop.dst, self.hop.priority.code()], &self.wire[INNER..INNER_TAG]],
        );
        if !ct_eq(&mac[..16], &self.wire[INNER_TAG..OUTER_TAG]) {
            return Err(FlipError::Authentication);
        }
        let mut body = [0; MAX_MESSAGE + 1];
        body.copy_from_slice(&self.wire[40..INNER_TAG]);
        xof_keyed_xor_in_place(key, b"flip message v1", &self.wire[24..40], 0, &mut body);
        Ok(body.get(1..1 + usize::from(body[0])).ok_or(FlipError::TooLarge)?.to_vec())
    }
}

/// Authenticated route passenger, scoped to one neighbor and one direction.
pub fn seal_advert(r: RouteAdvert, from: u8, to: u8, link: &Key) -> [u8; 30] {
    let mut b = [0; 30];
    b[..14].copy_from_slice(&r.encode());
    let mac = digest(link, b"flip advert v1", &[&[from, to], &b[..14]]);
    b[14..].copy_from_slice(&mac[..16]);
    b
}
pub fn open_advert(b: &[u8], inbound: RouteAdvert, to: u8, link: &Key) -> Option<RouteAdvert> {
    if b.len() != 30 {
        return None;
    }
    let mac = digest(link, b"flip advert v1", &[&[inbound.via(), to], &b[..14]]);
    if !ct_eq(&mac[..16], &b[14..]) {
        return None;
    }
    RouteAdvert::decode(&b[..14])?.learn(to, inbound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use TransportKind::*;
    fn l2(id: u8) -> RouteAdvert {
        RouteAdvert::direct(id, MemNetL2, 1, 0).unwrap()
    }
    fn direct(t: TransportKind) -> RouteAdvert {
        let p = t.profile();
        RouteAdvert::direct(3, t, p.base_latency_ms, p.monetary_cost_micro).unwrap()
    }
    #[test]
    fn traffic_classes_and_relay_persistence() {
        let mut t = RouteTable::default();
        for k in [FreeLoRa, MeteredCellular] {
            assert!(t.install(direct(k), None))
        }
        for (p, k) in Priority::ALL.into_iter().zip([MeteredCellular, FreeLoRa, FreeLoRa, FreeLoRa])
        {
            assert_eq!(t.best(3, p, None, 3, 0).unwrap().1.transport, k);
        }
        t.install(direct(FragTunnelWan), None);
        assert_eq!(
            t.best(3, Priority::P1ActiveUser, None, 3, 0).unwrap().1.transport,
            FragTunnelWan
        );
        t.install(direct(MemNetL2), None);
        for p in Priority::ALL {
            assert_eq!(t.best(3, p, None, 3, 0).unwrap().1.transport, MemNetL2)
        }
        let hot = direct(MemNetL2).advertise(1, 2000, true).unwrap().learn(1, l2(2)).unwrap();
        assert_eq!(hot.score_route_milli(Priority::P3Opportunistic), None);
        assert_eq!(hot.path_cost_milli, 2200);
    }
    #[test]
    fn route_adverts_split_horizon_age_and_capacity() {
        let k = [9; 32];
        let r = direct(FragTunnelWan);
        assert!(r.advertise(3, 0, false).is_none());
        let w = seal_advert(r, 2, 1, &k);
        assert!(open_advert(&w, l2(1), 2, &k).is_none());
        let two = open_advert(&w, l2(2), 1, &k).unwrap();
        let costly = RouteAdvert::direct(2, MemNetL2, 70, 35).unwrap();
        let aggregate = open_advert(&w, costly, 1, &k).unwrap();
        assert_eq!((aggregate.rtt_ms, aggregate.monetary_cost_micro), (105, 45));
        assert_eq!(two.egress(), MemNetL2);
        assert_eq!(two.path, [2, 3, 0]);
        assert!(two.learn(3, l2(1)).is_none());
        let three = two.learn(4, l2(1)).unwrap();
        assert!(three.learn(5, l2(4)).is_none());
        let mut t = RouteTable::default();
        t.install(two, Some(5));
        assert!(t.best(3, Priority::P0Interactive, Some(2), 3, 1).is_none());
        assert!(t.best(3, Priority::P0Interactive, None, 1, 1).is_none());
        assert_eq!(t.routes(5).count(), 0);
        t.expire(5);
        for id in 1..=32 {
            assert!(t.install(RouteAdvert::direct(id, MemNetL2, 1, 0).unwrap(), None))
        }
        assert!(!t.install(RouteAdvert::direct(33, MemNetL2, 1, 0).unwrap(), None));
    }
    #[test]
    fn hop_keys_and_cluster_secret_cannot_open_inner_or_authorize_edits() {
        let cluster = [1; 32];
        let ab = derive_pairwise_link_key(&cluster, 1, 2);
        let bc = derive_pairwise_link_key(&cluster, 3, 2);
        assert_ne!(ab, bc);
        assert_eq!(bc, derive_pairwise_link_key(&cluster, 2, 3));
        let ac = derive_e2e_key(&[2; 32], 1, 3);
        let hop = Hop {
            receiver: 2,
            dst: 3,
            ttl: 2,
            priority: Priority::P2Background,
            transport: MemNetL2,
        };
        let wire =
            originate(1, hop, b"hello-via-flip-router", &ac, &ab, [[3; 16], [4; 16]]).unwrap();
        assert!(open_hop(&wire, 2, &bc).is_err());
        let b = open_hop(&wire, 2, &ab).unwrap();
        assert_eq!(b.deliver_local(&ab), Err(FlipError::WrongDestination));
        let flipped = b.flip_forward(3, MemNetL2, &bc, [5; 16]).unwrap();
        assert_eq!(wire[INNER..OUTER_TAG], flipped[INNER..OUTER_TAG]);
        let c = open_hop(&flipped, 3, &bc).unwrap();
        assert_eq!(c.deliver_local(&ac).unwrap(), b"hello-via-flip-router");
        for wrong in [ab, bc, derive_e2e_key(&cluster, 1, 3)] {
            assert_eq!(c.deliver_local(&wrong), Err(FlipError::Authentication))
        }
        let mut forged = flipped;
        forged[41] ^= 1;
        assert!(open_hop(&forged, 3, &bc).is_err());
        let forged = seal_hop(forged, c.hop, &bc, [6; 16]);
        assert_eq!(
            open_hop(&forged, 3, &bc).unwrap().deliver_local(&ac),
            Err(FlipError::Authentication)
        );
        for ttl in [0, 1] {
            let car = seal_hop(wire, Hop { ttl, ..hop }, &ab, [1; 16]);
            assert_eq!(
                open_hop(&car, 2, &ab).and_then(|h| h.flip_forward(3, MemNetL2, &bc, [2; 16])),
                Err(FlipError::Expired)
            );
        }
    }
    #[test]
    fn replay_window_keeps_high_water_across_unrelated_sources() {
        let id = |src, seq| MessageId { session: (src, [8; 8]), seq };
        let mut replay = FlipReplay::default();
        for seq in 1..=100 {
            let a = id(1, seq);
            assert!(replay.check(a));
            replay.commit(a);
        }
        assert!(!replay.check(id(1, 1)));
        let b = id(2, 120);
        assert!(replay.check(b));
        replay.commit(b);
        assert!(replay.check(id(2, 119)));
        replay.commit(id(2, 119));
        assert!(!replay.check(id(2, 119)));
        assert!(!replay.check(id(1, 100)));
        assert!(replay.check(id(1, 101)));
    }
    #[test]
    fn wire_boundaries_and_authenticated_routing_metadata() {
        let hop = Hop {
            receiver: 2,
            dst: 2,
            priority: Priority::P0Interactive,
            ttl: 1,
            transport: MemNetL2,
        };
        let key = derive_e2e_key(&[4; 32], 1, 2);
        let link = derive_pairwise_link_key(&[5; 32], 1, 2);
        for len in [0, 1, MAX_MESSAGE] {
            let body = [0xf0; MAX_MESSAGE];
            let car = originate(1, hop, &body[..len], &key, &link, [[1; 16], [2; 16]]).unwrap();
            assert_eq!(open_hop(&car, 2, &link).unwrap().deliver_local(&key).unwrap(), body[..len]);
            assert!(open_hop(&car, 3, &link).is_err());
            let changed =
                seal_hop(car, Hop { priority: Priority::P2Background, ..hop }, &link, [3; 16]);
            assert_eq!(
                open_hop(&changed, 2, &link).unwrap().deliver_local(&key),
                Err(FlipError::Authentication)
            );
        }
        assert_eq!(
            originate(1, hop, &[0; MAX_MESSAGE + 1], &key, &link, [[1; 16], [2; 16]]),
            Err(FlipError::TooLarge)
        );
        let mut invalid = direct(MemNetL2).encode();
        invalid[4] = 4;
        assert_eq!(RouteAdvert::decode(&invalid), None);
        invalid[4] = 2;
        invalid[1] = invalid[0];
        assert_eq!(RouteAdvert::decode(&invalid), None);
    }
    #[test]
    fn wan_transport_flip_car_authenticates_and_delivers_end_to_end() {
        let psk = [9; 32];
        let k = derive_e2e_key(&[3; 32], 1, 2);
        let link = derive_pairwise_link_key(&psk, 1, 2);
        let car = originate(
            1,
            Hop {
                receiver: 2,
                dst: 2,
                ttl: 1,
                priority: Priority::P1ActiveUser,
                transport: FragTunnelWan,
            },
            b"wan",
            &k,
            &link,
            [[4; 16], [5; 16]],
        )
        .unwrap();
        let opened = open_hop(&car, 2, &link).unwrap();
        assert_eq!(opened.hop.transport, FragTunnelWan);
        assert_eq!(opened.deliver_local(&k).unwrap(), b"wan");
    }
}
