//! RTCP (RFC 3550) and the per-leg media-quality metrics a test run reads
//! off it: interarrival jitter, packet loss and round-trip time.
//!
//! SIPp's media threads bind an RTCP socket on the port after each RTP one
//! and, until now, only drained it. This module parses what comes
//! (SR/RR/SDES/BYE compound packets), keeps a receiver's view of the RTP
//! that arrives (RFC 3550 Appendix A), and builds the RR/SR this side
//! sends back. SRTCP (RFC 3711 3.4) wraps these bytes and lives in srtp.rs.

/// RTCP packet types (RFC 3550 12.1).
pub const SR: u8 = 200;
pub const RR: u8 = 201;
pub const SDES: u8 = 202;
pub const BYE: u8 = 203;
#[allow(dead_code)] // Named for completeness; parse_one keeps APP as Other.
pub const APP: u8 = 204;

/// A reception report block (RFC 3550 6.4.1): one source's loss and jitter
/// as the reporter saw them, and the timestamps a round-trip is measured
/// from.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReportBlock {
    pub ssrc: u32,
    pub fraction_lost: u8,
    /// Cumulative packets lost, a signed 24-bit count (negative when
    /// duplicates outnumber losses).
    pub cumulative_lost: i32,
    pub highest_seq: u32,
    pub jitter: u32,
    /// Middle 32 bits of the NTP timestamp of the last SR from this source.
    pub lsr: u32,
    /// Delay since that SR, in units of 1/65536 s.
    pub dlsr: u32,
}

impl ReportBlock {
    const LEN: usize = 24;

    fn parse(b: &[u8]) -> Option<ReportBlock> {
        let b: &[u8; 24] = b.get(..Self::LEN)?.try_into().ok()?;
        // Cumulative lost is a 24-bit two's-complement value.
        let raw = u32::from_be_bytes([0, b[5], b[6], b[7]]);
        let cumulative_lost = if raw & 0x0080_0000 != 0 { raw as i32 - 0x0100_0000 } else { raw as i32 };
        Some(ReportBlock {
            ssrc: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            fraction_lost: b[4],
            cumulative_lost,
            highest_seq: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
            jitter: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
            lsr: u32::from_be_bytes([b[16], b[17], b[18], b[19]]),
            dlsr: u32::from_be_bytes([b[20], b[21], b[22], b[23]]),
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ssrc.to_be_bytes());
        let lost = (self.cumulative_lost & 0x00ff_ffff) as u32;
        out.extend_from_slice(&[self.fraction_lost, (lost >> 16) as u8, (lost >> 8) as u8, lost as u8]);
        out.extend_from_slice(&self.highest_seq.to_be_bytes());
        out.extend_from_slice(&self.jitter.to_be_bytes());
        out.extend_from_slice(&self.lsr.to_be_bytes());
        out.extend_from_slice(&self.dlsr.to_be_bytes());
    }
}

/// The sender info of an SR (RFC 3550 6.4.1).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SenderInfo {
    pub ntp: u64,
    pub rtp_ts: u32,
    pub packet_count: u32,
    pub octet_count: u32,
}

/// One RTCP packet of a compound packet; the types a test peer sends.
#[derive(Debug, Clone, PartialEq)]
pub enum Packet {
    SenderReport { ssrc: u32, info: SenderInfo, reports: Vec<ReportBlock> },
    ReceiverReport { ssrc: u32, reports: Vec<ReportBlock> },
    /// The CNAME and any other SDES items, by their first chunk's source.
    SourceDescription { items: Vec<(u32, Vec<(u8, Vec<u8>)>)> },
    Goodbye { ssrcs: Vec<u32>, reason: Option<Vec<u8>> },
    /// A type this tool does not model (APP, RTPFB, …); kept so a compound
    /// packet still parses.
    Other { pt: u8 },
}

/// Parse a compound RTCP packet into its parts (RFC 3550 6.1). Returns
/// what it could read and stops at the first malformed length, as a
/// receiver that still uses the reports it got should.
pub fn parse_compound(buf: &[u8]) -> Vec<Packet> {
    let mut packets = Vec::new();
    let mut rest = buf;
    while rest.len() >= 4 {
        let version = rest[0] >> 6;
        let count = (rest[0] & 0x1f) as usize;
        let pt = rest[1];
        let words = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        let len = (words + 1) * 4;
        if version != 2 || len > rest.len() {
            break;
        }
        let body = &rest[4..len];
        if let Some(p) = parse_one(pt, count, body) {
            packets.push(p);
        }
        rest = &rest[len..];
    }
    packets
}

fn parse_one(pt: u8, count: usize, body: &[u8]) -> Option<Packet> {
    match pt {
        SR => {
            let ssrc = u32::from_be_bytes(body.get(..4)?.try_into().ok()?);
            let si: &[u8; 20] = body.get(4..24)?.try_into().ok()?;
            let info = SenderInfo {
                ntp: u64::from_be_bytes(si[..8].try_into().ok()?),
                rtp_ts: u32::from_be_bytes(si[8..12].try_into().ok()?),
                packet_count: u32::from_be_bytes(si[12..16].try_into().ok()?),
                octet_count: u32::from_be_bytes(si[16..20].try_into().ok()?),
            };
            Some(Packet::SenderReport { ssrc, info, reports: report_blocks(&body[24..], count) })
        }
        RR => {
            let ssrc = u32::from_be_bytes(body.get(..4)?.try_into().ok()?);
            Some(Packet::ReceiverReport { ssrc, reports: report_blocks(&body[4..], count) })
        }
        SDES => Some(parse_sdes(body, count)),
        BYE => {
            let mut ssrcs = Vec::with_capacity(count);
            for i in 0..count {
                ssrcs.push(u32::from_be_bytes(body.get(i * 4..i * 4 + 4)?.try_into().ok()?));
            }
            let reason = body.get(count * 4).and_then(|&n| body.get(count * 4 + 1..count * 4 + 1 + n as usize)).map(<[u8]>::to_vec);
            Some(Packet::Goodbye { ssrcs, reason })
        }
        _ => Some(Packet::Other { pt }),
    }
}

/// Up to `count` report blocks, however many the body holds intact.
fn report_blocks(body: &[u8], count: usize) -> Vec<ReportBlock> {
    (0..count).map_while(|i| ReportBlock::parse(body.get(i * ReportBlock::LEN..)?)).collect()
}

fn parse_sdes(body: &[u8], count: usize) -> Packet {
    let mut items = Vec::new();
    let mut rest = body;
    for _ in 0..count {
        if rest.len() < 4 {
            break;
        }
        let ssrc = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
        let mut chunk = Vec::new();
        let mut p = 4;
        while p < rest.len() && rest[p] != 0 {
            let typ = rest[p];
            let Some(&n) = rest.get(p + 1) else { break };
            let Some(text) = rest.get(p + 2..p + 2 + n as usize) else { break };
            chunk.push((typ, text.to_vec()));
            p += 2 + n as usize;
        }
        items.push((ssrc, chunk));
        // Chunks are padded with zero bytes to the next 32-bit boundary.
        let used = (p + 4) & !3;
        if used > rest.len() {
            break;
        }
        rest = &rest[used..];
    }
    Packet::SourceDescription { items }
}

/// The RTCP header of `count` items and a body of `body_len` bytes, which
/// must be a multiple of 4.
fn header(out: &mut Vec<u8>, pt: u8, count: u8, body_len: usize) {
    let words = (4 + body_len) / 4 - 1;
    out.push(0x80 | (count & 0x1f));
    out.push(pt);
    out.extend_from_slice(&(words as u16).to_be_bytes());
}

/// A receiver report: this side's view of up to 31 sources.
pub fn build_rr(ssrc: u32, reports: &[ReportBlock]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + reports.len() * ReportBlock::LEN);
    header(&mut out, RR, reports.len() as u8, 4 + reports.len() * ReportBlock::LEN);
    out.extend_from_slice(&ssrc.to_be_bytes());
    for r in reports {
        r.write(&mut out);
    }
    out
}

/// A sender report: this side's send counts and the sources it reports on.
pub fn build_sr(ssrc: u32, info: &SenderInfo, reports: &[ReportBlock]) -> Vec<u8> {
    let mut out = Vec::with_capacity(28 + reports.len() * ReportBlock::LEN);
    header(&mut out, SR, reports.len() as u8, 24 + reports.len() * ReportBlock::LEN);
    out.extend_from_slice(&ssrc.to_be_bytes());
    out.extend_from_slice(&info.ntp.to_be_bytes());
    out.extend_from_slice(&info.rtp_ts.to_be_bytes());
    out.extend_from_slice(&info.packet_count.to_be_bytes());
    out.extend_from_slice(&info.octet_count.to_be_bytes());
    for r in reports {
        r.write(&mut out);
    }
    out
}

/// An SDES packet with a single CNAME chunk, the item RFC 3550 6.5 makes
/// mandatory in every compound packet.
pub fn build_sdes_cname(ssrc: u32, cname: &[u8]) -> Vec<u8> {
    let mut chunk = Vec::new();
    chunk.extend_from_slice(&ssrc.to_be_bytes());
    chunk.push(1); // CNAME
    chunk.push(cname.len() as u8);
    chunk.extend_from_slice(cname);
    chunk.push(0); // item list terminator
    while chunk.len() % 4 != 0 {
        chunk.push(0);
    }
    let mut out = Vec::with_capacity(4 + chunk.len());
    header(&mut out, SDES, 1, chunk.len());
    out.extend_from_slice(&chunk);
    out
}

/// A BYE for a single source, for a leg that wants to end its RTCP cleanly.
#[allow(dead_code)]
pub fn build_bye(ssrc: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    header(&mut out, BYE, 1, 4);
    out.extend_from_slice(&ssrc.to_be_bytes());
    out
}

/// The RTP clock rate of a payload type, for turning arrival times into
/// the timestamp units jitter is measured in. The static types SIPp plays,
/// H.264's 90 kHz, and 8 kHz for anything else (the right guess for the
/// G.711-family audio a load test usually carries).
pub fn clock_rate(payload_type: u8) -> u32 {
    match payload_type {
        0 | 3 | 4 | 8 | 9 | 15 | 18 => 8000,
        13 => 8000,
        26 | 34 => 90000,
        96..=127 => 8000,
        _ => 8000,
    }
}

/// Seconds between the NTP epoch (1900) and the Unix epoch (1970).
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;

/// The 64-bit NTP timestamp of `unix`, seconds and a 32-bit fraction.
pub fn ntp_from_unix(unix: std::time::Duration) -> u64 {
    let secs = unix.as_secs() + NTP_UNIX_OFFSET;
    let frac = ((unix.subsec_nanos() as u64) << 32) / 1_000_000_000;
    (secs << 32) | (frac & 0xffff_ffff)
}

/// Now, as a 64-bit NTP timestamp; 0 if the clock is before the Unix epoch.
pub fn ntp_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(ntp_from_unix).unwrap_or(0)
}

/// The middle 32 bits of an NTP timestamp, the compact form LSR and DLSR
/// use (seconds in the high 16 bits, fraction in the low 16).
pub fn ntp_middle(ntp: u64) -> u32 {
    (ntp >> 16) as u32
}

/// A reporter's own clock when it sent an SR whose LSR and DLSR came back,
/// to the round-trip time in seconds (RFC 3550 6.4.1): the elapsed NTP
/// middle-32 time less the delay the reporter sat on it. None when no SR
/// of ours has been acknowledged yet (lsr 0) or the arithmetic underflows.
pub fn round_trip_time(now_middle: u32, lsr: u32, dlsr: u32) -> Option<f64> {
    if lsr == 0 {
        return None;
    }
    let rtt = now_middle.checked_sub(lsr)?.checked_sub(dlsr)?;
    Some(rtt as f64 / 65536.0)
}

/// The maximum Dropout / Misorder of RFC 3550 Appendix A.1.
const MAX_DROPOUT: u32 = 3000;
const MAX_MISORDER: u32 = 100;
const MIN_SEQUENTIAL: u32 = 2;
const RTP_SEQ_MOD: u32 = 1 << 16;

/// One synchronisation source as a receiver tracks it (RFC 3550 Appendix
/// A.1/A.3/A.8): enough sequence and timing history for cumulative and
/// fractional loss and interarrival jitter.
#[derive(Debug, Clone)]
pub struct Source {
    pub ssrc: u32,
    probation: u32,
    base_seq: u32,
    max_seq: u16,
    bad_seq: u32,
    cycles: u32,
    received: u32,
    expected_prior: u32,
    received_prior: u32,
    /// Last relative transit time, in RTP timestamp units; None until the
    /// first packet.
    transit: Option<i64>,
    /// Interarrival jitter, kept as RFC 3550's unrounded estimate.
    jitter: f64,
    /// From the last SR of this source: its middle-32 NTP, and when it
    /// arrived, to fill LSR and DLSR in our reports.
    last_sr_middle: u32,
    last_sr_at: Option<std::time::Instant>,
    initialized: bool,
}

impl Source {
    pub fn new(ssrc: u32) -> Source {
        Source {
            ssrc,
            probation: MIN_SEQUENTIAL,
            base_seq: 0,
            max_seq: 0,
            bad_seq: RTP_SEQ_MOD + 1,
            cycles: 0,
            received: 0,
            expected_prior: 0,
            received_prior: 0,
            transit: None,
            jitter: 0.0,
            last_sr_middle: 0,
            last_sr_at: None,
            initialized: false,
        }
    }

    /// init_seq() of Appendix A.1.
    fn init_seq(&mut self, seq: u16) {
        self.base_seq = seq as u32;
        self.max_seq = seq;
        self.bad_seq = RTP_SEQ_MOD + 1;
        self.cycles = 0;
        self.received = 0;
        self.received_prior = 0;
        self.expected_prior = 0;
        self.initialized = true;
    }

    /// update_seq() of Appendix A.1: whether the packet counts as a valid,
    /// in-sequence arrival. Jitter and loss only mean something once a
    /// source is no longer on probation.
    fn update_seq(&mut self, seq: u16) -> bool {
        let udelta = seq.wrapping_sub(self.max_seq);
        if self.probation > 0 {
            if seq == self.max_seq.wrapping_add(1) {
                self.probation -= 1;
                self.max_seq = seq;
                if self.probation == 0 {
                    self.init_seq(seq);
                    self.received += 1;
                    return true;
                }
            } else {
                self.probation = MIN_SEQUENTIAL - 1;
                self.max_seq = seq;
            }
            return false;
        }
        if !self.initialized {
            self.init_seq(seq);
        }
        if (udelta as u32) < MAX_DROPOUT {
            if seq < self.max_seq {
                self.cycles += RTP_SEQ_MOD;
            }
            self.max_seq = seq;
        } else if (udelta as u32) <= RTP_SEQ_MOD - MAX_MISORDER {
            // A large jump: a sequence restart (or a very old packet).
            if seq as u32 == self.bad_seq {
                self.init_seq(seq);
            } else {
                self.bad_seq = (seq as u32 + 1) & (RTP_SEQ_MOD - 1);
                return false;
            }
        }
        // else a duplicate or reorder inside the window: counted, not valid.
        self.received += 1;
        true
    }

    /// An RTP packet of this source arrived: its sequence number, its RTP
    /// timestamp and when it came, in the stream's clock (`arrival_ts` in
    /// RTP timestamp units). Updates loss and jitter (Appendix A.8).
    pub fn on_rtp(&mut self, seq: u16, rtp_ts: u32, arrival_ts: u32) {
        let valid = self.update_seq(seq);
        if self.probation > 0 {
            return;
        }
        // transit = arrival - timestamp, in RTP units, as signed so a
        // wrap of either clock still gives a small difference.
        let transit = arrival_ts.wrapping_sub(rtp_ts) as i32 as i64;
        if let Some(prev) = self.transit {
            let d = (transit - prev).unsigned_abs() as f64;
            self.jitter += (d - self.jitter) / 16.0;
        }
        self.transit = Some(transit);
        let _ = valid;
    }

    /// An SR of this source arrived at `at`: remember it for the LSR and
    /// DLSR of our next report (RFC 3550 6.4.1).
    pub fn on_sr(&mut self, ntp: u64, at: std::time::Instant) {
        self.last_sr_middle = ntp_middle(ntp);
        self.last_sr_at = Some(at);
    }

    /// Extended highest sequence number (cycles + highest seq).
    pub fn extended_max(&self) -> u32 {
        self.cycles + self.max_seq as u32
    }

    /// Cumulative packets lost (Appendix A.3), clamped to the signed 24-bit
    /// range the report block carries.
    pub fn cumulative_lost(&self) -> i32 {
        let expected = self.extended_max().wrapping_sub(self.base_seq).wrapping_add(1);
        let lost = expected as i64 - self.received as i64;
        lost.clamp(-0x80_0000, 0x7f_ffff) as i32
    }

    /// Interarrival jitter, rounded to the integer RTP units a report
    /// carries.
    pub fn jitter(&self) -> u32 {
        self.jitter as u32
    }

    /// The RTP packets that have arrived from this source.
    #[allow(dead_code)] // Read by report-block consumers; kept for the surface.
    pub fn received(&self) -> u32 {
        self.received
    }

    /// The fraction of packets lost since the last call, as the 8-bit
    /// fixed point of a report block, and advances the window (Appendix
    /// A.3). Call it once per report built.
    pub fn fraction_lost(&mut self) -> u8 {
        let expected = self.extended_max().wrapping_sub(self.base_seq).wrapping_add(1);
        let expected_interval = expected.wrapping_sub(self.expected_prior);
        let received_interval = self.received.wrapping_sub(self.received_prior);
        self.expected_prior = expected;
        self.received_prior = self.received;
        let lost_interval = expected_interval as i64 - received_interval as i64;
        if expected_interval == 0 || lost_interval <= 0 {
            0
        } else {
            ((lost_interval << 8) / expected_interval as i64) as u8
        }
    }

    /// A report block for this source as of now, for an RR or SR we send.
    /// `fraction_lost()` advances the loss window, so build at most one per
    /// reporting interval.
    pub fn report_block(&mut self, now: std::time::Instant) -> ReportBlock {
        let fraction_lost = self.fraction_lost();
        let dlsr = match self.last_sr_at {
            Some(at) => (now.saturating_duration_since(at).as_secs_f64() * 65536.0) as u32,
            None => 0,
        };
        ReportBlock {
            ssrc: self.ssrc,
            fraction_lost,
            cumulative_lost: self.cumulative_lost(),
            highest_seq: self.extended_max(),
            jitter: self.jitter(),
            lsr: self.last_sr_middle,
            dlsr: if self.last_sr_at.is_some() { dlsr } else { 0 },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 3550's clock rate for G.711, the default a test stream uses.
    const CLOCK: u32 = 8000;

    #[test]
    fn rr_round_trips() {
        let block = ReportBlock {
            ssrc: 0x1234_5678,
            fraction_lost: 25,
            cumulative_lost: -3,
            highest_seq: 0x0001_0042,
            jitter: 99,
            lsr: 0xaabb_ccdd,
            dlsr: 0x0000_8000,
        };
        let bytes = build_rr(0xdead_beef, std::slice::from_ref(&block));
        assert_eq!(bytes.len(), 8 + 24);
        match parse_compound(&bytes).as_slice() {
            [Packet::ReceiverReport { ssrc, reports }] => {
                assert_eq!(*ssrc, 0xdead_beef);
                assert_eq!(reports, &[block]);
            }
            other => panic!("not a single RR: {other:?}"),
        }
    }

    #[test]
    fn sr_round_trips_with_two_blocks() {
        let info = SenderInfo { ntp: 0x1122_3344_5566_7788, rtp_ts: 160000, packet_count: 1000, octet_count: 160000 };
        let blocks = [
            ReportBlock { ssrc: 1, fraction_lost: 0, cumulative_lost: 0, highest_seq: 500, jitter: 12, lsr: 1, dlsr: 2 },
            ReportBlock { ssrc: 2, fraction_lost: 128, cumulative_lost: 0x7f_ffff, highest_seq: 9, jitter: 0, lsr: 0, dlsr: 0 },
        ];
        let bytes = build_sr(0xcafe, &info, &blocks);
        match parse_compound(&bytes).as_slice() {
            [Packet::SenderReport { ssrc, info: got, reports }] => {
                assert_eq!(*ssrc, 0xcafe);
                assert_eq!(*got, info);
                assert_eq!(reports.as_slice(), &blocks);
            }
            other => panic!("not a single SR: {other:?}"),
        }
    }

    #[test]
    fn parses_a_compound_sr_sdes() {
        let info = SenderInfo { ntp: 1, rtp_ts: 2, packet_count: 3, octet_count: 4 };
        let mut compound = build_sr(7, &info, &[]);
        compound.extend_from_slice(&build_sdes_cname(7, b"sipp@host"));
        let parts = parse_compound(&compound);
        assert_eq!(parts.len(), 2);
        assert!(matches!(parts[0], Packet::SenderReport { ssrc: 7, .. }));
        match &parts[1] {
            Packet::SourceDescription { items } => {
                assert_eq!(items.len(), 1);
                assert_eq!(items[0].0, 7);
                assert_eq!(items[0].1, vec![(1u8, b"sipp@host".to_vec())]);
            }
            other => panic!("not SDES: {other:?}"),
        }
    }

    #[test]
    fn bye_with_reason_round_trips() {
        let mut bye = build_bye(0x42);
        // build_bye emits no reason; parse one hand-built with a reason.
        bye.clear();
        bye.extend_from_slice(&[0x81, BYE, 0, 2, 0, 0, 0, 0x42, 3, b'b', b'y', b'e']);
        match parse_compound(&bye).as_slice() {
            [Packet::Goodbye { ssrcs, reason }] => {
                assert_eq!(ssrcs, &[0x42]);
                assert_eq!(reason.as_deref(), Some(&b"bye"[..]));
            }
            other => panic!("not a BYE: {other:?}"),
        }
    }

    #[test]
    fn truncated_packet_yields_nothing() {
        assert!(parse_compound(&[0x80, SR, 0, 10, 1, 2]).is_empty());
        assert!(parse_compound(&[]).is_empty());
    }

    #[test]
    fn ignores_unknown_type_but_keeps_following() {
        let mut buf = vec![0x80, APP, 0, 1, 0, 0, 0, 0];
        buf.extend_from_slice(&build_rr(9, &[]));
        let parts = parse_compound(&buf);
        assert_eq!(parts.len(), 2);
        assert!(matches!(parts[0], Packet::Other { pt: APP }));
        assert!(matches!(parts[1], Packet::ReceiverReport { ssrc: 9, .. }));
    }

    /// Appendix A.1: a source becomes valid after MIN_SEQUENTIAL packets in
    /// a row, and a clean run then has no loss.
    #[test]
    fn no_loss_on_a_clean_run() {
        let mut s = Source::new(1);
        for seq in 1000u16..=1010 {
            s.on_rtp(seq, (seq as u32) * 160, (seq as u32) * 160);
        }
        assert_eq!(s.cumulative_lost(), 0);
        assert_eq!(s.fraction_lost(), 0);
    }

    #[test]
    fn counts_a_gap_as_loss() {
        let mut s = Source::new(1);
        // Two to leave probation, then skip 4000..4004 (5 packets).
        let seqs = [100u16, 101, 102, 103, 109, 110, 111];
        for seq in seqs {
            s.on_rtp(seq, seq as u32 * 160, seq as u32 * 160);
        }
        // base_seq 101 (set when probation ends), highest 111: expected 11,
        // received 6 (101,102,103,109,110,111) → 5 lost.
        assert_eq!(s.cumulative_lost(), 5);
        // Over the whole run: lost 5 of 11 expected → 5*256/11 = 116.
        assert_eq!(s.fraction_lost(), 116);
    }

    /// Appendix A.8: evenly spaced arrivals give zero jitter; a late packet
    /// raises it, matching the += (|D| - J)/16 recurrence.
    #[test]
    fn jitter_is_zero_when_evenly_spaced() {
        let mut s = Source::new(1);
        for i in 0..20u32 {
            // Arrival advances exactly with the timestamp: transit constant.
            s.on_rtp(1000 + i as u16, i * 160, i * 160);
        }
        assert_eq!(s.jitter(), 0);
    }

    #[test]
    fn jitter_rises_with_a_late_packet() {
        let mut s = Source::new(1);
        // Leave probation with two on-time packets.
        s.on_rtp(1000, 0, 0);
        s.on_rtp(1001, 160, 160);
        // A packet 160 units late: D = 160, J += 160/16 = 10.
        s.on_rtp(1002, 320, 480);
        assert_eq!(s.jitter(), 10);
    }

    #[test]
    fn round_trip_time_matches_the_worked_shape() {
        // SR sent at middle-NTP t, echoed with dlsr of half a second; our
        // clock has advanced one second: rtt = 1.0 - 0.5 = 0.5 s.
        let lsr = 0x0010_0000;
        let now = lsr + 0x0001_0000; // + 1.0 s in middle-32 units
        let dlsr = 0x0000_8000; // 0.5 s
        let rtt = round_trip_time(now, lsr, dlsr).unwrap();
        assert!((rtt - 0.5).abs() < 1e-6, "rtt was {rtt}");
        assert_eq!(round_trip_time(0, lsr, dlsr), None);
    }

    #[test]
    fn report_block_carries_lsr_from_a_received_sr() {
        let mut s = Source::new(0x99);
        for seq in 0u16..3 {
            s.on_rtp(seq, seq as u32 * 160, seq as u32 * 160);
        }
        let ntp = 0x1234_5678_9abc_def0u64;
        let base = std::time::Instant::now();
        s.on_sr(ntp, base);
        let rb = s.report_block(base + std::time::Duration::from_millis(500));
        assert_eq!(rb.ssrc, 0x99);
        assert_eq!(rb.lsr, ntp_middle(ntp));
        // DLSR ≈ 0.5 s = 0x8000 in 1/65536 units.
        assert!((rb.dlsr as i64 - 0x8000).abs() < 64, "dlsr was {:#x}", rb.dlsr);
        let _ = CLOCK;
    }
}
