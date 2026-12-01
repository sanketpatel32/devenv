//! Ordering support for terminal query replies.
//!
//! The shell mux forwards some child-originated queries to the physical
//! terminal while answering a small set of other queries itself from the
//! virtual terminal. This module preserves the child-visible order of those
//! two reply streams.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Upper bound for waiting on a physical-terminal OSC colour reply before
/// releasing locally generated replies. This is intentionally much shorter
/// than the multi-second input timeout used by terminal colour probing
/// libraries, so a terminal that never answers OSC colour queries still
/// receives the follow-up CPR/DSR reply promptly.
const OSC_COLOR_REPLY_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Debug)]
struct OutstandingOscQuery {
    deadline: Instant,
}

/// Tracks physical-terminal OSC colour queries whose replies must reach the
/// child before later virtual-terminal replies.
pub struct TerminalQueryOrder {
    outstanding: VecDeque<OutstandingOscQuery>,
    queued_virtual_replies: Vec<u8>,
    reply_scanner: OscColorReplyScanner,
    timeout: Duration,
}

impl TerminalQueryOrder {
    pub fn new() -> Self {
        Self::with_timeout(OSC_COLOR_REPLY_TIMEOUT)
    }

    fn with_timeout(timeout: Duration) -> Self {
        Self {
            outstanding: VecDeque::new(),
            queued_virtual_replies: Vec::new(),
            reply_scanner: OscColorReplyScanner::new(),
            timeout,
        }
    }

    /// Record an OSC sequence forwarded to the physical terminal. Returns
    /// whether it is a colour query whose reply ordering must be preserved.
    pub fn record_forwarded_osc(&mut self, raw_bytes: &[u8], now: Instant) -> bool {
        if !is_osc_color_query(raw_bytes) {
            return false;
        }
        self.outstanding.push_back(OutstandingOscQuery {
            deadline: now + self.timeout,
        });
        true
    }

    pub fn has_unanswered_queries(&self) -> bool {
        !self.outstanding.is_empty()
    }

    /// Queue reply bytes generated from the virtual terminal. They become
    /// visible to the child only when no earlier physical query is still
    /// awaiting a reply.
    pub fn enqueue_virtual_replies(&mut self, bytes: &[u8]) {
        self.queued_virtual_replies.extend_from_slice(bytes);
    }

    /// Drain virtual replies if all earlier physical-terminal queries have
    /// been answered or have expired.
    pub fn drain_released_virtual_replies(&mut self) -> Vec<u8> {
        if self.has_unanswered_queries() {
            return Vec::new();
        }
        std::mem::take(&mut self.queued_virtual_replies)
    }

    /// Scan host stdin for complete OSC colour replies. Input is passed
    /// through unchanged; the scanner only counts replies and consumes the
    /// matching outstanding queries in FIFO order. Returns the number of
    /// completed colour replies in this chunk.
    pub fn scan_stdin(&mut self, data: &[u8]) -> usize {
        let mut completed = 0;
        for payload in self.reply_scanner.scan(data) {
            if is_osc_color_reply_payload(&payload) {
                completed += 1;
                self.outstanding.pop_front();
            }
        }
        completed
    }

    /// Expire unanswered physical queries. Returns true when at least one
    /// query timed out.
    pub fn expire_unanswered(&mut self, now: Instant) -> bool {
        let before = self.outstanding.len();
        while self
            .outstanding
            .front()
            .is_some_and(|query| query.deadline <= now)
        {
            self.outstanding.pop_front();
        }
        self.outstanding.len() != before
    }

    /// Duration until the oldest outstanding query should expire.
    pub fn timeout_remaining(&self, now: Instant) -> Option<Duration> {
        self.outstanding.front().map(|query| {
            query
                .deadline
                .checked_duration_since(now)
                .unwrap_or(Duration::ZERO)
        })
    }
}

impl Default for TerminalQueryOrder {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract the payload of a complete OSC sequence terminated by BEL or ST.
fn osc_payload(raw_bytes: &[u8]) -> Option<&[u8]> {
    let body = raw_bytes.strip_prefix(b"\x1b]")?;
    if let Some(payload) = body.strip_suffix(b"\x07") {
        return Some(payload);
    }
    body.strip_suffix(b"\x1b\\")
}

fn is_osc_color_query(raw_bytes: &[u8]) -> bool {
    matches!(osc_payload(raw_bytes), Some(b"10;?" | b"11;?"))
}

fn is_osc_color_reply_payload(payload: &[u8]) -> bool {
    let Some(separator) = payload.iter().position(|&byte| byte == b';') else {
        return false;
    };
    let code = &payload[..separator];
    let colour = &payload[separator + 1..];
    if !matches!(code, b"10" | b"11") {
        return false;
    }

    let Some(rgb) = colour.strip_prefix(b"rgb:") else {
        return false;
    };
    let mut channels = rgb.split(|&byte| byte == b'/');
    let valid_channel = |channel: Option<&[u8]>| {
        channel.is_some_and(|channel| {
            (1..=4).contains(&channel.len()) && channel.iter().all(u8::is_ascii_hexdigit)
        })
    };
    valid_channel(channels.next())
        && valid_channel(channels.next())
        && valid_channel(channels.next())
        && channels.next().is_none()
}

/// Incremental scanner for OSC strings in host stdin. It recognises both BEL
/// and ST terminators and returns each complete payload without altering the
/// input stream.
struct OscColorReplyScanner {
    state: OscInputState,
    payload: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OscInputState {
    Ground,
    Esc,
    Osc,
    OscEsc,
}

impl OscColorReplyScanner {
    const MAX_PAYLOAD: usize = 1024;

    fn new() -> Self {
        Self {
            state: OscInputState::Ground,
            payload: Vec::new(),
        }
    }

    fn scan(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        let mut complete = Vec::new();
        for &byte in data {
            match self.state {
                OscInputState::Ground => {
                    if byte == 0x1b {
                        self.state = OscInputState::Esc;
                    }
                }
                OscInputState::Esc => {
                    if byte == b']' {
                        self.payload.clear();
                        self.state = OscInputState::Osc;
                    } else if byte != 0x1b {
                        self.state = OscInputState::Ground;
                    }
                }
                OscInputState::Osc => match byte {
                    0x07 => {
                        complete.push(std::mem::take(&mut self.payload));
                        self.state = OscInputState::Ground;
                    }
                    0x1b => {
                        self.state = OscInputState::OscEsc;
                    }
                    0x00..=0x06 | 0x08..=0x1f | 0x7f => {
                        self.payload.clear();
                        self.state = OscInputState::Ground;
                    }
                    _ => {
                        if self.payload.len() < Self::MAX_PAYLOAD {
                            self.payload.push(byte);
                        } else {
                            self.payload.clear();
                            self.state = OscInputState::Ground;
                        }
                    }
                },
                OscInputState::OscEsc => {
                    if byte == b'\\' {
                        complete.push(std::mem::take(&mut self.payload));
                        self.state = OscInputState::Ground;
                    } else {
                        self.payload.clear();
                        self.state = if byte == 0x1b {
                            OscInputState::Esc
                        } else {
                            OscInputState::Ground
                        };
                    }
                }
            }
        }
        complete
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::escape::{EscapeScanner, SequenceEvent, VirtualTerminalQuery};

    const OSC_QUERY: &[u8] = b"\x1b]11;?\x1b\\";
    const OSC_REPLY: &[u8] = b"\x1b]11;rgb:0000/0000/0000\x1b\\";
    const CPR_REPLY: &[u8] = b"\x1b[3;4R";

    #[test]
    fn osc11_then_csi6n_child_sees_osc_reply_before_cpr() {
        let mut order = TerminalQueryOrder::new();
        let now = Instant::now();
        let events = EscapeScanner::new().scan(b"\x1b]11;?\x1b\\\x1b[6n");

        assert_eq!(events.len(), 2);
        for event in events {
            match event {
                SequenceEvent::Osc(event) => {
                    assert!(order.record_forwarded_osc(&event.raw_bytes, now));
                }
                SequenceEvent::VirtualTerminalQuery(VirtualTerminalQuery::DeviceStatus) => {
                    // libghostty-vt answers DSR/CPR synchronously from the
                    // virtual terminal. Regardless of that fast local answer,
                    // it remains behind the physical OSC reply it followed.
                    order.enqueue_virtual_replies(CPR_REPLY);
                }
                other => panic!("unexpected event in terminal probe: {other:?}"),
            }
        }
        assert!(
            order.drain_released_virtual_replies().is_empty(),
            "virtual CPR must wait for the earlier OSC query reply"
        );

        assert_eq!(order.scan_stdin(OSC_REPLY), 1);
        assert_eq!(order.drain_released_virtual_replies(), CPR_REPLY);
    }

    #[test]
    fn no_osc_reply_still_releases_cpr_after_timeout() {
        let mut order = TerminalQueryOrder::with_timeout(Duration::from_millis(10));
        let start = Instant::now();

        assert!(order.record_forwarded_osc(OSC_QUERY, start));
        order.enqueue_virtual_replies(CPR_REPLY);
        assert!(order.timeout_remaining(start).is_some());
        assert!(!order.expire_unanswered(start + Duration::from_millis(9)));
        assert!(order.drain_released_virtual_replies().is_empty());

        assert!(order.expire_unanswered(start + Duration::from_millis(10)));
        assert_eq!(order.drain_released_virtual_replies(), CPR_REPLY);
    }

    #[test]
    fn non_query_osc_does_not_delay_virtual_replies() {
        let mut order = TerminalQueryOrder::new();
        assert!(!order.record_forwarded_osc(b"\x1b]0;title\x07", Instant::now()));
        order.enqueue_virtual_replies(CPR_REPLY);
        assert_eq!(order.drain_released_virtual_replies(), CPR_REPLY);
    }

    #[test]
    fn osc_reply_scanner_accepts_bel_and_split_st_responses() {
        let mut order = TerminalQueryOrder::new();
        let now = Instant::now();
        assert!(order.record_forwarded_osc(b"\x1b]10;?\x07", now));
        assert!(order.record_forwarded_osc(OSC_QUERY, now));

        assert_eq!(order.scan_stdin(b"prefix\x1b]10;rgb:1111/1111/1111\x07"), 1);
        assert_eq!(order.scan_stdin(b"\x1b]11;rgb:0000/"), 0);
        assert_eq!(order.scan_stdin(b"0000/0000\x1b"), 0);
        assert_eq!(order.scan_stdin(b"\\suffix"), 1);
        assert!(!order.has_unanswered_queries());
    }

    #[test]
    fn unrelated_input_does_not_answer_osc_query() {
        let mut order = TerminalQueryOrder::new();
        assert!(order.record_forwarded_osc(OSC_QUERY, Instant::now()));

        assert_eq!(order.scan_stdin(b"\x1b[3;4R\x1bOA"), 0);
        assert_eq!(order.scan_stdin(b"\x1b]11;not-a-colour\x1b\\"), 0);
        assert!(order.has_unanswered_queries());
    }

    #[test]
    fn replies_complete_multiple_queries_in_order() {
        let mut order = TerminalQueryOrder::new();
        let now = Instant::now();
        assert!(order.record_forwarded_osc(b"\x1b]10;?\x07", now));
        assert!(order.record_forwarded_osc(OSC_QUERY, now));
        order.enqueue_virtual_replies(CPR_REPLY);

        assert_eq!(
            order.scan_stdin(b"\x1b]10;rgb:ffff/ffff/ffff\x07\x1b]11;rgb:0000/0000/0000\x07"),
            2
        );
        assert_eq!(order.drain_released_virtual_replies(), CPR_REPLY);
    }
}
