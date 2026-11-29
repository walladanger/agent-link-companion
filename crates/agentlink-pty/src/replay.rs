//! Per-runtime replay buffer.
//!
//! Limits match WP-04 (10_000 frames or 20 MB). Disk spill stays in the
//! gateway; this buffer drops the oldest frame when a limit is exceeded.

use std::collections::VecDeque;

use crate::protocol_shim::HubToPhone;

pub const DEFAULT_MAX_FRAMES: usize = 10_000;
pub const DEFAULT_MAX_BYTES: usize = 20 * 1024 * 1024;

#[derive(Debug)]
pub struct ReplayBuffer {
    frames: VecDeque<Stored>,
    bytes: usize,
    max_frames: usize,
    max_bytes: usize,
}

#[derive(Debug)]
struct Stored {
    frame: HubToPhone,
    size: usize,
}

impl ReplayBuffer {
    pub fn new(max_frames: usize, max_bytes: usize) -> Self {
        Self {
            frames: VecDeque::new(),
            bytes: 0,
            max_frames: max_frames.max(1),
            max_bytes: max_bytes.max(1),
        }
    }

    pub fn push(&mut self, frame: HubToPhone) {
        let size = serde_json::to_vec(&frame).map(|v| v.len()).unwrap_or(0);
        self.bytes = self.bytes.saturating_add(size);
        self.frames.push_back(Stored { frame, size });
        self.trim();
    }

    /// Drop frames with `seq <= ack`, as the phone's ack frame asks.
    pub fn ack(&mut self, ack: u64) {
        while self
            .frames
            .front()
            .map(|f| f.frame.seq() <= ack)
            .unwrap_or(false)
        {
            if let Some(old) = self.frames.pop_front() {
                self.bytes = self.bytes.saturating_sub(old.size);
            }
        }
    }

    /// Frames with `seq > after_seq`, in order. `afterSeq` on the WebSocket is exclusive.
    pub fn after(&self, after_seq: u64) -> Vec<HubToPhone> {
        self.frames
            .iter()
            .filter(|f| f.frame.seq() > after_seq)
            .map(|f| f.frame.clone())
            .collect()
    }

    pub fn len(&self) -> usize {
        self.frames.len()
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    fn trim(&mut self) {
        while self.frames.len() > self.max_frames || self.bytes > self.max_bytes {
            if self.frames.len() <= 1 && self.bytes > self.max_bytes {
                // A single oversized frame is kept so the phone still sees the latest byte.
                break;
            }
            if let Some(old) = self.frames.pop_front() {
                self.bytes = self.bytes.saturating_sub(old.size);
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pty(seq: u64) -> HubToPhone {
        HubToPhone::Pty {
            seq,
            data: "eA==".into(),
        }
    }

    #[test]
    fn after_seq_is_exclusive_and_ack_trims() {
        let mut buf = ReplayBuffer::new(10, 10_000);
        buf.push(pty(1));
        buf.push(pty(2));
        buf.push(pty(3));
        let replay = buf.after(1);
        assert_eq!(replay.len(), 2);
        assert_eq!(replay[0].seq(), 2);
        buf.ack(2);
        assert_eq!(buf.after(0).len(), 1);
        assert_eq!(buf.after(0)[0].seq(), 3);
    }

    #[test]
    fn drops_oldest_when_frame_cap_hits() {
        let mut buf = ReplayBuffer::new(2, 10_000);
        buf.push(pty(1));
        buf.push(pty(2));
        buf.push(pty(3));
        let all = buf.after(0);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].seq(), 2);
        assert_eq!(all[1].seq(), 3);
    }
}
