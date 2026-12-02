//! In-memory full-duplex pipes for ACP tests. Not used in production.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::mpsc::{self, Receiver, Sender};

pub struct ChanReader {
    rx: Receiver<Vec<u8>>,
    buf: VecDeque<u8>,
}

pub struct ChanWriter {
    tx: Sender<Vec<u8>>,
}

/// Two endpoints. What one side writes, the other side reads.
pub fn duplex() -> ((ChanReader, ChanWriter), (ChanReader, ChanWriter)) {
    let (a_tx, a_rx) = mpsc::channel();
    let (b_tx, b_rx) = mpsc::channel();
    (
        (
            ChanReader {
                rx: a_rx,
                buf: VecDeque::new(),
            },
            ChanWriter { tx: b_tx },
        ),
        (
            ChanReader {
                rx: b_rx,
                buf: VecDeque::new(),
            },
            ChanWriter { tx: a_tx },
        ),
    )
}

impl Read for ChanReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.buf.is_empty() {
            match self.rx.recv() {
                Ok(chunk) => self.buf.extend(chunk),
                Err(_) => return Ok(0),
            }
        }
        let n = out.len().min(self.buf.len());
        for byte in out.iter_mut().take(n) {
            *byte = self.buf.pop_front().expect("len checked");
        }
        Ok(n)
    }
}

impl Write for ChanWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.tx
            .send(data.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "peer dropped"))?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
