//! Bounded request readers shared by the catalog and shard listeners.
//! A permit starts at accept, so queueing and TLS consume the same time budget as
//! the first request. Only complete requests are sent to the consensus pool.

use std::collections::BTreeMap;
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

struct Slot {
    origin: IpAddr,
    socket: TcpStream,
    // None while processing an accepted request. Never interrupt a dispatch to
    // admit another socket, including one behind the same NAT.
    deadline: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct Admission {
    slots: Mutex<BTreeMap<u64, Slot>>,
    sequence: AtomicU64,
    rejected: AtomicU64,
    timed_out: AtomicU64,
}

pub(crate) struct Permit {
    owner: Arc<Admission>,
    id: u64,
    pub(crate) deadline: Instant,
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Ok(mut slots) = self.owner.slots.lock() {
            slots.remove(&self.id);
        }
    }
}

impl Permit {
    // A worker may finish reading just as the listener expires or evicts a slot.
    // Fence dispatch under the same lock, even when all bytes were buffered.
    pub(crate) fn complete(&self) -> bool {
        let Ok(mut slots) = self.owner.slots.lock() else {
            return false;
        };
        let Some(slot) = slots.get_mut(&self.id) else {
            return false;
        };
        if Instant::now() >= self.deadline {
            self.owner.timed_out.fetch_add(1, Ordering::Relaxed);
            slots.remove(&self.id);
            return false;
        }
        slot.deadline = None;
        true
    }

    pub(crate) fn next_request(&mut self, budget: Duration) -> bool {
        let Ok(mut slots) = self.owner.slots.lock() else {
            return false;
        };
        let Some(slot) = slots.get_mut(&self.id) else {
            return false;
        };
        self.deadline = Instant::now() + budget;
        slot.deadline = Some(self.deadline);
        true
    }

    pub(crate) fn reject(&self) {
        if let Ok(mut slots) = self.owner.slots.lock()
            && slots.remove(&self.id).is_some()
        {
            let metric = if Instant::now() >= self.deadline {
                &self.owner.timed_out
            } else {
                &self.owner.rejected
            };
            metric.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(crate) struct Readers {
    admission: Arc<Admission>,
    sender: mpsc::SyncSender<(TcpStream, Permit)>,
    capacity: usize,
    budget: Duration,
}

impl Admission {
    pub(crate) fn counts(&self) -> (usize, u64, u64) {
        (
            self.slots.lock().map_or(0, |s| s.len()),
            self.rejected.load(Ordering::Relaxed),
            self.timed_out.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn readers(
        self: &Arc<Self>,
        capacity: usize,
        budget: Duration,
        joins: &mut Vec<thread::JoinHandle<()>>,
        read: impl Fn(TcpStream, Permit) + Send + Sync + 'static,
    ) -> Readers {
        let (sender, receiver) = mpsc::sync_channel::<(TcpStream, Permit)>(capacity * 2);
        let receiver = Arc::new(Mutex::new(receiver));
        let read = Arc::new(read);
        for _ in 0..capacity {
            let rx = receiver.clone();
            let read = read.clone();
            joins.push(thread::spawn(move || {
                loop {
                    let item = {
                        let Ok(queue) = rx.lock() else { break };
                        queue.recv()
                    };
                    let Ok((socket, permit)) = item else { break };
                    if Instant::now() >= permit.deadline {
                        permit.reject();
                        continue;
                    }
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        read(socket, permit);
                    }));
                }
            }));
        }
        Readers {
            admission: self.clone(),
            sender,
            capacity,
            budget,
        }
    }
}

impl Readers {
    pub(crate) fn submit(&self, socket: TcpStream, origin: IpAddr) {
        let deadline = Instant::now() + self.budget;
        let Ok(watch) = socket.try_clone() else {
            self.admission.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Ok(mut slots) = self.admission.slots.lock() else {
            return;
        };
        let origin = origin.to_canonical();
        let at_limit = slots.values().filter(|s| s.origin == origin).count() >= self.capacity / 2;
        if at_limit || slots.len() >= self.capacity {
            // Rotate the oldest unfinished request. A stream of idle sockets
            // must not lock out a peer sharing a source address. An origin at
            // its own limit can only reclaim one of its own slots.
            self.admission.rejected.fetch_add(1, Ordering::Relaxed);
            let Some((&oldest, _)) = slots
                .iter()
                .find(|(_, slot)| slot.deadline.is_some() && (!at_limit || slot.origin == origin))
            else {
                return;
            };
            if let Some(slot) = slots.remove(&oldest) {
                let _ = slot.socket.shutdown(Shutdown::Both);
            }
        }
        let id = self.admission.sequence.fetch_add(1, Ordering::Relaxed);
        slots.insert(
            id,
            Slot {
                origin,
                socket: watch,
                deadline: Some(deadline),
            },
        );
        drop(slots);
        let permit = Permit {
            owner: self.admission.clone(),
            id,
            deadline,
        };
        if let Err(err) = self.sender.try_send((socket, permit)) {
            let (_, permit) = match err {
                mpsc::TrySendError::Full(pair) | mpsc::TrySendError::Disconnected(pair) => pair,
            };
            permit.reject();
        }
    }

    // Socket timeouts alone start over on partial reads, including inside TLS.
    // The nonblocking accept loop also runs this sweep between accepts.
    pub(crate) fn expire(&self) {
        let now = Instant::now();
        if let Ok(mut slots) = self.admission.slots.lock() {
            slots.retain(|_, slot| {
                if slot.deadline.is_some_and(|d| now >= d) {
                    let _ = slot.socket.shutdown(Shutdown::Both);
                    self.admission.timed_out.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                true
            });
        }
    }
}

impl Drop for Readers {
    fn drop(&mut self) {
        if let Ok(mut slots) = self.admission.slots.lock() {
            for slot in slots.values() {
                if slot.deadline.is_some() {
                    let _ = slot.socket.shutdown(Shutdown::Both);
                }
            }
            slots.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    #[test]
    fn admission_expires_partial_reads_and_does_not_evict_dispatch() {
        let admission = Arc::new(Admission::default());
        let mut joins = Vec::new();
        let (done, completions) = mpsc::channel();
        let (started, reading) = mpsc::channel();
        let readers = admission.readers(
            4,
            Duration::from_secs(5),
            &mut joins,
            move |mut socket, permit| {
                started.send(()).unwrap();
                let mut byte = [0; 1];
                let _ = socket.read_exact(&mut byte);
                let _ = done.send(permit.complete());
            },
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peers = Vec::new();
        for n in [1, 1, 2, 3, 4] {
            peers.push(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
            let (socket, _) = listener.accept().unwrap();
            readers.submit(socket, IpAddr::from([192, 0, 2, n]));
            reading.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        assert_eq!(admission.counts(), (4, 1, 0));
        // Advance only the test's watch deadlines. Keep one dispatch active.
        {
            let mut slots = admission.slots.lock().unwrap();
            for (idx, slot) in slots.values_mut().enumerate() {
                slot.deadline = (idx != 0).then(Instant::now);
            }
        }
        readers.expire();
        assert_eq!(admission.counts(), (1, 1, 3));
        for _ in 0..4 {
            assert!(!completions.recv_timeout(Duration::from_secs(2)).unwrap());
        }
        drop(peers);
        drop(readers);
        for join in joins {
            join.join().unwrap();
        }
        assert_eq!(admission.counts().0, 0);
    }
}
