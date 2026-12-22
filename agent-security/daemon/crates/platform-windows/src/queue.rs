//! Bounded handoff from the ETW callback to the monitor loop.

use std::collections::VecDeque;
use std::sync::Mutex;

pub const EVENT_QUEUE_CAP: usize = 8192;
pub const POLL_BATCH: usize = 256;

#[derive(Debug)]
pub struct BoundedQueue<T> {
    inner: Mutex<VecDeque<T>>,
    cap: usize,
}

impl<T> BoundedQueue<T> {
    pub fn new(cap: usize) -> Self {
        BoundedQueue {
            inner: Mutex::new(VecDeque::new()),
            cap,
        }
    }

    /// Push an item. Returns false when the queue is full and the item was dropped.
    pub fn push(&self, item: T) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        if guard.len() >= self.cap {
            return false;
        }
        guard.push_back(item);
        true
    }

    pub fn pop_batch(&self, limit: usize) -> Vec<T> {
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        let n = limit.min(guard.len());
        guard.drain(..n).collect()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_queue_drops_and_reports_loss() {
        let q = BoundedQueue::new(2);
        assert!(q.push(1));
        assert!(q.push(2));
        assert!(!q.push(3));
        assert_eq!(q.pop_batch(8), vec![1, 2]);
    }
}
