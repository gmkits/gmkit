//! The sequence is shared by every type. A guessed handle of another kind
//! never aliases an entry here, even immediately after closing it.
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, RwLock};

static NEXT: AtomicI64 = AtomicI64::new(1);

pub(crate) struct Registry<T>(RwLock<BTreeMap<i64, Arc<T>>>);

impl<T> Registry<T> {
    pub(crate) const fn new() -> Self {
        Self(RwLock::new(BTreeMap::new()))
    }

    pub(crate) fn insert(&self, value: T) -> Option<i64> {
        // Refuse exhaustion rather than reuse even a very old id.
        let id = NEXT
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .ok()?;
        self.0.write().ok()?.insert(id, Arc::new(value));
        Some(id)
    }

    pub(crate) fn get(&self, id: i64) -> Option<Arc<T>> {
        self.0.read().ok()?.get(&id).cloned()
    }

    pub(crate) fn remove(&self, id: i64) {
        if let Ok(mut entries) = self.0.write() {
            // Release the lock before running Drop. Outstanding users hold
            // their own Arc and can finish even after a concurrent free.
            let retired = entries.remove(&id);
            drop(entries);
            drop(retired);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    struct Tracked(Arc<AtomicBool>);

    impl Drop for Tracked {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[test]
    fn ids_are_global_and_never_recycled() {
        let left = Registry::new();
        let right = Registry::new();
        let one = left.insert(11).unwrap();
        let two = right.insert(22).unwrap();
        assert!(one > 0 && two > one);
        assert!(right.get(one).is_none());
        left.remove(two);
        left.remove(0);
        left.remove(-1);
        left.remove(one);
        left.remove(one);
        assert_eq!(*right.get(two).unwrap(), 22);
        assert!(left.insert(33).unwrap() > two);
        assert!(left.get(one).is_none());
    }

    #[test]
    fn closing_preserves_in_flight_value_until_last_user_exits() {
        let dropped = Arc::new(AtomicBool::new(false));
        let registry = Registry::new();
        let id = registry.insert(Tracked(dropped.clone())).unwrap();
        let lease = registry.get(id).unwrap();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| registry.remove(id));
            }
        });
        assert!(registry.get(id).is_none());
        assert!(!dropped.load(Ordering::Acquire));
        drop(lease);
        assert!(dropped.load(Ordering::Acquire));
    }
}
