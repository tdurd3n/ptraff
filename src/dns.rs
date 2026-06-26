// Non-blocking reverse-DNS cache.
//
// lookup() never blocks the UI: a miss enqueues the address for a small pool
// of worker threads and returns None; rows show the bare IP until a name
// lands in the cache. Failed lookups are cached as None so they are not
// retried every frame.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;

const WORKERS: usize = 3;

pub struct Resolver {
    cache: Arc<Mutex<HashMap<IpAddr, Option<String>>>>,
    pending: Arc<Mutex<HashSet<IpAddr>>>,
    tx: Option<mpsc::Sender<IpAddr>>,
}

impl Resolver {
    pub fn new(enabled: bool) -> Self {
        let cache: Arc<Mutex<HashMap<IpAddr, Option<String>>>> = Arc::default();
        let pending: Arc<Mutex<HashSet<IpAddr>>> = Arc::default();
        if !enabled {
            return Self {
                cache,
                pending,
                tx: None,
            };
        }
        let (tx, rx) = mpsc::channel::<IpAddr>();
        let rx = Arc::new(Mutex::new(rx));
        for _ in 0..WORKERS {
            let rx = Arc::clone(&rx);
            let cache = Arc::clone(&cache);
            let pending = Arc::clone(&pending);
            thread::spawn(move || {
                loop {
                    // Hold the lock only for the recv handoff; the (possibly
                    // slow, blocking) getnameinfo call runs unlocked.
                    let ip = match rx.lock() {
                        Ok(guard) => match guard.recv() {
                            Ok(ip) => ip,
                            Err(_) => return, // resolver dropped
                        },
                        Err(_) => return,
                    };
                    let name = dns_lookup::lookup_addr(&ip)
                        .ok()
                        .filter(|n| !n.is_empty() && *n != ip.to_string());
                    if let Ok(mut c) = cache.lock() {
                        c.insert(ip, name);
                    }
                    if let Ok(mut p) = pending.lock() {
                        p.remove(&ip);
                    }
                }
            });
        }
        Self {
            cache,
            pending,
            tx: Some(tx),
        }
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        if let Ok(cache) = self.cache.lock()
            && let Some(v) = cache.get(&ip)
        {
            return v.clone();
        }
        if let Some(tx) = &self.tx
            && let Ok(mut p) = self.pending.lock()
            && p.insert(ip)
        {
            let _ = tx.send(ip);
        }
        None
    }
}
