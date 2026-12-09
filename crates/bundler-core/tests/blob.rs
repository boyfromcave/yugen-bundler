//! The proof blob store (docs/arrival-path.md §2): keys, bounds, crash safety, checks on read, sweep.

use bundler_core::blob::{blob_key, key_hex, sweep, BlobError, BlobStore, DiskBlobStore, MemBlobStore};
use std::collections::HashSet;
use std::time::Duration;

fn tmpdir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("yb-blob-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn stores(name: &str, cap: u64) -> Vec<Box<dyn BlobStore>> {
    vec![Box::new(DiskBlobStore::open(tmpdir(name), cap).unwrap()), Box::new(MemBlobStore::new(cap))]
}

#[test]
fn put_get_by_content_hash() {
    for s in stores("putget", 1 << 20) {
        let a = vec![7u8; 1000];
        let k = s.put(&a).unwrap();
        assert_eq!(k, blob_key(&a));
        assert!(s.contains(&k));
        assert_eq!(s.get(&k).unwrap().unwrap(), a);
        // Idempotent: the same bytes again store nothing more.
        assert_eq!(s.put(&a).unwrap(), k);
        assert_eq!(s.usage().blobs, 1);
        assert_eq!(s.usage().bytes, 1000);
        assert!(s.get(&[0u8; 32]).unwrap().is_none());
        s.remove(&k).unwrap();
        s.remove(&k).unwrap();
        assert!(s.get(&k).unwrap().is_none());
        assert_eq!(s.usage().bytes, 0);
    }
}

#[test]
fn bounded_size_refuses_and_stores_nothing() {
    for s in stores("full", 2500) {
        s.put(&[1u8; 1000]).unwrap();
        s.put(&[2u8; 1000]).unwrap();
        assert!(matches!(s.put(&[3u8; 1000]), Err(BlobError::Full)));
        assert!(!s.contains(&blob_key(&[3u8; 1000])));
        assert_eq!(s.usage().bytes, 2000);
        // Room again after a removal.
        s.remove(&blob_key(&[1u8; 1000])).unwrap();
        s.put(&[3u8; 1000]).unwrap();
    }
}

#[test]
fn disk_read_checks_content_against_key() {
    let dir = tmpdir("corrupt");
    let s = DiskBlobStore::open(&dir, 1 << 20).unwrap();
    let k = s.put(&[9u8; 4096]).unwrap();
    let h = key_hex(&k);
    let path = dir.join(&h[..2]).join(&h);
    let mut b = std::fs::read(&path).unwrap();
    b[100] ^= 1;
    std::fs::write(&path, &b).unwrap();
    assert!(matches!(s.get(&k), Err(BlobError::Corrupt)));
    // The damaged blob is gone, never served.
    assert!(!s.contains(&k));
    assert!(s.get(&k).unwrap().is_none());
}

#[test]
fn disk_crash_leftovers_and_reopen() {
    let dir = tmpdir("reopen");
    let k = {
        let s = DiskBlobStore::open(&dir, 1 << 20).unwrap();
        s.put(&[5u8; 3000]).unwrap()
    };
    // A write a crash interrupted: a temporary file, never renamed.
    let h = key_hex(&blob_key(b"partial"));
    std::fs::create_dir_all(dir.join(&h[..2])).unwrap();
    let tmp = dir.join(&h[..2]).join(format!("{h}.1.1.tmp"));
    std::fs::write(&tmp, b"part").unwrap();
    let s = DiskBlobStore::open(&dir, 1 << 20).unwrap();
    assert!(!tmp.exists());
    assert_eq!(s.usage().blobs, 1);
    assert_eq!(s.usage().bytes, 3000);
    assert_eq!(s.get(&k).unwrap().unwrap(), vec![5u8; 3000]);
}

#[test]
fn concurrent_puts_of_one_key() {
    let s = std::sync::Arc::new(DiskBlobStore::open(tmpdir("race"), 1 << 24).unwrap());
    let hs: Vec<_> = (0..8).map(|_| { let s = s.clone(); std::thread::spawn(move || s.put(&[4u8; 100_000]).unwrap()) }).collect();
    let ks: HashSet<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(ks.len(), 1);
    assert_eq!(s.usage().bytes, 100_000);
    assert_eq!(s.get(ks.iter().next().unwrap()).unwrap().unwrap().len(), 100_000);
}

#[test]
fn sweep_removes_unreferenced_after_grace() {
    for s in stores("sweep", 1 << 20) {
        let live = s.put(&[1u8; 10]).unwrap();
        let dead = s.put(&[2u8; 10]).unwrap();
        let keep: HashSet<_> = [live].into_iter().collect();
        // Younger than the grace: kept (an intake may not have handed it on yet).
        assert_eq!(sweep(&*s, &keep, Duration::from_secs(60)), 0);
        // A put of a held key restarts its grace.
        std::thread::sleep(Duration::from_millis(30));
        s.put(&[2u8; 10]).unwrap();
        assert_eq!(sweep(&*s, &keep, Duration::from_millis(20)), 0);
        assert_eq!(sweep(&*s, &keep, Duration::ZERO), 1);
        assert!(s.contains(&live));
        assert!(!s.contains(&dead));
    }
}
