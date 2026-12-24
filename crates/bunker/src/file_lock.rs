//! Exclusive advisory file locks released explicitly when the guard drops.
//!
//! Closing the file is not enough. On Unix a lock belongs to the open file
//! description, which a child forked by any other thread shares until it execs.
//! Dropping only our descriptor in that window leaves the lock held, and the next
//! open fails as busy with no real contender. An explicit unlock releases the
//! description itself, whoever else still references it.
use std::{
    fs::File,
    io,
    time::{Duration, Instant},
};

const RETRY_INTERVAL: Duration = Duration::from_millis(25);

#[derive(Debug)]
pub(crate) struct FileLock(File);

impl FileLock {
    pub(crate) fn try_exclusive(file: File) -> io::Result<Self> {
        Self::try_exclusive_for(file, Duration::ZERO)
    }

    /// Retries until `wait` elapses, then returns the last lock error.
    pub(crate) fn try_exclusive_for(file: File, wait: Duration) -> io::Result<Self> {
        let deadline = Instant::now() + wait;
        loop {
            match fs2::FileExt::try_lock_exclusive(&file) {
                Ok(()) => return Ok(Self(file)),
                Err(_) if Instant::now() < deadline => std::thread::sleep(RETRY_INTERVAL),
                Err(error) => return Err(error),
            }
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Closing the file remains the fallback if the explicit unlock fails.
        let _ = fs2::FileExt::unlock(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(path: &std::path::Path) -> File {
        File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .unwrap()
    }

    #[test]
    fn dropping_the_guard_releases_a_lock_still_referenced_by_a_duplicate() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lock");
        let file = open(&path);
        // Shares the open file description, as a forked child does before exec.
        let inherited = file.try_clone().unwrap();
        let lock = FileLock::try_exclusive(file).unwrap();
        assert!(FileLock::try_exclusive(open(&path)).is_err());
        drop(lock);
        FileLock::try_exclusive(open(&path)).unwrap();
        drop(inherited);
    }
}
