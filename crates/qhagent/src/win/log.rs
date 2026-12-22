//! Log file of the service (a service has no console). `<config dir>\logs\qhagent.log`, rotated by
//! size: `qhagent.log.1` is the most recent of the old ones.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MAX_BYTES: u64 = 5 * 1024 * 1024;
const KEEP: u32 = 4;

struct Inner {
    path: PathBuf,
    max: u64,
    file: Option<File>,
    len: u64,
}

impl Inner {
    fn open(&mut self) -> io::Result<()> {
        let f = OpenOptions::new().create(true).append(true).open(&self.path)?;
        self.len = f.metadata()?.len();
        self.file = Some(f);
        Ok(())
    }
    fn numbered(&self, n: u32) -> PathBuf {
        let mut s = self.path.as_os_str().to_owned();
        s.push(format!(".{n}"));
        PathBuf::from(s)
    }
    fn rotate(&mut self) -> io::Result<()> {
        self.file = None; // an open file cannot be renamed
        let _ = std::fs::remove_file(self.numbered(KEEP));
        for n in (1..KEEP).rev() {
            let _ = std::fs::rename(self.numbered(n), self.numbered(n + 1));
        }
        let _ = std::fs::rename(&self.path, self.numbered(1));
        self.open()
    }
}

pub struct RotatingLog(Mutex<Inner>);

impl RotatingLog {
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::with_limit(path, MAX_BYTES)
    }
    fn with_limit(path: &Path, max: u64) -> io::Result<Self> {
        let mut i = Inner { path: path.to_path_buf(), max, file: None, len: 0 };
        i.open()?;
        Ok(Self(Mutex::new(i)))
    }
}

impl Write for &RotatingLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut i = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if i.len > 0 && i.len + buf.len() as u64 > i.max {
            i.rotate()?;
        }
        if i.file.is_none() {
            i.open()?;
        }
        i.file.as_mut().expect("just opened").write_all(buf)?;
        i.len += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_and_keeps_the_last_files() {
        let d = std::env::temp_dir().join(format!("qh-log-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("a.log");
        let l = RotatingLog::with_limit(&p, 10).unwrap();
        for n in 0..8 {
            (&l).write_all(format!("line-{n}\n").as_bytes()).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "line-7\n");
        assert_eq!(std::fs::read_to_string(d.join("a.log.1")).unwrap(), "line-6\n");
        assert_eq!(std::fs::read_to_string(d.join("a.log.4")).unwrap(), "line-3\n");
        assert!(!d.join("a.log.5").exists());
        drop(l);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
