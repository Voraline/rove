//! envdeep: trace "deep" keeps its stream on disk. The engine hands over full chunks of whole
//! records (vm_envlog_recon.h `recon_handoff`, about 4 MiB each); `on_chunk` copies one into a
//! channel and a writer thread zstd-compresses it to `<dir>/recon-<run>.zst` as frames of
//! `[u32 compressed bytes][u32 words][zstd]`. The reader gives the chunks back in order. The file
//! is removed once the reconstruction is done, and it is never served. Without a directory of
//! the run (the desktop app), the compressed frames stay in memory.
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};

/// Words per chunk (4 MiB).
pub(crate) const CHUNK_WORDS: u64 = 1 << 19;
/// Compressed bytes a run may write (past it the trace's tail is lost, and the note says so).
pub(crate) const MAX_BYTES: u64 = 1 << 30;

#[derive(Default)]
pub(crate) struct Stats {
    pub chunks: u64,
    pub words: u64,
    pub bytes: u64,
    pub lost: bool,
    pub error: Option<String>,
}

enum Sink {
    File(std::io::BufWriter<File>),
    Mem(Vec<u8>),
}

/// What the reader needs before it builds anything, collected by the writer thread while the
/// script runs (so the reconstruction reads the records once): the strings and protos (STR,
/// PROTO records as they are), each frame's (serial, parent), the regions taken back, the windows.
#[derive(Default)]
pub(crate) struct Side {
    pub dict: Vec<u64>,
    pub enters: Vec<(u32, u32)>,
    pub rolled: Vec<u32>,
    pub windows: u32,
    /// RCUT records: (root proto, why, ops), for the notes without building every window.
    pub rcuts: Vec<(u32, u8, u64)>,
}

impl Side {
    fn scan(&mut self, w: &[u64]) {
        let mut i = 0usize;
        while i < w.len() {
            let Some(n) = rec_len(w, i) else { break };
            let end = (i + n).min(w.len());
            match (w[i] & 0xff) as u8 {
                4 | 8 => self.dict.extend_from_slice(&w[i..end]),
                1 if i + 1 < w.len() => self.enters.push(((w[i + 1] & 0xffff_ffff) as u32, (w[i + 1] >> 32) as u32)),
                14 if i + 3 < w.len() => {
                    if (w[i] >> 16) & 1 != 0 {
                        self.rolled.push(w[i + 1] as u32);
                    }
                    self.rcuts.push((w[i + 3] as u32, ((w[i] >> 8) & 0xff) as u8, w[i + 2]));
                }
                17 => self.windows += 1,
                _ => {}
            }
            i = end;
        }
    }
}

pub(crate) struct DeepSpill {
    tx: Option<SyncSender<Vec<u64>>>,
    th: Option<std::thread::JoinHandle<(Sink, Side)>>,
    pub path: Option<PathBuf>,
    pub stats: Arc<Mutex<Stats>>,
    mem: Option<Vec<u8>>,
    pub side: Side,
}

impl DeepSpill {
    pub(crate) fn open(dir: Option<PathBuf>, run: &str) -> Option<Box<DeepSpill>> {
        let (sink, path) = match dir {
            Some(d) => {
                let safe: String = run.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(64).collect();
                let p = d.join(format!("recon-{}-{safe}.zst", std::process::id()));
                match File::create(&p) {
                    Ok(f) => (Sink::File(std::io::BufWriter::with_capacity(1 << 20, f)), Some(p)),
                    Err(_) => (Sink::Mem(Vec::new()), None),
                }
            }
            None => (Sink::Mem(Vec::new()), None),
        };
        let stats = Arc::new(Mutex::new(Stats::default()));
        let st = stats.clone();
        // Two chunks may wait (the backpressure: the script waits rather than the memory grows).
        let (tx, rx): (SyncSender<Vec<u64>>, Receiver<Vec<u64>>) = sync_channel(2);
        let th = std::thread::Builder::new()
            .name("envrecon-spill".into())
            .spawn(move || {
                let mut sink = sink;
                let mut side = Side::default();
                for w in rx {
                    side.scan(&w);
                    let bytes = unsafe { std::slice::from_raw_parts(w.as_ptr() as *const u8, w.len() * 8) };
                    let mut s = st.lock().unwrap();
                    if s.lost {
                        continue;
                    }
                    drop(s);
                    let z = match zstd::bulk::compress(bytes, 1) {
                        Ok(z) => z,
                        Err(e) => {
                            let mut s = st.lock().unwrap();
                            s.lost = true;
                            s.error.get_or_insert(e.to_string());
                            continue;
                        }
                    };
                    s = st.lock().unwrap();
                    if s.bytes + z.len() as u64 + 8 > MAX_BYTES {
                        s.lost = true;
                        continue;
                    }
                    drop(s);
                    let mut head = [0u8; 8];
                    head[..4].copy_from_slice(&(z.len() as u32).to_le_bytes());
                    head[4..].copy_from_slice(&(w.len() as u32).to_le_bytes());
                    let r = match &mut sink {
                        Sink::File(f) => f.write_all(&head).and_then(|_| f.write_all(&z)),
                        Sink::Mem(m) => {
                            m.extend_from_slice(&head);
                            m.extend_from_slice(&z);
                            Ok(())
                        }
                    };
                    let mut s = st.lock().unwrap();
                    match r {
                        Ok(()) => {
                            s.chunks += 1;
                            s.words += w.len() as u64;
                            s.bytes += z.len() as u64 + 8;
                        }
                        Err(e) => {
                            s.lost = true;
                            s.error.get_or_insert(e.to_string());
                        }
                    }
                }
                if let Sink::File(f) = &mut sink {
                    let _ = f.flush();
                }
                (sink, side)
            })
            .ok()?;
        Some(Box::new(DeepSpill { tx: Some(tx), th: Some(th), path, stats, mem: None, side: Side::default() }))
    }

    /// Waits for every chunk handed over to be written.
    pub(crate) fn finish(&mut self) {
        drop(self.tx.take());
        if let Some(t) = self.th.take() {
            if let Ok((sink, side)) = t.join() {
                if let Sink::Mem(m) = sink {
                    self.mem = Some(m);
                }
                self.side = side;
            }
        }
    }

    /// The chunks, in order (after `finish`).
    pub(crate) fn reader(&mut self) -> Option<Chunks> {
        if let Some(m) = self.mem.take() {
            return Some(Chunks { src: Src::Mem(m, 0) });
        }
        let p = self.path.as_ref()?;
        let f = File::open(p).ok()?;
        Some(Chunks { src: Src::File(BufReader::with_capacity(1 << 20, f)) })
    }

    pub(crate) fn remove(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Drop for DeepSpill {
    fn drop(&mut self) {
        self.finish();
        self.remove();
    }
}

enum Src {
    File(BufReader<File>),
    Mem(Vec<u8>, usize),
}

pub(crate) struct Chunks {
    src: Src,
}

impl Iterator for Chunks {
    type Item = Vec<u64>;
    fn next(&mut self) -> Option<Vec<u64>> {
        let mut head = [0u8; 8];
        let z: Vec<u8> = match &mut self.src {
            Src::File(f) => {
                f.read_exact(&mut head).ok()?;
                let n = u32::from_le_bytes(head[..4].try_into().ok()?) as usize;
                let mut z = vec![0u8; n];
                f.read_exact(&mut z).ok()?;
                z
            }
            Src::Mem(m, at) => {
                if *at + 8 > m.len() {
                    return None;
                }
                head.copy_from_slice(&m[*at..*at + 8]);
                let n = u32::from_le_bytes(head[..4].try_into().ok()?) as usize;
                if *at + 8 + n > m.len() {
                    return None;
                }
                let z = m[*at + 8..*at + 8 + n].to_vec();
                *at += 8 + n;
                z
            }
        };
        let words = u32::from_le_bytes(head[4..].try_into().ok()?) as usize;
        let b = zstd::bulk::decompress(&z, words * 8).ok()?;
        if b.len() != words * 8 {
            return None;
        }
        let mut w = vec![0u64; words];
        unsafe { std::ptr::copy_nonoverlapping(b.as_ptr(), w.as_mut_ptr() as *mut u8, words * 8) };
        Some(w)
    }
}

/// The engine's chunk callback (on the Lua thread: copies, sends, no Lua).
pub(crate) unsafe extern "C" fn on_chunk(ctx: *mut std::ffi::c_void, w: *const u64, n: usize) {
    if ctx.is_null() || w.is_null() || n == 0 {
        return;
    }
    let sp = unsafe { &*(ctx as *const DeepSpill) };
    let v = unsafe { std::slice::from_raw_parts(w, n) }.to_vec();
    if let Some(tx) = &sp.tx {
        let _ = tx.send(v);
    }
}

/// Words of the record at `i` (kinds of vm_envlog_recon.h), or None (not a record).
pub(crate) fn rec_len(w: &[u64], i: usize) -> Option<usize> {
    let w0 = *w.get(i)?;
    let kind = (w0 & 0xff) as u8;
    let nv = ((w0 >> 8) & 0xff) as usize;
    Some(match kind {
        1 => 6 + 2 * nv,
        2 => 3 + 2 * nv,
        3 => 2 + 2 * nv,
        4 => {
            let stored = (*w.get(i + 1)? >> 32) as usize;
            2 + stored.div_ceil(8)
        }
        5 => 3,
        6 => {
            let n = (w0 >> 32) as u32;
            3 + if n != u32::MAX { 4 * n as usize } else { 0 }
        }
        7 => 2,
        8 => {
            let w1 = *w.get(i + 1)?;
            let w2 = *w.get(i + 2)?;
            let sizecode = (w2 & 0xffff_ffff) as usize;
            let nloc = (w2 >> 32) as usize;
            let nups = ((w1 >> 48) & 0xff) as usize;
            4 + sizecode.div_ceil(2) + 2 * nloc + nups
        }
        9 => 3,
        10 => 1,
        11 => 2,
        12 => 3,
        13 => 4,
        14 => 4,
        15 => 2,
        16 => 4 + nv,
        17 => 1,
        _ => return None,
    })
}

/// The frame serial a record belongs to (the records a region taken back leaves in the stream).
pub(crate) fn rec_serial(w: &[u64], i: usize) -> Option<u32> {
    let kind = (w[i] & 0xff) as u8;
    match kind {
        1 | 2 | 3 | 11 | 12 | 15 | 16 => w.get(i + 1).map(|x| (*x & 0xffff_ffff) as u32),
        _ => None,
    }
}
