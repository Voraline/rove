//! Measurement only (ROVE_RECON_STATS=<file>): where a run's trace went, per
//! proto (ops, stream words, frames, closures, op mix), appended to the file
//! as one JSON line. ROVE_RECON_DUMP=<file> writes the raw stream too.
use std::collections::HashMap;
use std::io::Write;

#[derive(Default)]
struct P {
    ops: u64,
    words: u64,
    frames: u64,
    closures: std::collections::HashSet<u64>,
    hist: HashMap<u8, u64>,
    fast: HashMap<u8, u64>,
}

pub(crate) fn dump(w: &[u64], ops: u64, cut: u8) {
    if let Ok(p) = std::env::var("ROVE_RECON_DUMP") {
        if let Ok(mut f) = std::fs::File::create(&p) {
            let b = unsafe { std::slice::from_raw_parts(w.as_ptr() as *const u8, w.len() * 8) };
            let _ = f.write_all(b);
        }
    }
    let Ok(path) = std::env::var("ROVE_RECON_STATS") else { return };
    let mut strs: HashMap<u32, Vec<u8>> = HashMap::new();
    let mut serial_proto: HashMap<u32, u32> = HashMap::new();
    let mut per: HashMap<u32, P> = HashMap::new();
    let mut pinfo: HashMap<u32, (u32, u32, u32, u32)> = HashMap::new(); // line, name, numparams, sizecode
    let mut kinds: HashMap<u8, (u64, u64)> = HashMap::new();
    let mut i = 0usize;
    let mut n_cut = 0;
    while i < w.len() {
        let w0 = w[i];
        let start = i;
        let kind = (w0 & 0xff) as u8;
        let nv = ((w0 >> 8) & 0xff) as usize;
        i += 1;
        let mut attr: Option<u32> = None;
        match kind {
            1 => {
                let w1 = w[i];
                let cl = w[i + 1];
                let w3 = w[i + 2];
                i += 5 + 2 * nv;
                let serial = (w1 & 0xffff_ffff) as u32;
                let proto = (w3 & 0xffff_ffff) as u32;
                serial_proto.insert(serial, proto);
                let e = per.entry(proto).or_default();
                e.frames += 1;
                e.closures.insert(cl);
                attr = Some(proto);
            }
            2 => {
                let op = ((w0 >> 16) & 0xff) as u8;
                let serial = (w[i] & 0xffff_ffff) as u32;
                let insn = w[i + 1] & 0xffff_ffff;
                i += 2 + 2 * nv;
                let proto = serial_proto.get(&serial).copied().unwrap_or(0);
                let e = per.entry(proto).or_default();
                e.ops += 1;
                *e.hist.entry(op).or_default() += 1;
                if matches!(op, 68 | 73 | 74 | 75 | 60) {
                    *e.fast.entry(((insn >> 8) & 0xff) as u8).or_default() += 1;
                }
                attr = Some(proto);
            }
            3 => {
                let serial = (w[i] & 0xffff_ffff) as u32;
                i += 1 + 2 * nv;
                attr = Some(serial_proto.get(&serial).copied().unwrap_or(0));
            }
            4 => {
                let id = (w0 >> 32) as u32;
                let w1 = w[i];
                let stored = (w1 >> 32) as usize;
                i += 1;
                let nw = stored.div_ceil(8);
                if i + nw <= w.len() {
                    let b = unsafe { std::slice::from_raw_parts(w[i..].as_ptr() as *const u8, stored) };
                    if stored <= 256 {
                        strs.insert(id, b.to_vec());
                    }
                }
                i += nw;
            }
            5 | 9 | 12 => i += 2,
            6 => {
                let n = (w0 >> 32) as u32;
                i += 2;
                if n != u32::MAX {
                    i += 4 * n as usize;
                }
            }
            7 | 11 => i += 1,
            8 => {
                let id = (w0 >> 32) as u32;
                let w1 = w[i];
                let w2 = w[i + 1];
                let w3 = w[i + 2];
                i += 3;
                let sizecode = (w2 & 0xffff_ffff) as usize;
                let nloc = (w2 >> 32) as usize;
                let nups = ((w1 >> 48) & 0xff) as usize;
                pinfo.insert(id, ((w1 & 0xffff_ffff) as u32, (w3 & 0xffff_ffff) as u32, ((w1 >> 32) & 0xff) as u32, sizecode as u32));
                i += sizecode.div_ceil(2) + 2 * nloc + nups;
            }
            10 => n_cut += 1,
            13 => i += 3,
            14 => i += 3,
            15 => i += 1,
            16 => i += 3 + nv,
            17 => {}
            _ => break,
        }
        let len = (i - start) as u64;
        let k = kinds.entry(kind).or_default();
        k.0 += 1;
        k.1 += len;
        if let Some(p) = attr {
            per.entry(p).or_default().words += len;
        }
    }
    let mut v: Vec<(&u32, &P)> = per.iter().collect();
    v.sort_by(|a, b| b.1.ops.cmp(&a.1.ops));
    let protos: Vec<serde_json::Value> = v
        .iter()
        .take(40)
        .map(|(id, p)| {
            let (line, name, np, sc) = pinfo.get(id).copied().unwrap_or((0, 0, 0, 0));
            let mut h: Vec<(u8, u64)> = p.hist.iter().map(|(a, b)| (*a, *b)).collect();
            h.sort_by(|a, b| b.1.cmp(&a.1));
            let mut fh: Vec<(u8, u64)> = p.fast.iter().map(|(a, b)| (*a, *b)).collect();
            fh.sort_by(|a, b| b.1.cmp(&a.1));
            serde_json::json!({
                "proto": id, "line": line, "name": strs.get(&name).map(|b| String::from_utf8_lossy(b).into_owned()),
                "numparams": np, "sizecode": sc, "ops": p.ops, "words": p.words, "frames": p.frames, "closures": p.closures.len(),
                "hist": h.iter().take(16).collect::<Vec<_>>(), "fast": fh.iter().take(8).collect::<Vec<_>>(),
            })
        })
        .collect();
    let mut kv: Vec<(u8, (u64, u64))> = kinds.into_iter().collect();
    kv.sort();
    let j = serde_json::json!({
        "ops": ops, "cut": cut, "words": w.len(), "cuts": n_cut, "nprotos": per.len(),
        "frames": per.values().map(|p| p.frames).sum::<u64>(),
        "kinds": kv, "protos": protos,
    });
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{j}");
    }
}

pub(crate) fn graph(path_suffix: &str, g: &super::graph::Graph, ms: u128) {
    let Ok(path) = std::env::var("ROVE_RECON_STATS") else { return };
    let j = serde_json::json!({"stage": path_suffix, "nodes": g.nodes.len(), "frames": g.frames.len(), "args": g.args.len(), "cut": g.cut, "ms": ms,
        "node_bytes": g.nodes.len() * std::mem::size_of::<super::graph::Node>()});
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{j}");
    }
}
