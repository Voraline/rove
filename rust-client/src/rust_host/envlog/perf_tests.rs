//! envteam2 G4 (#31): the data trace's cost on a big obfuscated script, in-process (the VM and the
//! tap are C++ built Release even in the test build). Ignored: needs `ROVE_PERF_SCRIPT` (a script
//! that prints OB_01 .. OB_35 tags); `ROVE_PERF_TRACE` = normal | off.
use crate::rust_host::session::Session;
use serde_json::{json, Value as Json};

fn command(session: &mut Session, request: Json) -> Json {
    serde_json::from_slice(&session.request(&serde_json::to_vec(&request).unwrap()).unwrap()).unwrap()
}

#[test]
#[ignore]
fn data_trace_cost_on_a_big_script() {
    let Ok(path) = std::env::var("ROVE_PERF_SCRIPT") else { return };
    let trace = std::env::var("ROVE_PERF_TRACE").unwrap_or_else(|_| "normal".into());
    let source = std::fs::read_to_string(path).unwrap();
    let mut s = Session::new();
    command(&mut s, json!({"op":"init","memory_mb":512,"snapshot":{
        "version":1,"sequence":0,"offline_sandbox":true,"initial_replication_complete":true,"nodes":[
            {"id":"game","class_name":"DataModel","name":"game"},
            {"id":"ws","class_name":"Workspace","name":"Workspace","parent":"game"},
            {"id":"rs","class_name":"ReplicatedStorage","name":"ReplicatedStorage","parent":"game"},
            {"id":"players","class_name":"Players","name":"Players","parent":"game"}
        ]}}));
    let started = std::time::Instant::now();
    let reply = command(&mut s, json!({"op":"execute","source":source,"timeout_ms":2000,"resume_across_frames":true,
        "envlog":{"run":"perf","script_name":"ob.lua","mode":"sandbox","idle_seconds":600,"max_seconds":60,"trace":trace}}));
    assert_eq!(reply["ok"], true, "{reply}");
    for _ in 0..400 {
        std::thread::sleep(std::time::Duration::from_millis(16));
        command(&mut s, json!({"op":"poll"}));
    }
    let lua = s.test_lua().expect("vm");
    super::stop(lua, "stopped");
    let log = super::finished_log("perf").expect("finished log");
    let mut tags = Vec::new();
    for e in &log.events {
        let k = serde_json::to_string(&e.kind).unwrap();
        for t in ["OB_01", "OB_14", "OB_35"] {
            if k.contains(t) && !tags.iter().any(|(x, _)| *x == t) {
                tags.push((t, e.t_us as f64 / 1e6));
            }
        }
    }
    eprintln!("PERF trace={trace} tags={tags:?} events={} wall={:.2}s", log.events.len(), started.elapsed().as_secs_f64());
}
