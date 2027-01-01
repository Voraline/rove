import { useState } from "react";
import { call, errorText } from "../lib/ipc";
import { live, useStore } from "../lib/store";

const CHUNK = 96000;

const hex = () => Array.from(crypto.getRandomValues(new Uint8Array(6)), (b) => b.toString(16).padStart(2, "0")).join("");

async function decode(file: File) {
  const context = new AudioContext();
  const audio = await context.decodeAudioData(await file.arrayBuffer());
  await context.close();
  if (audio.duration > 600) throw new Error("Audio can be at most 10 minutes");
  const offline = new OfflineAudioContext(1, Math.ceil(audio.duration * 48000), 48000);
  const source = offline.createBufferSource();
  source.buffer = audio;
  source.connect(offline.destination);
  source.start();
  const samples = (await offline.startRendering()).getChannelData(0);
  return Int16Array.from(samples, (v) => Math.max(-1, Math.min(1, v)) * 32767);
}

function base64(pcm: Int16Array) {
  const bytes = new Uint8Array(pcm.buffer, pcm.byteOffset, pcm.byteLength);
  let text = "";
  for (let i = 0; i < bytes.length; i += 32768) text += String.fromCharCode(...bytes.subarray(i, i + 32768));
  return btoa(text);
}

export function Voice() {
  const instances = useStore((s) => s.instances);
  const targets = useStore((s) => s.targets);
  const toast = useStore((s) => s.toast);
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [boost, setBoost] = useState(0);
  const ids = targets.filter((id) => instances.some((i) => i.id === id && live(i)));
  const off = !ids.length;

  const send = (frame: object) => call("voice_send", { ids, frame });
  const action = (name: string, args: object = {}) =>
    send({ op: "live", id: name === "status" ? "voice-status" : `voice-${name}`, action: `voice.${name}`, args });
  const run = async (task: () => Promise<unknown>) => {
    try {
      await task();
    } catch (error) {
      toast("error", "Voice", errorText(error));
    }
  };

  const play = () =>
    run(async () => {
      if (!file) return;
      setBusy(true);
      try {
        const pcm = await decode(file);
        const clip = `c_${hex()}`;
        for (let seq = 0; seq * CHUNK < pcm.length; seq++) {
          const part = pcm.subarray(seq * CHUNK, (seq + 1) * CHUNK);
          await send({ op: "voice_clip", id: "voice-clip", clip, seq, last: (seq + 1) * CHUNK >= pcm.length, pcm: base64(part) });
        }
        await action("gain", { db: boost });
        await action("play", { clip, talk_id: `t_${hex()}` });
      } finally {
        setBusy(false);
      }
    });

  return (
    <div className="page">
      <h1 className="page-title">voice<span className="accent">.</span></h1>
      <div className="page-sub">{off ? "Select a running client on the execute page first." : `Controlling ${ids.length} client${ids.length > 1 ? "s" : ""}. Replies appear in the logs.`}</div>
      <div className="row">
        <input className="input" type="file" accept="audio/*" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        <button className="btn primary" disabled={off || !file || busy} onClick={play}>{busy ? "sending" : "play"}</button>
        <button className="btn" disabled={off} onClick={() => run(() => action("stop"))}>stop / mute</button>
      </div>
      <div className="row">
        <span>boost +{boost} dB</span>
        <input type="range" min={0} max={18} step={1} value={boost} onChange={(e) => {
          const db = Number(e.target.value);
          setBoost(db);
          if (!off) void run(() => action("gain", { db }));
        }} />
      </div>
      <div className="row">
        <button className="btn" disabled={off} onClick={() => run(() => action("status"))}>status</button>
        <button className="btn" disabled={off} onClick={() => run(() => action("leave"))}>leave voice</button>
        <button className="btn" disabled={off} onClick={() => run(() => action("scripts", { allow: true }))}>allow scripts</button>
        <button className="btn" disabled={off} onClick={() => run(() => action("scripts", { allow: false }))}>block scripts</button>
      </div>
    </div>
  );
}
