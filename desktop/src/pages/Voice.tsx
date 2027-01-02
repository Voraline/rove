import { useEffect, useRef, useState } from "react";
import { call, errorText, inWeb } from "../lib/ipc";
import { live, useStore } from "../lib/store";

const CHUNK = 96000;
const BANDS = ["20", "25", "31", "40", "50", "63", "80", "100", "125", "160", "200", "250", "315", "400", "500", "630", "800", "1k", "1.25k", "1.6k", "2k", "2.5k", "3.15k", "4k", "5k", "6.3k", "8k", "10k", "12.5k", "16k", "20k"];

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

// Collects 20 ms (960 samples at 48 kHz) of mic audio, the frame size the worker takes.
const MIC_WORKLET = `registerProcessor("mic", class extends AudioWorkletProcessor {
  buffer = new Float32Array(960);
  used = 0;
  process(inputs) {
    for (const v of inputs[0][0] ?? []) {
      this.buffer[this.used++] = v;
      if (this.used === 960) {
        this.port.postMessage(this.buffer.slice());
        this.used = 0;
      }
    }
    return true;
  }
});`;

// Opens the mic with every browser processor off and hands each frame to `onFrame`.
async function openMic(deviceId: string, onFrame: (samples: Float32Array) => void) {
  const stream = await navigator.mediaDevices.getUserMedia({
    audio: { deviceId: deviceId ? { exact: deviceId } : undefined, autoGainControl: false, echoCancellation: false, noiseSuppression: false },
  });
  const context = new AudioContext({ sampleRate: 48000 });
  const close = () => {
    stream.getTracks().forEach((track) => track.stop());
    void context.close();
  };
  try {
    const url = URL.createObjectURL(new Blob([MIC_WORKLET], { type: "text/javascript" }));
    await context.audioWorklet.addModule(url).finally(() => URL.revokeObjectURL(url));
    const node = new AudioWorkletNode(context, "mic", { numberOfOutputs: 0, channelCount: 1, channelCountMode: "explicit" });
    node.port.onmessage = (e) => onFrame(e.data);
    context.createMediaStreamSource(stream).connect(node);
    await context.resume();
  } catch (error) {
    close();
    throw error;
  }
  return close;
}

export function Voice() {
  const instances = useStore((s) => s.instances);
  const targets = useStore((s) => s.targets);
  const toast = useStore((s) => s.toast);
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [boost, setBoost] = useState(0);
  const [bands, setBands] = useState<number[]>(() => BANDS.map(() => 0));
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

  const [devices, setDevices] = useState<MediaDeviceInfo[]>([]);
  const [device, setDevice] = useState("");
  const [talking, setTalking] = useState(false);
  const mic = useRef<(() => void) | null>(null);
  const boostRef = useRef(boost);
  boostRef.current = boost;

  // Names are blank until mic access has been granted once. Windows' "communications"
  // alias is left out, so picking a device never opens the communications one.
  const listDevices = async () => {
    const all = (await navigator.mediaDevices?.enumerateDevices()) ?? [];
    setDevices(all.filter((d) => d.kind === "audioinput" && !["", "default", "communications"].includes(d.deviceId)));
  };

  const stopMic = () => {
    mic.current?.();
    mic.current = null;
    setTalking(false);
  };

  useEffect(() => {
    void listDevices();
    navigator.mediaDevices?.addEventListener("devicechange", listDevices);
    return () => {
      navigator.mediaDevices?.removeEventListener("devicechange", listDevices);
      mic.current?.();
    };
  }, []);

  const playMic = () =>
    run(async () => {
      setBusy(true);
      try {
        const talk_id = `t_${hex()}`;
        let seq = 0;
        let open = true;
        let close = () => {};
        const stop = () => {
          if (!open) return;
          open = false;
          close();
          void run(() => action("ptt_stop", { talk_id }));
        };
        await action("ptt_start", { talk_id });
        try {
          close = await openMic(device, (samples) => {
            if (!open) return;
            const gain = 10 ** (boostRef.current / 20);
            const pcm = Int16Array.from(samples, (v) => Math.max(-1, Math.min(1, v * gain)) * 32767);
            send({ op: "voice_frames", talk_id, seq: seq++, pcm: base64(pcm) }).catch((error) => {
              if (!open) return;
              stopMic();
              toast("error", "Voice", errorText(error));
            });
          });
        } catch (error) {
          stop();
          throw error;
        }
        mic.current = stop;
        setTalking(true);
        await listDevices();
      } finally {
        setBusy(false);
      }
    });

  const equalize = (next: number[]) => {
    setBands(next);
    if (!off) void run(() => action("eq", { bands: next }));
  };

  const play = () =>
    run(async () => {
      if (!file) return;
      stopMic();
      setBusy(true);
      try {
        const pcm = await decode(file);
        const clip = `c_${hex()}`;
        for (let seq = 0; seq * CHUNK < pcm.length; seq++) {
          const part = pcm.subarray(seq * CHUNK, (seq + 1) * CHUNK);
          await send({ op: "voice_clip", id: "voice-clip", clip, seq, last: (seq + 1) * CHUNK >= pcm.length, pcm: base64(part) });
        }
        await action("gain", { db: boost });
        await action("eq", { bands });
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
        <button className="btn" disabled={off} onClick={() => { stopMic(); void run(() => action("stop")); }}>stop / mute</button>
      </div>
      {!inWeb && (
        <div className="row">
          <select className="input" aria-label="Microphone" value={device} disabled={talking || busy} onChange={(e) => setDevice(e.target.value)}>
            <option value="">System default mic</option>
            {devices.map((d, i) => <option key={d.deviceId} value={d.deviceId}>{d.label || `Microphone ${i + 1}`}</option>)}
          </select>
          <button className="btn primary" disabled={!talking && (off || busy)} onClick={talking ? stopMic : playMic}>{talking ? "stop mic" : "Play from Mic"}</button>
        </div>
      )}
      <div className="row">
        <span>volume boost +{boost} dB</span>
        <input type="range" min={0} max={18} step={1} value={boost} onChange={(e) => {
          const db = Number(e.target.value);
          setBoost(db);
          if (!off) void run(() => action("gain", { db }));
        }} />
      </div>
      <div style={{ display: "flex", gap: 4, overflowX: "auto", padding: "8px 0" }}>
        {BANDS.map((name, i) => (
          <label key={name} style={{ display: "flex", flexDirection: "column", alignItems: "center", minWidth: 34, fontSize: 11 }}>
            <span>{bands[i] > 0 ? `+${bands[i]}` : bands[i]}</span>
            <input type="range" min={-12} max={12} step={1} value={bands[i]} aria-label={`${name} Hz`} style={{ writingMode: "vertical-lr", direction: "rtl", height: 160 }} onChange={(e) => equalize(bands.map((v, j) => (j === i ? Number(e.target.value) : v)))} />
            <span>{name}</span>
          </label>
        ))}
      </div>
      <div className="row">
        <button className="btn" onClick={() => equalize(BANDS.map(() => 0))}>reset eq</button>
      </div>
      <div className="row">
        <button className="btn" disabled={off} onClick={() => run(() => action("status"))}>status</button>
        <button className="btn" disabled={off} onClick={() => { stopMic(); void run(() => action("leave")); }}>leave voice</button>
        <button className="btn" disabled={off} onClick={() => run(() => action("scripts", { allow: true }))}>allow scripts</button>
        <button className="btn" disabled={off} onClick={() => run(() => action("scripts", { allow: false }))}>block scripts</button>
      </div>
    </div>
  );
}
