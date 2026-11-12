// Video-independent: the same paired channel carries audio alongside WebCodecs frames.
export function decodeAudioPacket(buffer) {
  if (!(buffer instanceof ArrayBuffer) || buffer.byteLength < 22) return null;
  const header = new DataView(buffer);
  if (header.getUint32(0, true) !== 0x31415057) return null;
  const stream = header.getInt32(4, true), rate = header.getUint32(8, true), channels = header.getUint16(12, true);
  if (rate < 8000 || rate > 96000 || channels < 1 || channels > 2 || (buffer.byteLength - 20) % (channels * 2)) return null;
  return { stream, rate, channels, media: !!(header.getUint16(14, true) & 1),
    sequence: header.getUint32(16, true), pcm: new Int16Array(buffer, 20) };
}

export function createBrowserAudio({
  send, onState = () => {},
  createContext = () => new (window.AudioContext || window.webkitAudioContext)({ latencyHint: 'interactive' }),
} = {}) {
  let context = null, playback = false, connected = false;
  let playbackGeneration = 0, desiredPlayback = false, gestureRetry = false;
  let outputMode = 'browser', mediaBufferMillis = 300;
  const counters = { receivedPackets: 0, playedPackets: 0, droppedPackets: 0 };
  const streams = new Map(), nodes = new Set();
  function state(error = '') { onState({ playback, connected, error }); }
  function readyState() { if (connected) send({ type: 'audio-ready', playback }); }
  async function ready() {
    if (!context) context = createContext();
    await context.resume();
    if (context.state !== 'running') throw new Error('请点按画面允许播放音频');
    return context;
  }
  function stopPlayback(id = null) {
    for (const node of [...nodes]) if (id === null || node.stream === id) {
      try { node.stop(); } catch (_) {} nodes.delete(node);
    }
    if (id === null) streams.clear(); else streams.delete(id);
  }
  async function setPlayback(enabled) {
    const token = ++playbackGeneration;
    try {
      if (enabled) await ready();
      if (playbackGeneration !== token) return;
      playback = enabled;
      if (!enabled) stopPlayback();
      readyState(); state();
    } catch (error) { if (playbackGeneration === token) { playback = false; readyState(); state(error.message); } }
  }
  function receive(buffer) {
    const frame = decodeAudioPacket(buffer);
    if (!frame) return false;
    counters.receivedPackets += 1;
    send({ type: 'audio-ack', sequence: frame.sequence });
    if (!playback || !connected || context?.state !== 'running') { counters.droppedPackets += 1; return true; }
    const now = context.currentTime, delay = frame.media ? mediaBufferMillis / 1000 : .06;
    const maxAhead = frame.media ? delay + 1 : .25;
    let next = streams.get(frame.stream) ?? now + delay;
    if (next < now) { stopPlayback(frame.stream); next = now + delay; }
    if (next - now > maxAhead || nodes.size >= 512) { counters.droppedPackets += 1; return true; }
    const count = frame.pcm.length / frame.channels;
    const audioBuffer = context.createBuffer(frame.channels, count, frame.rate);
    for (let channel = 0; channel < frame.channels; channel++) {
      const output = audioBuffer.getChannelData(channel);
      for (let i = 0; i < count; i++) output[i] = frame.pcm[i * frame.channels + channel] / 32768;
    }
    const node = context.createBufferSource(); node.buffer = audioBuffer; node.stream = frame.stream; node.media = frame.media;
    node.connect(context.destination); nodes.add(node);
    node.onended = () => { nodes.delete(node); node.disconnect(); };
    node.start(next); streams.set(frame.stream, next + count / frame.rate);
    counters.playedPackets += 1;
    return true;
  }
  function control(message) {
    if (message.type === 'audio-route') {
      const nextBufferMillis = [300, 500, 1000].includes(message.mediaBufferMillis) ? message.mediaBufferMillis : 300;
      if (nextBufferMillis !== mediaBufferMillis) {
        mediaBufferMillis = nextBufferMillis;
        for (const id of new Set([...nodes].filter(node => node.media).map(node => node.stream))) stopPlayback(id);
      }
      const nextPlayback = message.playback === true && outputMode === 'browser';
      if (nextPlayback && !playback) state('如果浏览器阻止自动播放，请点按画面继续。');
      if (desiredPlayback !== nextPlayback) { desiredPlayback = nextPlayback; if (connected) setPlayback(nextPlayback); }
      gestureRetry = false; readyState(); return true;
    }
    if (message.type === 'audio-stop') { stopPlayback(message.stream); return true; }
    if (message.type === 'audio-reset') { stopPlayback(); return true; }
    return false;
  }
  function close() {
    playbackGeneration++; connected = false; playback = false; desiredPlayback = gestureRetry = false;
    mediaBufferMillis = 300; stopPlayback();
    const old = context; context = null; old?.close().catch(() => {}); state();
  }
  return { receive, control, close,
    stats() { return { ...counters, connected, desiredPlayback, playback, contextState: context?.state || 'none', queuedNodes: nodes.size }; },
    attach() { connected = true; state(); },
    setOutputMode(mode) {
      outputMode = mode === 'bluetooth' ? 'bluetooth' : 'browser';
      desiredPlayback = outputMode === 'browser';
      if (connected) void setPlayback(desiredPlayback);
      else if (!desiredPlayback) { playback = false; stopPlayback(); state(); }
    },
    preparePlayback() { gestureRetry = false; desiredPlayback = outputMode === 'browser'; return desiredPlayback ? setPlayback(true) : Promise.resolve(); },
    unlock() { if (gestureRetry) return; gestureRetry = true; if (desiredPlayback && !playback) setPlayback(true); },
    get playback() { return playback; },
  };
}
