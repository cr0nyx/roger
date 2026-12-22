(async () => {
  const path = '/proxy_path';

  const http = await import('node:http');
  const https = await import('node:https');
  const net = await import('node:net');
  const dgram = await import('node:dgram');
  const dns = await import('node:dns');
  const os = await import('node:os');
  const zlib = await import('node:zlib');

  const DATA = 1;
  const CMD = 2;
  const MARK = 3;
  const STATUS = 4;
  const ERROR = 5;
  const IP = 6;
  const PORT = 7;
  const REDIRECTURL = 8;
  const FORCEREDIRECT = 9;
  const UDPFRAG = 10;
  const DATACOMP = 11;
  const READBUFOPT = 12;
  const MAXREADOPT = 13;
  const UDPFRAGOPT = 14;
  const HALFCLOSEOPT = 15;
  const CLIENTCOMPOPT = 16;
  const SERVERCOMPOPT = 17;
  const CLIENTLIMITOPT = 18;
  const SERVERLIMITOPT = 19;
  const UDPTIMEOUTOPT = 20;
  const MODEOPT = 21;
  const MODES = 22;

  const MAX_RAW_DATA_SIZE = 1024 * 1024;
  const MAX_STREAM_FRAME_SIZE = 2 * 1024 * 1024;
  const MAX_HTTP_BODY_SIZE = 3 * 1024 * 1024;
  const MAX_REDIRECT_BODY_SIZE = 4 * 1024 * 1024;
  const MAX_READ_BUFFER_SIZE = 1024 * 1024;
  const MAX_READ_SIZE = 1024 * 1024;
  const MAX_UDP_FRAGMENT_SIZE = 65507;
  const UDP_REASSEMBLY_TTL_MS = 30000;
  const MAX_UDP_REASSEMBLY_SETS = 64;
  const MAX_UDP_REASSEMBLY_FRAGMENTS = 4096;
  const MIN_UDP_FRAGMENT_SIZE = Math.ceil(MAX_UDP_FRAGMENT_SIZE / MAX_UDP_REASSEMBLY_FRAGMENTS);
  const TCP_IDLE_TIMEOUT_MS = TCP_IDLE_TIMEOUT * 1000;
  const MAX_SERVER_SESSION_CAP = MAX_SERVER_SESSIONS;
  const MAX_PENDING_SETUP_WAITERS = 32;
  const TCP_WRITE_QUEUE_HIGH_WATER = 4 * 1024 * 1024;
  const TCP_WRITE_QUEUE_LOW_WATER = 2 * 1024 * 1024;
  const TCP_WRITE_QUEUE_HARD_LIMIT = 6 * 1024 * 1024;

  const en = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const de = "BASE64 CHARSLIST";

  const states = new Map();
  const pendingSetups = new Map();

  function blv_decode(data) {
    const info = {};
    let i = 0;
    while (i < data.length) {
      if (i + 5 > data.length) {
        throw new Error('short BLV item');
      }
      const b = data.readInt8(i);
      const l = data.readUInt32BE(i + 1) - BLV_L_OFFSET;
      i += 5;
      if (l < 0 || i + l > data.length) {
        throw new Error('invalid BLV length');
      }
      let v = data.slice(i, i + l);
      i += l;
      info[b] = v;
    }
    if (info[DATA] && info[DATACOMP]) {
      info[DATA] = zlib.inflateSync(info[DATA], { maxOutputLength: MAX_RAW_DATA_SIZE });
    }
    return info;
  }

  function blv_encode(rinfo, compressionMode, optimalLimit) {
    rinfo[0] = randstr();
    rinfo[39] = randstr();
    const parts = [];
    let dataCompressed = false;
    for (const b in rinfo) {
      if (parseInt(b) === DATACOMP) {
        continue;
      }
      const v = rinfo[b];
      let buf_v = Buffer.isBuffer(v) ? v : Buffer.from(String(v));
      if (parseInt(b) === DATA && shouldCompressData(compressionMode, buf_v, optimalLimit)) {
        buf_v = zlib.deflateSync(buf_v, { level: compressionLevel(compressionMode, buf_v.length) });
        dataCompressed = true;
      }
      const l = buf_v.length + BLV_L_OFFSET;
      const header = Buffer.alloc(5);
      header.writeInt8(parseInt(b), 0);
      header.writeUInt32BE(l, 1);
      parts.push(header, buf_v);
    }
    if (dataCompressed) {
      const buf_v = Buffer.from('1');
      const l = buf_v.length + BLV_L_OFFSET;
      const header = Buffer.alloc(5);
      header.writeInt8(DATACOMP, 0);
      header.writeUInt32BE(l, 1);
      parts.push(header, buf_v);
    }
    return Buffer.concat(parts);
  }

  function blv_encode_compact(rinfo, compressionMode, optimalLimit) {
    const parts = [];
    let dataCompressed = false;
    for (const b in rinfo) {
      if (parseInt(b) === DATACOMP) {
        continue;
      }
      const v = rinfo[b];
      if (v === undefined || v === null || v === '') {
        continue;
      }
      let buf_v = Buffer.isBuffer(v) ? v : Buffer.from(String(v));
      if (parseInt(b) === DATA && shouldCompressData(compressionMode, buf_v, optimalLimit)) {
        buf_v = zlib.deflateSync(buf_v, { level: compressionLevel(compressionMode, buf_v.length) });
        dataCompressed = true;
      }
      const l = buf_v.length + BLV_L_OFFSET;
      const header = Buffer.alloc(5);
      header.writeInt8(parseInt(b), 0);
      header.writeUInt32BE(l, 1);
      parts.push(header, buf_v);
    }
    if (dataCompressed) {
      const buf_v = Buffer.from('1');
      const l = buf_v.length + BLV_L_OFFSET;
      const header = Buffer.alloc(5);
      header.writeInt8(DATACOMP, 0);
      header.writeUInt32BE(l, 1);
      parts.push(header, buf_v);
    }
    return Buffer.concat(parts);
  }

  function compressionLevel(mode, dataLen) {
    if (mode === 'optimal' || mode === 'smart') return 1;
    if (dataLen <= 8192) return 1;
    if (dataLen <= 65536) return 3;
    return 6;
  }

  function byteEntropy(data) {
    if (!data || data.length === 0) return 0;
    const counts = new Array(256).fill(0);
    for (const b of data) counts[b] += 1;
    let entropy = 0;
    for (const count of counts) {
      if (count === 0) continue;
      const probability = count / data.length;
      entropy -= probability * Math.log2(probability);
    }
    return entropy;
  }

  function shouldCompressData(mode, data, optimalLimit) {
    if (!data) return false;
    if (mode === 'smart') return data.length > 1024 && byteEntropy(data) < 7.5;
    if (data.length <= optimalLimit) return false;
    return mode === 'optimal' || mode === 'dynamic';
  }

  function randstr() {
    const length = Math.floor(Math.random() * 16) + 5;
    const rand = Buffer.alloc(length);
    for (let i = 0; i < length; i++) {
      rand[i] = Math.floor(Math.random() * 256);
    }
    return rand;
  }

  function strtr(str, from, to) {
    const map = new Map();
    for (let i = 0; i < Math.min(from.length, to.length); i++) {
      map.set(from.charCodeAt(i), to.charCodeAt(i));
    }
    const buf = Buffer.from(str);
    for (let i = 0; i < buf.length; i++) {
      const rep = map.get(buf[i]);
      if (rep !== undefined) {
        buf[i] = rep;
      }
    }
    return buf.toString();
  }

  function responseSettingsFor(res) {
    if (res._rogerSettings) {
      return res._rogerSettings;
    }
    if (res._rogerMark) {
      const state = states.get(res._rogerMark);
      if (state && state.settings) {
        return state.settings;
      }
    }
    return defaultSettings();
  }

  function sendRoger(res, rinfo) {
    const sessionSettings = responseSettingsFor(res);
    const output = blv_encode(rinfo, sessionSettings.serverComp, sessionSettings.serverLimit);
    const base = output.toString('base64');
    res.end(strtr(base, en, de));
  }

  function writeStreamFrame(res, state, rinfo) {
    const output = blv_encode_compact(rinfo, state.settings.serverComp, state.settings.serverLimit);
    const base = output.toString('base64').replace(/=+$/g, '');
    const mapped = Buffer.from(strtr(base, en, de));
    const headerOK = res.write(Buffer.from(mapped.length.toString(16).padStart(8, '0')));
    const bodyOK = res.write(mapped);
    const ok = headerOK && bodyOK;
    if (!ok && state && !state.responsePaused) {
      if (state.socket && state.kind !== 'udp' && typeof state.socket.pause === 'function') {
        state.socket.pause();
      }
      state.responsePaused = true;
      res.once('drain', () => {
        state.responsePaused = false;
        if (state.socket && state.kind !== 'udp' && typeof state.socket.resume === 'function' && state.run && (!state.readPaused || state.readbuf.length < state.settings.maxread)) {
          state.readPaused = false;
          state.socket.resume();
        }
      });
    }
    return ok;
  }

  function decodeStreamFrame(payload) {
    const base = strtr(payload.toString(), de, en);
    const padded = base + '='.repeat((4 - (base.length % 4)) % 4);
    return blv_decode(Buffer.from(padded, 'base64'));
  }

  function sendHello(res) {
    const translated = strtr("Roger says, 'All seems fine'", de, en);
    res.end(Buffer.from(translated, 'base64').toString());
  }

  function redirectModeAllowed(info) {
    const mode = info[MODEOPT] ? info[MODEOPT].toString().trim().toLowerCase() : '';
    return mode === '' || mode === 'classic';
  }

  function relayClassicRequest(req, res, info, requestDataHead, requestDataTail) {
    if (!info[REDIRECTURL]) {
      return false;
    }
    if (!redirectModeAllowed(info)) {
      sendRoger(res, {
        [STATUS]: 'FAIL',
        [ERROR]: 'Redirection is supported in classic mode only',
      });
      return true;
    }

    let target;
    try {
      target = new URL(info[REDIRECTURL].toString());
    } catch (error) {
      sendRoger(res, { [STATUS]: 'FAIL', [ERROR]: error.message });
      return true;
    }
    const forceRedirect = info[FORCEREDIRECT] && info[FORCEREDIRECT].toString().toUpperCase() === 'TRUE';
    const localAddresses = new Set(['127.0.0.1', '::1', req.socket.localAddress]);
    for (const addresses of Object.values(os.networkInterfaces())) {
      for (const address of addresses || []) {
        localAddresses.add(address.address);
      }
    }
    if (!forceRedirect && (target.hostname === 'localhost' || localAddresses.has(target.hostname))) {
      return false;
    }
    delete info[REDIRECTURL];
    delete info[FORCEREDIRECT];

    const encoded = strtr(blv_encode(info, 'optimal', 1024).toString('base64'), en, de);
    const body = Buffer.concat([
      Buffer.from(requestDataHead),
      Buffer.from(encoded),
      Buffer.from(requestDataTail),
    ]);
    const headers = Object.assign({}, req.headers);
    for (const name of ['connection', 'content-length', 'host', 'keep-alive', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade']) {
      delete headers[name];
    }
    headers['content-length'] = String(body.length);

    const transport = target.protocol === 'https:' ? https : http;
    const relay = transport.request(target, { method: req.method, headers }, upstream => {
      const responseHeaders = Object.assign({}, upstream.headers);
      for (const name of ['connection', 'content-length', 'keep-alive', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade']) {
        delete responseHeaders[name];
      }
      const chunks = [];
      let total = 0;
      let tooLarge = false;
      upstream.on('data', chunk => {
        total += chunk.length;
        if (total > MAX_REDIRECT_BODY_SIZE) {
          tooLarge = true;
          upstream.destroy(new Error(`redirect response exceeds ${MAX_REDIRECT_BODY_SIZE} bytes`));
          return;
        }
        chunks.push(chunk);
      });
      upstream.on('end', () => {
        res.writeHead(upstream.statusCode || HTTPCODE, responseHeaders);
        res.end(Buffer.concat(chunks));
      });
      upstream.on('error', error => {
        if (tooLarge && !res.headersSent) {
          sendRoger(res, { [STATUS]: 'FAIL', [ERROR]: error.message });
        } else if (!res.headersSent) {
          sendRoger(res, { [STATUS]: 'FAIL', [ERROR]: error.message });
        } else {
          res.end();
        }
      });
    });
    relay.setTimeout(30000, () => relay.destroy(new Error('Redirect request timed out')));
    relay.on('error', error => {
      if (!res.headersSent) {
        sendRoger(res, { [STATUS]: 'FAIL', [ERROR]: error.message });
      } else {
        res.end();
      }
    });
    relay.end(body);
    return true;
  }

  function defaultSettings() {
    return {
      readbuf: READBUF,
      maxread: MAXREADSIZE,
      udpfrag: UDPFRAGSIZE,
      halfClose: HALF_CLOSE_MODE,
      serverComp: 'optimal',
      serverLimit: 1024,
      udpTimeout: UDP_IDLE_TIMEOUT,
      mode: 'classic',
    };
  }

  function intSetting(info, key, fallback) {
    const value = info[key] ? parseInt(info[key].toString(), 10) : fallback;
    return Number.isFinite(value) && value > 0 ? value : fallback;
  }

  function boundedIntSetting(info, key, fallback, maximum) {
    const value = intSetting(info, key, fallback);
    return value <= maximum ? value : fallback;
  }

  function udpFragmentSetting(info, key, fallback) {
    const value = intSetting(info, key, fallback);
    return value >= MIN_UDP_FRAGMENT_SIZE && value <= MAX_UDP_FRAGMENT_SIZE ? value : fallback;
  }

  function normalizeSettings(settings) {
    if (settings.readbuf > settings.maxread) {
      settings.readbuf = settings.maxread;
    }
    if (settings.udpfrag > UDPMAXSIZE) {
      settings.udpfrag = UDPMAXSIZE;
    }
    return settings;
  }

  function boolSetting(info, key, fallback) {
    if (!info[key]) {
      return fallback;
    }
    const value = info[key].toString().toLowerCase();
    return value === '1' || value === 'true';
  }

  function compressionSetting(info, key, fallback) {
    if (!info[key]) {
      return fallback;
    }
    const value = info[key].toString().toLowerCase();
    return value === 'dynamic' || value === 'optimal' || value === 'smart' ? value : fallback;
  }

  function settingsFromInfo(info) {
    const defaults = defaultSettings();
    return normalizeSettings({
      readbuf: boundedIntSetting(info, READBUFOPT, defaults.readbuf, MAX_READ_BUFFER_SIZE),
      maxread: boundedIntSetting(info, MAXREADOPT, defaults.maxread, MAX_READ_SIZE),
      udpfrag: udpFragmentSetting(info, UDPFRAGOPT, defaults.udpfrag),
      halfClose: boolSetting(info, HALFCLOSEOPT, defaults.halfClose),
      serverComp: compressionSetting(info, SERVERCOMPOPT, defaults.serverComp),
      serverLimit: boundedIntSetting(info, SERVERLIMITOPT, defaults.serverLimit, MAX_RAW_DATA_SIZE),
      udpTimeout: intSetting(info, UDPTIMEOUTOPT, defaults.udpTimeout),
      mode: info[MODEOPT] && ['classic', 'half', 'full', 'h2'].includes(info[MODEOPT].toString()) ? info[MODEOPT].toString() : 'classic',
    });
  }

  function updateSettingsFromInfo(current, info) {
    const updated = Object.assign({}, current);
    if (info[READBUFOPT]) {
      updated.readbuf = boundedIntSetting(info, READBUFOPT, updated.readbuf, MAX_READ_BUFFER_SIZE);
    }
    if (info[MAXREADOPT]) {
      updated.maxread = boundedIntSetting(info, MAXREADOPT, updated.maxread, MAX_READ_SIZE);
    }
    if (info[UDPFRAGOPT]) {
      updated.udpfrag = udpFragmentSetting(info, UDPFRAGOPT, updated.udpfrag);
    }
    if (info[HALFCLOSEOPT]) {
      updated.halfClose = boolSetting(info, HALFCLOSEOPT, updated.halfClose);
    }
    if (info[SERVERCOMPOPT]) {
      updated.serverComp = compressionSetting(info, SERVERCOMPOPT, updated.serverComp);
    }
    if (info[SERVERLIMITOPT]) {
      updated.serverLimit = boundedIntSetting(info, SERVERLIMITOPT, updated.serverLimit, MAX_RAW_DATA_SIZE);
    }
    if (info[UDPTIMEOUTOPT]) {
      updated.udpTimeout = intSetting(info, UDPTIMEOUTOPT, updated.udpTimeout);
    }
    if (info[MODEOPT]) {
      const mode = info[MODEOPT].toString();
      if (['classic', 'half', 'full', 'h2'].includes(mode)) {
        updated.mode = mode;
      }
    }
    return normalizeSettings(updated);
  }

  function updateSessionSettings(mark, info) {
    const state = states.get(mark);
    if (!state) {
      return false;
    }
    state.settings = updateSettingsFromInfo(state.settings, info);
    return true;
  }

  function appendReadbuf(state, data) {
    state.readbuf = Buffer.concat([state.readbuf, data]);
    if (state.socket && !state.readPaused && state.readbuf.length >= state.settings.maxread) {
      state.socket.pause();
      state.readPaused = true;
    }
  }

  function drainReadbuf(state) {
    const data = state.readbuf;
    state.readbuf = Buffer.alloc(0);
    if (state.socket && state.readPaused && state.run) {
      state.socket.resume();
      state.readPaused = false;
    }
    return data;
  }

  function initializeTcpWriteState(state) {
    state.writeQueue = [];
    state.writeQueueBytes = 0;
    state.writeActive = false;
    state.writeShutdownQueued = false;
    state.pausedUploadSources = new Set();
  }

  function updateTcpUploadBackpressure(state) {
    if (!state || !state.pausedUploadSources) {
      return;
    }
    if (state.writeQueueBytes >= TCP_WRITE_QUEUE_HIGH_WATER) {
      return;
    }
    if (state.writeQueueBytes > TCP_WRITE_QUEUE_LOW_WATER && state.run) {
      return;
    }
    for (const source of state.pausedUploadSources) {
      if (source && typeof source.resume === 'function' && !source.destroyed) {
        source.resume();
      }
    }
    state.pausedUploadSources.clear();
  }

  function pauseTcpUploadSource(state, source) {
    if (!source || typeof source.pause !== 'function' || !state.pausedUploadSources) {
      return;
    }
    if (!state.pausedUploadSources.has(source)) {
      state.pausedUploadSources.add(source);
      source.pause();
    }
  }

  function failTcpWriteQueue(state) {
    if (!state || !state.writeQueue) {
      return;
    }
    const queued = state.writeQueue.splice(0);
    state.writeQueueBytes = 0;
    state.writeActive = false;
    for (const item of queued) {
      if (!item.settled) {
        item.settled = true;
        item.resolve(false);
      }
    }
    updateTcpUploadBackpressure(state);
  }

  function processTcpWriteQueue(state) {
    if (!state || state.writeActive || !state.writeQueue || state.writeQueue.length === 0) {
      return;
    }
    const item = state.writeQueue[0];
    if (!state.socket || !state.run) {
      failTcpWriteQueue(state);
      return;
    }
    state.writeActive = true;
    let completed = false;
    const complete = ok => {
      if (completed || item.settled) return;
      completed = true;
      item.settled = true;
      if (state.writeQueue[0] === item) {
        state.writeQueue.shift();
      }
      state.writeQueueBytes = Math.max(0, state.writeQueueBytes - item.bytes);
      state.writeActive = false;
      item.resolve(ok);
      updateTcpUploadBackpressure(state);
      if (ok) {
        processTcpWriteQueue(state);
      } else {
        state.run = false;
        failTcpWriteQueue(state);
      }
    };
    if (item.type === 'close') {
      complete(true);
      closeState(item.mark, state);
      return;
    }
    if (item.type === 'shutdown') {
      state.localWriteClosed = true;
      state.socket.end(() => complete(true));
      return;
    }
    state.socket.write(item.data, err => complete(!err));
  }

  function enqueueTcpWrite(state, data, source = null) {
    if (!state || !state.socket || !state.run || state.localWriteClosed || state.writeShutdownQueued) {
      return Promise.resolve(false);
    }
    if (!Buffer.isBuffer(data)) {
      data = Buffer.from(data || '');
    }
    if (data.length === 0) {
      return Promise.resolve(true);
    }
    if (state.writeQueueBytes + data.length > TCP_WRITE_QUEUE_HARD_LIMIT) {
      state.run = false;
      try { state.socket.destroy(new Error('TCP write queue limit exceeded')); } catch (_) {}
      failTcpWriteQueue(state);
      return Promise.resolve(false);
    }
    const result = new Promise(resolve => {
      state.writeQueue.push({ type: 'data', data, bytes: data.length, settled: false, resolve });
    });
    state.writeQueueBytes += data.length;
    if (state.writeQueueBytes >= TCP_WRITE_QUEUE_HIGH_WATER) {
      pauseTcpUploadSource(state, source);
    }
    processTcpWriteQueue(state);
    return result;
  }

  function enqueueTcpShutdownWrite(state, source = null) {
    if (!state || !state.socket || !state.run || state.localWriteClosed || state.writeShutdownQueued) {
      return Promise.resolve(false);
    }
    state.writeShutdownQueued = true;
    const result = new Promise(resolve => {
      state.writeQueue.push({ type: 'shutdown', data: null, bytes: 0, settled: false, resolve });
    });
    if (state.writeQueueBytes >= TCP_WRITE_QUEUE_HIGH_WATER) {
      pauseTcpUploadSource(state, source);
    }
    processTcpWriteQueue(state);
    return result;
  }

  function enqueueTcpClose(mark, state) {
    if (!state || !state.writeQueue || !state.run) {
      closeState(mark, state);
      return Promise.resolve(true);
    }
    state.writeShutdownQueued = true;
    const result = new Promise(resolve => {
      state.writeQueue.push({ type: 'close', mark, data: null, bytes: 0, settled: false, resolve });
    });
    processTcpWriteQueue(state);
    return result;
  }

  function udpFragmentPayload(data, udpfrag) {
    if (udpfrag < MIN_UDP_FRAGMENT_SIZE) {
      udpfrag = MIN_UDP_FRAGMENT_SIZE;
    }
    if (data.length <= udpfrag) {
      return [{ meta: null, data }];
    }
    const count = Math.max(1, Math.ceil(data.length / udpfrag));
    const id = Math.floor(Math.random() * 0x100000000) >>> 0;
    const fragments = [];
    for (let index = 0; index < count; index++) {
      const start = index * udpfrag;
      const chunk = data.slice(start, start + udpfrag);
      const meta = Buffer.alloc(12);
      meta.writeUInt32BE(id, 0);
      meta.writeUInt16BE(index, 4);
      meta.writeUInt16BE(count, 6);
      meta.writeUInt32BE(data.length, 8);
      fragments.push({ meta, data: chunk });
    }
    return fragments;
  }

  function udpReassembleFragment(state, data, meta) {
    const now = Date.now();
    for (const [id, entry] of state.udpIn.entries()) {
      if (now - entry.created > UDP_REASSEMBLY_TTL_MS) {
        state.udpIn.delete(id);
      }
    }
    if (!meta || meta.length === 0) {
      return { complete: true, data };
    }
    if (meta.length !== 12) {
      return { complete: false };
    }
    const id = meta.readUInt32BE(0);
    const index = meta.readUInt16BE(4);
    const count = meta.readUInt16BE(6);
    const total = meta.readUInt32BE(8);
    if (count < 1 || count > MAX_UDP_REASSEMBLY_FRAGMENTS || index >= count || total > UDPMAXSIZE || data.length > total || data.length > UDPMAXSIZE) {
      return { complete: false };
    }
    if (count > 1 && data.length === 0) {
      return { complete: false };
    }
    let entry = state.udpIn.get(id);
    if (!entry) {
      if (state.udpIn.size >= MAX_UDP_REASSEMBLY_SETS) {
        return { complete: false };
      }
      entry = { count, total, size: 0, created: now, chunks: new Map() };
      state.udpIn.set(id, entry);
    }
    if (entry.count !== count || entry.total !== total) {
      state.udpIn.delete(id);
      return { complete: false };
    }
    const old = entry.chunks.get(index);
    if (old) {
      entry.size -= old.length;
    }
    entry.size += data.length;
    if (entry.size > total || entry.size > UDPMAXSIZE) {
      state.udpIn.delete(id);
      return { complete: false };
    }
    entry.chunks.set(index, data);
    if (entry.chunks.size !== count) {
      return { complete: false };
    }
    const chunks = [];
    for (let i = 0; i < count; i++) {
      if (!entry.chunks.has(i)) {
        return { complete: false };
      }
      chunks.push(entry.chunks.get(i));
    }
    state.udpIn.delete(id);
    const assembled = Buffer.concat(chunks);
    if (assembled.length !== total) {
      return { complete: false };
    }
    return { complete: true, data: assembled };
  }

  function appendUdpPacket(state, data, peer) {
    for (const fragment of udpFragmentPayload(Buffer.from(data), state.settings.udpfrag)) {
      state.udpQueue.push({ data: fragment.data, meta: fragment.meta, peer });
    }
    while (state.udpQueue.length > 0) {
      const total = state.udpQueue.reduce((size, packet) => size + packet.data.length, 0);
      if (total <= state.settings.maxread) {
        break;
      }
      state.udpQueue.shift();
    }
  }

  function hasBufferedData(state) {
    if (!state) {
      return false;
    }
    if (state.kind === 'udp') {
      return state.udpQueue.length > 0;
    }
    return state.readbuf.length > 0;
  }

  function touchState(state) {
    if (state) {
      state.lastActivity = Date.now();
    }
  }

  function setupFingerprint(command, address, settings) {
    return JSON.stringify([command, address, settings.readbuf, settings.maxread,
      settings.udpfrag, settings.halfClose, settings.serverComp,
      settings.serverLimit, settings.udpTimeout, settings.mode]);
  }

  function sendSetupResponse(res, response) {
    if (!res || res.destroyed || res.writableEnded) {
      return;
    }
    sendRoger(res, Object.assign({}, response));
  }

  function removeSetupWaiter(pending, waiter) {
    if (!pending || !waiter || !pending.waiters.delete(waiter)) {
      return;
    }
    waiter.req.removeListener('aborted', waiter.remove);
    waiter.res.removeListener('close', waiter.remove);
  }

  function addSetupWaiter(pending, req, res) {
    if (pending.waiters.size >= MAX_PENDING_SETUP_WAITERS) {
      sendSetupResponse(res, { [STATUS]: 'FAIL', [ERROR]: 'Too many pending setup replays' });
      return false;
    }
    const waiter = { req, res, remove: null };
    waiter.remove = () => removeSetupWaiter(pending, waiter);
    req.once('aborted', waiter.remove);
    res.once('close', waiter.remove);
    pending.waiters.add(waiter);
    return true;
  }

  function beginSetup(mark, key, req, res) {
    const now = Date.now();
    for (const [existingMark, existingState] of states.entries()) {
      if (existingState.kind !== 'udp' && now - existingState.lastActivity > TCP_IDLE_TIMEOUT_MS) {
        closeState(existingMark, existingState);
      }
    }
    const existing = states.get(mark);
    if (existing) {
      if (existing.setupKey !== key) {
        sendSetupResponse(res, { [STATUS]: 'FAIL', [ERROR]: 'Session mark already in use' });
      } else {
        touchState(existing);
        sendSetupResponse(res, existing.setupResponse || { [STATUS]: 'OK' });
      }
      return null;
    }
    const pending = pendingSetups.get(mark);
    if (pending) {
      if (pending.key !== key) {
        sendSetupResponse(res, { [STATUS]: 'FAIL', [ERROR]: 'Session mark already in use' });
      } else {
        addSetupWaiter(pending, req, res);
      }
      return null;
    }
    if (states.size + pendingSetups.size >= MAX_SERVER_SESSION_CAP) {
      sendSetupResponse(res, { [STATUS]: 'FAIL', [ERROR]: 'Server session limit reached' });
      return null;
    }
    const created = { key, waiters: new Set(), timer: null, cancel: null };
    addSetupWaiter(created, req, res);
    created.timer = setTimeout(() => {
      cancelSetup(mark, created, { [STATUS]: 'FAIL', [ERROR]: 'Session setup timed out' });
    }, Math.max(3000, Math.min(30000, TCP_IDLE_TIMEOUT_MS)));
    if (typeof created.timer.unref === 'function') created.timer.unref();
    pendingSetups.set(mark, created);
    return created;
  }

  function setSetupCancellation(mark, pending, cancel) {
    if (pendingSetups.get(mark) !== pending) {
      cancel();
      return false;
    }
    pending.cancel = cancel;
    return true;
  }

  function finishSetup(mark, pending, state, response) {
    if (pendingSetups.get(mark) !== pending) {
      if (state) {
        closeState(mark, state);
      }
      return false;
    }
    pendingSetups.delete(mark);
    if (pending.timer) clearTimeout(pending.timer);
    pending.cancel = null;
    if (state) {
      state.setupKey = pending.key;
      state.setupResponse = Object.assign({}, response);
      touchState(state);
      states.set(mark, state);
    }
    for (const waiter of Array.from(pending.waiters)) {
      removeSetupWaiter(pending, waiter);
      sendSetupResponse(waiter.res, response);
    }
    return true;
  }

  function cancelSetup(mark, pending, response) {
    if (pendingSetups.get(mark) !== pending) {
      return false;
    }
    const cancel = pending.cancel;
    pending.cancel = null;
    if (cancel) {
      try { cancel(); } catch (_) {}
    }
    return finishSetup(mark, pending, null, response);
  }

  function closeState(mark, state) {
    if (!state) {
      return;
    }
    state.run = false;
    failTcpWriteQueue(state);
    if (state.udpTimer) {
      clearInterval(state.udpTimer);
      state.udpTimer = null;
    }
    if (state.server) {
      try { state.server.close(); } catch (_) {}
    }
    if (state.socket) {
      try {
        if (state.kind === 'udp') {
          state.socket.close();
        } else {
          state.socket.destroy();
        }
      } catch (_) {}
    }
    if (states.get(mark) === state) {
      states.delete(mark);
    }
  }

  const tcpCleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [mark, state] of states.entries()) {
      if (state.kind !== 'udp' && now - state.lastActivity > TCP_IDLE_TIMEOUT_MS) {
        closeState(mark, state);
      }
    }
  }, Math.max(1000, Math.min(60000, Math.floor(TCP_IDLE_TIMEOUT_MS / 2))));
  if (typeof tcpCleanupTimer.unref === 'function') {
    tcpCleanupTimer.unref();
  }

  function touchUdpState(state) {
    state.lastActivity = Date.now();
  }

  function resolveUdpBind(address, callback) {
    const zoneIndex = address.indexOf('%');
    const literalFamily = net.isIP(zoneIndex >= 0 ? address.slice(0, zoneIndex) : address);
    if (literalFamily) {
      callback(null, address, literalFamily);
      return;
    }
    dns.lookup(address, (err, resolved, family) => callback(err, resolved, family));
  }

  function armUdpTimeout(mark, state) {
    if (state.udpTimer) {
      clearInterval(state.udpTimer);
    }
    state.udpTimer = setInterval(() => {
      if (!state.run) {
        closeState(mark, state);
        return;
      }
      if (Date.now() - state.lastActivity > state.settings.udpTimeout * 1000) {
        closeState(mark, state);
      }
    }, 1000);
  }

  function makeTcpState(mark, socket, client, sessionSettings) {
    const state = {
      kind: 'tcp',
      run: true,
      readbuf: Buffer.alloc(0),
      udpQueue: [],
      udpIn: new Map(),
      socket,
      server: null,
      client: client || '',
      udpPeer: null,
      localWriteClosed: false,
      remoteWriteClosed: false,
      remoteWriteNotified: false,
      readPaused: false,
      settings: sessionSettings,
      lastActivity: Date.now(),
      setupKey: '',
      setupResponse: null,
    };
    initializeTcpWriteState(state);
    socket.on('data', data => {
      if (state.run) {
        touchState(state);
        appendReadbuf(state, data);
      }
    });
    socket.on('end', () => {
      touchState(state);
      if (state.settings.halfClose) {
        state.remoteWriteClosed = true;
      } else {
        state.run = false;
      }
    });
    socket.on('close', () => {
      touchState(state);
      state.run = false;
      failTcpWriteQueue(state);
    });
    socket.on('error', err => {
      console.error('tcp error:', err);
      state.run = false;
      failTcpWriteQueue(state);
    });
    return state;
  }

  function applyUplinkFrame(mark, state, info, source = null) {
    touchState(state);
    const cmd = info[CMD] ? info[CMD].toString() : '';
    if (cmd === 'HEARTBEAT') {
      return;
    }
    if (cmd === 'UPDATE_SETTINGS') {
      if (state) {
        state.settings = updateSettingsFromInfo(state.settings, info);
      }
      return;
    }
    if (cmd === 'DISCONNECT') {
      if (state && state.kind === 'tcp') {
        enqueueTcpClose(mark, state);
      } else {
        closeState(mark, state);
      }
      return;
    }
    if (cmd === 'SHUT_WR') {
      if (state && state.kind === 'tcp' && state.socket) {
        enqueueTcpShutdownWrite(state, source);
      }
      return;
    }
    if (cmd !== 'DATA' || !state || !state.run) {
      return;
    }
    const rawPostData = info[DATA] || Buffer.alloc(0);
    if (state.kind === 'udp') {
      const target = info[IP] ? info[IP].toString() : null;
      const port = info[PORT] ? parseInt(info[PORT].toString(), 10) : null;
      if (!target || Number.isNaN(port)) {
        return;
      }
      const packet = udpReassembleFragment(state, rawPostData, info[UDPFRAG]);
      touchUdpState(state);
      if (packet.complete) {
        state.socket.send(packet.data, port, target);
      }
    } else if (state.socket) {
      enqueueTcpWrite(state, rawPostData, source);
    }
  }

  function handleFullDuplex(req, res, initialBuffer = Buffer.alloc(0)) {
    let streamBuffer = initialBuffer;
    let mark = null;
    let state = null;
    let streamReady = false;
    let closed = false;
    let gracefulClose = false;
    let timer = null;
    let lastHeartbeat = Date.now();
    const heartbeatIntervalMs = 5000;

    const closeStream = (abnormal = false) => {
      if (closed) {
        return;
      }
      closed = true;
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
      if (abnormal && !gracefulClose && mark && state) {
        closeState(mark, state);
      }
    };
    res.on('close', () => closeStream(!res.writableEnded));
    req.on('aborted', () => closeStream(true));
    res.on('error', () => closeStream(true));

    const startOutput = () => {
      if (streamReady || !state) {
        return;
      }
      streamReady = true;
      res.writeHead(200);
      if (typeof res.flushHeaders === 'function') {
        res.flushHeaders();
      }
      timer = setInterval(() => {
        if (closed) {
          return;
        }
        const current = states.get(mark);
        if (current !== state) {
          gracefulClose = true;
          closeStream();
          res.end();
          return;
        }
        touchState(state);
        if (!state.run && !hasBufferedData(state) && !state.remoteWriteClosed) {
          closeState(mark, state);
          gracefulClose = true;
          closeStream();
          res.end();
          return;
        }
        if (state.responsePaused) {
          return;
        }
        if (current.kind === 'udp') {
          const packet = current.udpQueue.shift();
          if (packet) {
            const frame = {};
            frame[STATUS] = 'OK';
            frame[CMD] = 'DATA';
            frame[DATA] = packet.data;
            if (packet.meta) {
              frame[UDPFRAG] = packet.meta;
            }
            frame[IP] = packet.peer.address;
            frame[PORT] = String(packet.peer.port);
            writeStreamFrame(res, current, frame);
            return;
          }
        } else {
          if (current.readbuf.length > 0) {
            const frame = {};
            frame[STATUS] = 'OK';
            frame[CMD] = 'DATA';
            frame[DATA] = drainReadbuf(current);
            writeStreamFrame(res, current, frame);
            return;
          }
          if (current.settings.halfClose && current.remoteWriteClosed && !current.remoteWriteNotified) {
            current.remoteWriteNotified = true;
            const frame = {};
            frame[STATUS] = 'OK';
            frame[CMD] = 'SHUT_WR';
            writeStreamFrame(res, current, frame);
            return;
          }
        }
        const now = Date.now();
        if (now - lastHeartbeat < heartbeatIntervalMs) {
          return;
        }
        const heartbeat = {};
        heartbeat[STATUS] = 'OK';
        heartbeat[CMD] = 'HEARTBEAT';
        writeStreamFrame(res, current, heartbeat);
        lastHeartbeat = now;
      }, 50);
    };

    const consumeFrames = () => {
      while (streamBuffer.length >= 8) {
        const frameLen = parseInt(streamBuffer.slice(0, 8).toString(), 16);
        if (!Number.isFinite(frameLen) || frameLen < 0 || frameLen > MAX_STREAM_FRAME_SIZE) {
          closeStream();
          res.end();
          return;
        }
	        if (streamBuffer.length < 8 + frameLen) {
	          return;
	        }
	        const payload = streamBuffer.slice(8, 8 + frameLen);
	        streamBuffer = streamBuffer.slice(8 + frameLen);
	        let info;
	        try {
	          info = decodeStreamFrame(payload);
	        } catch (err) {
	          console.error('stream frame decode error:', err);
	          closeStream();
	          res.end();
	          return;
	        }
	        const cmd = info[CMD] ? info[CMD].toString() : '';
        if (!streamReady) {
          if (info[REDIRECTURL]) {
            state = { settings: defaultSettings() };
            res.writeHead(200);
            writeStreamFrame(res, state, {
              [STATUS]: 'FAIL',
              [ERROR]: 'Redirection is supported in classic mode only',
            });
            closeStream();
            res.end();
            return;
          }
          if ((cmd !== 'DUPLEX' && cmd !== 'PROBE') || !info[MARK]) {
            closeStream();
            res.end();
            return;
          }
          if (cmd === 'PROBE') {
            state = { settings: settingsFromInfo(info) };
            res.writeHead(200);
            const frame = {};
            frame[STATUS] = 'OK';
            writeStreamFrame(res, state, frame);
            gracefulClose = true;
            closeStream();
            res.end();
            return;
          }
          mark = info[MARK].toString();
          state = states.get(mark);
          if (!state) {
            closeStream();
            res.end();
            return;
          }
          startOutput();
        } else {
          applyUplinkFrame(mark, state, info, req);
        }
      }
    };

    req.on('data', chunk => {
      streamBuffer = Buffer.concat([streamBuffer, chunk]);
      consumeFrames();
    });
    req.on('end', () => {});
    consumeFrames();
  }

  function handleClassicBody(req, res, body) {
      let protocolBody = Buffer.isBuffer(body) ? body : Buffer.from(body);
      let requestDataHead = Buffer.alloc(0);
      let requestDataTail = Buffer.alloc(0);
      if (USE_REQUEST_TEMPLATE === 1 && body.length > 0) {
        if (body.length < START_INDEX + END_INDEX) {
          res.writeHead(400);
          res.end();
          return;
        }
        requestDataHead = body.subarray(0, START_INDEX);
        requestDataTail = END_INDEX > 0 ? body.subarray(body.length - END_INDEX) : Buffer.alloc(0);
        protocolBody = body.subarray(START_INDEX, END_INDEX > 0 ? body.length - END_INDEX : body.length);
      }
      const translated = strtr(protocolBody, de, en);
      const decoded = Buffer.from(translated, 'base64');
      let info;
      try {
        info = blv_decode(decoded);
      } catch (_) {
        res.writeHead(500);
        res.end();
        return;
      }

      const rinfo = {};
      const mark = info[MARK] ? info[MARK].toString() : null;
      const cmd = info[CMD] ? info[CMD].toString() : null;
      res._rogerMark = mark;

      if (relayClassicRequest(req, res, info, requestDataHead, requestDataTail)) {
        return;
      }

      if (!cmd || !mark) {
        sendHello(res);
        return;
      }

      if (!['CONNECT', 'BIND', 'UDP'].includes(cmd)) {
        touchState(states.get(mark));
      }

      switch (cmd) {
        case 'CAPS': {
          rinfo[STATUS] = 'OK';
          rinfo[MODES] = 'classic,half,full,h2';
          sendRoger(res, rinfo);
          break;
        }

        case 'PROBE': {
          res._rogerSettings = settingsFromInfo(info);
          rinfo[STATUS] = 'OK';
          sendRoger(res, rinfo);
          break;
        }

        case 'UPDATE_SETTINGS': {
          if (updateSessionSettings(mark, info)) {
            rinfo[STATUS] = 'OK';
          } else {
            rinfo[STATUS] = 'FAIL';
            rinfo[ERROR] = 'Session is closed';
          }
          sendRoger(res, rinfo);
          break;
        }

        case 'CONNECT': {
          const sessionSettings = settingsFromInfo(info);
          res._rogerSettings = sessionSettings;
          const target = info[IP] ? info[IP].toString() : null;
          const port = info[PORT] ? parseInt(info[PORT].toString(), 10) : null;
          if (!target || !port) {
            rinfo[STATUS] = 'FAIL';
            rinfo[ERROR] = 'Missing IP or PORT';
            sendRoger(res, rinfo);
            return;
          }
          const key = setupFingerprint('CONNECT', JSON.stringify([target, port]), sessionSettings);
          const pending = beginSetup(mark, key, req, res);
          if (!pending) {
            break;
          }

          const socket = net.createConnection({ port, host: target, allowHalfOpen: sessionSettings.halfClose });
          let finished = false;
          setSetupCancellation(mark, pending, () => {
            finished = true;
            socket.destroy();
          });
          socket.once('connect', () => {
            if (finished) return;
            finished = true;
            const state = makeTcpState(mark, socket, '', sessionSettings);
            finishSetup(mark, pending, state, { [STATUS]: 'OK' });
          });
          socket.once('error', err => {
            console.error('connect error:', err);
            if (!finished) {
              finished = true;
              finishSetup(mark, pending, null, { [STATUS]: 'FAIL', [ERROR]: 'Failed connecting to target' });
            }
          });
          break;
        }

        case 'BIND': {
          const sessionSettings = settingsFromInfo(info);
          res._rogerSettings = sessionSettings;
          const address = info[IP] ? info[IP].toString() : null;
          const port = info[PORT] ? parseInt(info[PORT].toString(), 10) : null;
          if (!address || Number.isNaN(port)) {
            rinfo[STATUS] = 'FAIL';
            rinfo[ERROR] = 'Missing IP or PORT';
            sendRoger(res, rinfo);
            return;
          }

          const key = setupFingerprint('BIND', JSON.stringify([address, port]), sessionSettings);
          const pending = beginSetup(mark, key, req, res);
          if (!pending) {
            break;
          }
          const server = net.createServer({ allowHalfOpen: sessionSettings.halfClose });
          const state = {
            kind: 'bind',
            run: true,
            readbuf: Buffer.alloc(0),
            udpQueue: [],
            udpIn: new Map(),
            socket: null,
            server,
            client: '',
            udpPeer: null,
            localWriteClosed: false,
            remoteWriteClosed: false,
            remoteWriteNotified: false,
            readPaused: false,
            settings: sessionSettings,
            lastActivity: Date.now(),
            setupKey: key,
            setupResponse: null,
          };
          initializeTcpWriteState(state);
          let responded = false;
          setSetupCancellation(mark, pending, () => {
            responded = true;
            state.run = false;
            try { server.close(); } catch (_) {}
          });

          server.once('connection', socket => {
            touchState(state);
            state.kind = 'tcp';
            state.socket = socket;
            state.client = `${socket.remoteAddress}:${socket.remotePort}`;
            server.close();
            socket.on('data', data => {
              if (state.run) {
                touchState(state);
                appendReadbuf(state, data);
              }
            });
            socket.on('end', () => {
              touchState(state);
              if (state.settings.halfClose) {
                state.remoteWriteClosed = true;
              } else {
                state.run = false;
              }
            });
            socket.on('close', () => {
              touchState(state);
              state.run = false;
              failTcpWriteQueue(state);
            });
            socket.on('error', err => {
              console.error('bind client error:', err);
              state.run = false;
              failTcpWriteQueue(state);
            });
          });

          server.once('error', err => {
            console.error('bind error:', err);
            state.run = false;
            if (!responded) {
              responded = true;
              finishSetup(mark, pending, null, { [STATUS]: 'FAIL', [ERROR]: err.message });
            }
          });

          server.listen(port, address, () => {
            const addr = server.address();
            responded = true;
            finishSetup(mark, pending, state, {
              [STATUS]: 'OK',
              [IP]: addr.address,
              [PORT]: String(addr.port),
            });
          });
          break;
        }

        case 'UDP': {
          const sessionSettings = settingsFromInfo(info);
          res._rogerSettings = sessionSettings;
          const address = info[IP] ? info[IP].toString() : null;
          const port = info[PORT] ? parseInt(info[PORT].toString(), 10) : null;
          if (!address || Number.isNaN(port)) {
            rinfo[STATUS] = 'FAIL';
            rinfo[ERROR] = 'Missing IP or PORT';
            sendRoger(res, rinfo);
            return;
          }

          const key = setupFingerprint('UDP', JSON.stringify([address, port]), sessionSettings);
          const pending = beginSetup(mark, key, req, res);
          if (!pending) {
            break;
          }
          let socket = null;
          let state = null;
          let responded = false;
          let cancelled = false;
          setSetupCancellation(mark, pending, () => {
            cancelled = true;
            responded = true;
            if (state) state.run = false;
            if (socket) {
              try { socket.close(); } catch (_) {}
            }
          });
          resolveUdpBind(address, (resolveErr, resolvedAddress, family) => {
            if (cancelled || pendingSetups.get(mark) !== pending) {
              return;
            }
            if (resolveErr) {
              finishSetup(mark, pending, null, { [STATUS]: 'FAIL', [ERROR]: resolveErr.message });
              return;
            }
            socket = dgram.createSocket(family === 6 ? 'udp6' : 'udp4');
            state = {
              kind: 'udp',
              run: true,
              readbuf: Buffer.alloc(0),
              udpQueue: [],
              udpIn: new Map(),
              socket,
              server: null,
              client: '',
              udpPeer: null,
              remoteWriteClosed: false,
              settings: sessionSettings,
              lastActivity: Date.now(),
              udpTimer: null,
              setupKey: key,
              setupResponse: null,
            };

            socket.on('message', (data, peer) => {
              if (state.run) {
                touchUdpState(state);
                appendUdpPacket(state, data, peer);
              }
            });
            socket.once('error', err => {
              console.error('udp error:', err);
              state.run = false;
              try { socket.close(); } catch (_) {}
              if (!responded) {
                responded = true;
                finishSetup(mark, pending, null, { [STATUS]: 'FAIL', [ERROR]: err.message });
              }
            });
            socket.bind(port, resolvedAddress, () => {
              if (cancelled) {
                try { socket.close(); } catch (_) {}
                return;
              }
              const addr = socket.address();
              responded = true;
              if (finishSetup(mark, pending, state, {
                [STATUS]: 'OK',
                [IP]: addr.address,
                [PORT]: String(addr.port),
              })) {
                armUdpTimeout(mark, state);
              }
            });
          });
          break;
        }

        case 'CHECK': {
          const state = states.get(mark);
          rinfo[STATUS] = 'OK';
          if (state && state.client) {
            const idx = state.client.lastIndexOf(':');
            if (idx !== -1) {
              rinfo[IP] = state.client.slice(0, idx).replace(/^::ffff:/, '');
              rinfo[PORT] = state.client.slice(idx + 1);
            }
          }
          sendRoger(res, rinfo);
          break;
        }

        case 'READ': {
          const state = states.get(mark);
          if (!state || (!state.run && !hasBufferedData(state) && !state.remoteWriteClosed)) {
            rinfo[STATUS] = 'FAIL';
            rinfo[ERROR] = 'Session is closed';
          } else {
            rinfo[STATUS] = 'OK';
            if (state.kind === 'udp') {
              const packet = state.udpQueue.shift();
              if (packet) {
                rinfo[DATA] = packet.data;
                if (packet.meta) {
                  rinfo[UDPFRAG] = packet.meta;
                }
                rinfo[IP] = packet.peer.address;
                rinfo[PORT] = String(packet.peer.port);
              }
            } else {
              rinfo[DATA] = drainReadbuf(state);
              if (state.settings.halfClose && state.remoteWriteClosed) {
                rinfo[CMD] = 'SHUT_WR';
              }
            }
            res.setHeader('Connection', 'Keep-Alive');
          }
          sendRoger(res, rinfo);
          break;
        }

        case 'DOWNLINK': {
          const state = states.get(mark);
          if (!state || !state.run && !hasBufferedData(state) && !state.remoteWriteClosed) {
            rinfo[STATUS] = 'FAIL';
            rinfo[ERROR] = 'Session is closed';
            sendRoger(res, rinfo);
            return;
          }
          res.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'Cache-Control': 'no-store',
            'Connection': 'Keep-Alive',
          });
          let closed = false;
          let timer = null;
          let lastHeartbeat = Date.now();
          const heartbeatIntervalMs = 5000;
          const closeDownlink = () => {
            closed = true;
            if (timer) {
              clearInterval(timer);
            }
          };
          res.on('close', closeDownlink);
          timer = setInterval(() => {
            if (closed) {
              return;
            }
            const current = states.get(mark);
            if (current !== state) {
              clearInterval(timer);
              res.end();
              return;
            }
            touchState(state);
            if (!state.run && !hasBufferedData(state) && !state.remoteWriteClosed) {
              clearInterval(timer);
              res.end();
              return;
            }
            if (state.responsePaused) {
              return;
            }
            if (state.kind === 'udp') {
              const packet = state.udpQueue.shift();
              if (packet) {
                const frame = {};
                frame[STATUS] = 'OK';
                frame[CMD] = 'DATA';
                frame[DATA] = packet.data;
                if (packet.meta) {
                  frame[UDPFRAG] = packet.meta;
                }
                frame[IP] = packet.peer.address;
                frame[PORT] = String(packet.peer.port);
                writeStreamFrame(res, current, frame);
                return;
              }
            } else {
              if (current.readbuf.length > 0) {
                const frame = {};
                frame[STATUS] = 'OK';
                frame[CMD] = 'DATA';
                frame[DATA] = drainReadbuf(current);
                writeStreamFrame(res, current, frame);
                return;
              }
              if (current.settings.halfClose && current.remoteWriteClosed && !current.remoteWriteNotified) {
                current.remoteWriteNotified = true;
                const frame = {};
                frame[STATUS] = 'OK';
                frame[CMD] = 'SHUT_WR';
                writeStreamFrame(res, current, frame);
                return;
              }
            }
            const now = Date.now();
            if (now - lastHeartbeat < heartbeatIntervalMs) {
              return;
            }
            const heartbeat = {};
            heartbeat[STATUS] = 'OK';
            heartbeat[CMD] = 'HEARTBEAT';
            writeStreamFrame(res, current, heartbeat);
            lastHeartbeat = now;
          }, 50);
          break;
        }

        case 'FORWARD': {
          const state = states.get(mark);
          const rawPostData = info[DATA] || Buffer.alloc(0);
          if (!state || !state.run) {
            rinfo[STATUS] = 'FAIL';
            rinfo[ERROR] = 'Session is closed';
            sendRoger(res, rinfo);
            return;
          }
          if (rawPostData.length === 0) {
            rinfo[STATUS] = 'FAIL';
            rinfo[ERROR] = 'POST data parse error';
            sendRoger(res, rinfo);
            return;
          }

          if (state.kind === 'udp') {
            const target = info[IP] ? info[IP].toString() : null;
            const port = info[PORT] ? parseInt(info[PORT].toString(), 10) : null;
            if (!target || Number.isNaN(port)) {
              rinfo[STATUS] = 'FAIL';
              rinfo[ERROR] = 'Missing UDP peer';
              sendRoger(res, rinfo);
              return;
            }
            const packet = udpReassembleFragment(state, rawPostData, info[UDPFRAG]);
            if (!packet.complete) {
              touchUdpState(state);
              rinfo[STATUS] = 'OK';
              res.setHeader('Connection', 'Keep-Alive');
              sendRoger(res, rinfo);
              return;
            }
            touchUdpState(state);
            state.socket.send(packet.data, port, target, err => {
              if (err) {
                rinfo[STATUS] = 'FAIL';
                rinfo[ERROR] = err.message;
              } else {
                rinfo[STATUS] = 'OK';
                res.setHeader('Connection', 'Keep-Alive');
              }
              sendRoger(res, rinfo);
            });
          } else if (state.socket) {
            enqueueTcpWrite(state, rawPostData).then(ok => {
              if (!ok) {
                rinfo[STATUS] = 'FAIL';
                rinfo[ERROR] = 'Failed writing to target';
              } else {
                rinfo[STATUS] = 'OK';
                res.setHeader('Connection', 'Keep-Alive');
              }
              sendRoger(res, rinfo);
            });
          } else {
            rinfo[STATUS] = 'FAIL';
            rinfo[ERROR] = 'Session is not connected';
            sendRoger(res, rinfo);
          }
          break;
        }

        case 'DISCONNECT': {
          const pending = pendingSetups.get(mark);
          if (pending) {
            cancelSetup(mark, pending, { [STATUS]: 'FAIL', [ERROR]: 'Session setup cancelled' });
          }
          closeState(mark, states.get(mark));
          rinfo[STATUS] = 'OK';
          sendRoger(res, rinfo);
          break;
        }

        case 'SHUT_WR': {
          const state = states.get(mark);
          if (!state || !state.run || state.kind !== 'tcp' || !state.socket) {
            rinfo[STATUS] = 'FAIL';
            rinfo[ERROR] = 'Session is closed';
            sendRoger(res, rinfo);
            return;
          }
          enqueueTcpShutdownWrite(state).then(ok => {
            rinfo[STATUS] = 'OK';
            if (!ok) {
              rinfo[STATUS] = 'FAIL';
              rinfo[ERROR] = 'Failed shutting down target write side';
            }
            res.setHeader('Connection', 'Keep-Alive');
            sendRoger(res, rinfo);
          });
          break;
        }

        default:
          sendHello(res);
          break;
      }
  }

  function handleRequest(req, res, initialBody = Buffer.alloc(0)) {
    let body = initialBody;
    let tooLarge = body.length > MAX_HTTP_BODY_SIZE;
    if (tooLarge) {
      res.writeHead(413);
      res.end();
      req.destroy();
      return;
    }
    req.on('data', chunk => {
      if (tooLarge) {
        return;
      }
      body = Buffer.concat([body, chunk]);
      if (body.length > MAX_HTTP_BODY_SIZE) {
        tooLarge = true;
        res.writeHead(413);
        res.end();
        req.destroy();
      }
    });
    req.on('error', () => {});
    req.on('end', () => {
      if (!tooLarge) {
        handleClassicBody(req, res, body);
      }
    });
  }

  function handleProtocolRequest(req, res) {
    let probeBuffer = Buffer.alloc(0);
    let decided = false;

    const fallbackClassic = () => {
      if (decided) {
        return;
      }
      decided = true;
      handleRequest(req, res, probeBuffer);
    };

    req.on('data', chunk => {
      if (decided) {
        return;
      }
      probeBuffer = Buffer.concat([probeBuffer, chunk]);
      if (probeBuffer.length > MAX_HTTP_BODY_SIZE) {
        decided = true;
        res.writeHead(413);
        res.end();
        req.destroy();
        return;
      }
      if (probeBuffer.length < 8) {
        return;
      }
      const frameLen = parseInt(probeBuffer.slice(0, 8).toString(), 16);
      if (!Number.isFinite(frameLen) || frameLen < 0 || frameLen > MAX_STREAM_FRAME_SIZE) {
        fallbackClassic();
        return;
      }
      if (probeBuffer.length < 8 + frameLen) {
        return;
      }
      try {
        const first = decodeStreamFrame(probeBuffer.slice(8, 8 + frameLen));
        const cmd = first[CMD] ? first[CMD].toString() : '';
        if (cmd === 'DUPLEX' || cmd === 'PROBE') {
          decided = true;
          handleFullDuplex(req, res, probeBuffer);
        } else {
          fallbackClassic();
        }
      } catch (_) {
        fallbackClassic();
      }
    });

    req.on('end', () => {
      if (!decided) {
        decided = true;
        handleClassicBody(req, res, probeBuffer);
      }
    });
  }

  globalThis.__rogerHandleProtocolRequest = handleProtocolRequest;
  if (process.env.ROGER_TEST_HOOKS === '1') {
    globalThis.__rogerSetupTestHooks = {
      beginSetup,
      finishSetup,
      cancelSetup,
      setSetupCancellation,
      pendingSetups,
      states,
      maxWaiters: MAX_PENDING_SETUP_WAITERS,
      initializeTcpWriteState,
      enqueueTcpWrite,
      enqueueTcpShutdownWrite,
      failTcpWriteQueue,
      tcpWriteQueueHighWater: TCP_WRITE_QUEUE_HIGH_WATER,
      tcpWriteQueueLowWater: TCP_WRITE_QUEUE_LOW_WATER,
      tcpWriteQueueHardLimit: TCP_WRITE_QUEUE_HARD_LIMIT,
      settingsFromInfo,
      udpFragmentPayload,
      maxReadBufferSize: MAX_READ_BUFFER_SIZE,
      maxReadSize: MAX_READ_SIZE,
      maxUdpFragmentSize: MAX_UDP_FRAGMENT_SIZE,
      minUdpFragmentSize: MIN_UDP_FRAGMENT_SIZE,
      maxUdpReassemblyFragments: MAX_UDP_REASSEMBLY_FRAGMENTS,
      udpReassembleFragment,
    };
  }

  function installServerHook(serverPrototype) {
    const originalEmit = serverPrototype.emit;
    serverPrototype.emit = function (event, ...args) {
      if (event === 'request') {
        const [req, res] = args;
        const scheme = req.socket && req.socket.encrypted ? 'https' : 'http';
        const parsedUrl = new URL(req.url, `${scheme}://${req.headers.host}`);
        if (parsedUrl.pathname === path) {
          handleProtocolRequest(req, res);
          return true;
        }
      }
      return originalEmit.apply(this, arguments);
    };
  }

  installServerHook(http.Server.prototype);
  installServerHook(https.Server.prototype);
})();
