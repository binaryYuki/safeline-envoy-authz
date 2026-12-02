// HashWX 求解 Worker。由 challengepage.go 内嵌，作为 JSON 字符串交给页面，
// 页面再用 Blob 启动它；不要直接写进 HTML 模板（html/template 会把文本里的小于号转义成 HTML 实体）。
"use strict";
var K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

// 自带 SHA-256：crypto.subtle 只在 HTTPS 下可用，而且是异步的。
function sha256(msg) {
  var H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  var len = msg.length, size = ((len + 9 + 63) >> 6) << 6;
  var buf = new Uint8Array(size);
  buf.set(msg);
  buf[len] = 0x80;
  var view = new DataView(buf.buffer);
  view.setUint32(size - 8, Math.floor(len / 0x20000000));
  view.setUint32(size - 4, (len << 3) >>> 0);
  var w = new Uint32Array(64);
  for (var off = 0; off < size; off += 64) {
    for (var i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4);
    for (i = 16; i < 64; i++) {
      var x = w[i - 15], y = w[i - 2];
      var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (i = 0; i < 64; i++) {
      var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      var t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
      var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      var t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
  }
  var out = new Uint8Array(32), ov = new DataView(out.buffer);
  for (i = 0; i < 8; i++) ov.setUint32(i * 4, H[i]);
  return out;
}

function hexBytes(hex) {
  var out = new Uint8Array(hex.length / 2);
  for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

// seedFor 与服务端 challenge.Seed 一致：sha256(C || le64(block))，block = nonce >> nonceBits。
function seedFor(c, block) {
  var buf = new Uint8Array(c.length + 8);
  buf.set(c);
  var view = new DataView(buf.buffer);
  view.setUint32(c.length, block >>> 0, true);
  view.setUint32(c.length + 4, Math.floor(block / 4294967296), true);
  return sha256(buf);
}

// solve 从第 start 个哈希函数开始，每隔 step 个算一个，直到找到 H(N) < target。
function solve(ex, d, post) {
  ex._initialize();
  // 优先用编译模式（把哈希函数编译成 wasm 子模块），不支持时退回解释执行。
  var ctx = ex.hashwx_alloc(1), compiled = ctx > 0;
  if (!compiled) ctx = ex.hashwx_alloc(0);
  if (ctx <= 0) throw new Error("hashwx_alloc failed");
  var seedPtr = ex.hashwx_seed(ctx), reg = ex.hashwx_registers(ctx), mem = ex.hashwx_memory(ctx);
  var c = hexBytes(d.c), target = BigInt(d.target), per = Math.pow(2, d.nonceBits), bits = BigInt(d.nonceBits);
  for (var block = d.start; d.limit === undefined || block < d.limit; block += d.step) {
    new Uint8Array(ex.memory.buffer, seedPtr, 32).set(seedFor(c, block));
    ex.hashwx_make(ctx, seedPtr);
    var side = null;
    if (compiled) {
      var code = new Uint8Array(ex.memory.buffer, ex.hashwx_module(ctx), ex.hashwx_module_size(ctx));
      side = new WebAssembly.Instance(new WebAssembly.Module(code), { env: { memory: ex.memory } }).exports;
    }
    var base = BigInt(block) << bits;
    for (var i = 0; i < per; i++) {
      var n = base + BigInt(i), hash;
      if (side) {
        ex.hashwx_exec_begin(ctx, n);
        side.exec(reg, mem);
        hash = ex.hashwx_exec_final(ctx);
      } else {
        hash = ex.hashwx_exec(ctx, n);
      }
      if (BigInt.asUintN(64, hash) < target) {
        post({ nonce: n.toString() });
        return;
      }
    }
    post({ done: per });
  }
}

if (typeof self !== "undefined" && typeof module === "undefined") {
  self.onmessage = function (e) {
    var d = e.data;
    WebAssembly.instantiate(d.module, {}).then(function (inst) {
      solve(inst.exports, d, function (m) { self.postMessage(m); });
    }).catch(function (err) {
      self.postMessage({ error: String(err) });
    });
  };
} else if (typeof module !== "undefined") {
  module.exports = { sha256: sha256, seedFor: seedFor, solve: solve };
}
