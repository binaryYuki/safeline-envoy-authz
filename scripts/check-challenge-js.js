// 在 node 里执行验证页实际下发的求解 Worker（由 TestChallengePageScriptsAreNotHTMLEscaped 写出），
// 检查 SHA-256、种子派生，以及用内嵌的 hashwx.wasm 实际解出一题、答案能通过校验。
// 用法：node scripts/check-challenge-js.js <worker.js> <hashwx.wasm>
"use strict";
const fs = require("fs");
const crypto = require("crypto");
const path = require("path");

const [workerPath, wasmPath] = process.argv.slice(2);
const W = require(path.resolve(workerPath));

function fail(msg) {
  console.error("FAIL: " + msg);
  process.exit(1);
}

for (const len of [0, 1, 55, 56, 63, 64, 65, 119, 120, 200]) {
  const m = crypto.randomBytes(len);
  const got = Buffer.from(W.sha256(new Uint8Array(m))).toString("hex");
  if (got !== crypto.createHash("sha256").update(m).digest("hex")) fail("sha256 of " + len + " bytes");
}

const c = crypto.createHash("sha256").update("pawpatrol test vector").digest();
for (const block of [0, 1, 255, 65536, 4294967296 + 5]) {
  const le = Buffer.alloc(8);
  le.writeBigUInt64LE(BigInt(block));
  const want = crypto.createHash("sha256").update(Buffer.concat([c, le])).digest("hex");
  if (Buffer.from(W.seedFor(new Uint8Array(c), block)).toString("hex") !== want) fail("seedFor(" + block + ")");
}

const mod = new WebAssembly.Module(fs.readFileSync(wasmPath));
function instance() {
  return new WebAssembly.Instance(mod, {}).exports;
}

// 与服务端测试里的跨语言向量一致：C 如上，难度 5000，第一个解是 2109。
const difficulty = 5000n;
const target = (2n ** 64n - 1n) / difficulty;
let nonce = null;
W.solve(instance(), { c: c.toString("hex"), target: target.toString(), nonceBits: 16, start: 0, step: 1, limit: 64 }, (m) => {
  if (m.nonce) nonce = m.nonce;
});
if (nonce !== "2109") fail("expected nonce 2109, got " + nonce);

// 用解释执行模式独立验证这个答案。
const ex = instance();
ex._initialize();
const ctx = ex.hashwx_alloc(0);
const seedPtr = ex.hashwx_seed(ctx);
new Uint8Array(ex.memory.buffer, seedPtr, 32).set(W.seedFor(new Uint8Array(c), 0));
ex.hashwx_make(ctx, seedPtr);
const hash = BigInt.asUintN(64, ex.hashwx_exec(ctx, 2109n));
if (hash !== 0x7cdd829b07d22n) fail("hash of the solution is 0x" + hash.toString(16));

console.log("challenge worker OK (sha256, seed, solve, verify)");
