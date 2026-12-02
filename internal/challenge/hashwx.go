package challenge

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"sync"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// hashwxWasm 是 HashWX（https://github.com/tevador/hashwx，LGPL-3.0）用 Emscripten
// 编译出来的 WebAssembly 1.0 模块，来源和校验值见 README.md。
// 服务端用它验证答案，同一份文件也内嵌在验证页里给浏览器求解，保证两边算出的哈希一致。
//
//go:embed hashwx.wasm
var hashwxWasm []byte

// hashwx_alloc 的类型参数：0 是解释执行，1 是编译成 wasm 子模块（只在浏览器里用）。
const hashwxInterpreted = 0

// Hasher 在 wazero 里运行 HashWX，计算 H_seed(nonce)。
//
// 只有一个 wasm 实例（模块固定占用约 16MiB 线性内存），用互斥锁串行化。
// 一次 make+exec 只要几十微秒，而且只有第一次见到某个 cookie 时才需要算。
type Hasher struct {
	mu      sync.Mutex
	rt      wazero.Runtime
	makeFn  api.Function
	execFn  api.Function
	mem     api.Memory
	ctxPtr  uint64
	seedPtr uint32
}

// NewHasher 编译并实例化 HashWX 模块。
func NewHasher(ctx context.Context) (*Hasher, error) {
	rt := wazero.NewRuntime(ctx)
	h, err := newHasher(ctx, rt)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}
	return h, nil
}

func newHasher(ctx context.Context, rt wazero.Runtime) (*Hasher, error) {
	// 模块没有任何导入；Emscripten 的 --no-entry 构建要先调用 _initialize。
	mod, err := rt.InstantiateWithConfig(ctx, hashwxWasm, wazero.NewModuleConfig().WithStartFunctions("_initialize"))
	if err != nil {
		return nil, fmt.Errorf("instantiate hashwx: %w", err)
	}
	fns := map[string]api.Function{}
	for _, name := range []string{"hashwx_alloc", "hashwx_seed", "hashwx_make", "hashwx_exec"} {
		fn := mod.ExportedFunction(name)
		if fn == nil {
			return nil, fmt.Errorf("hashwx module does not export %s", name)
		}
		fns[name] = fn
	}

	res, err := fns["hashwx_alloc"].Call(ctx, hashwxInterpreted)
	if err != nil {
		return nil, fmt.Errorf("hashwx_alloc: %w", err)
	}
	// 返回 NULL 表示内存不够，-1（HASHWX_NOTSUPP）表示不支持这种类型。
	ctxPtr := uint32(res[0])
	if ctxPtr == 0 || ctxPtr == ^uint32(0) {
		return nil, errors.New("hashwx_alloc failed")
	}
	res, err = fns["hashwx_seed"].Call(ctx, uint64(ctxPtr))
	if err != nil {
		return nil, fmt.Errorf("hashwx_seed: %w", err)
	}
	return &Hasher{
		rt:      rt,
		makeFn:  fns["hashwx_make"],
		execFn:  fns["hashwx_exec"],
		mem:     mod.Memory(),
		ctxPtr:  uint64(ctxPtr),
		seedPtr: uint32(res[0]),
	}, nil
}

// Hash 用 32 字节的 seed 生成一个哈希函数，返回它对 nonce 的结果。
func (h *Hasher) Hash(ctx context.Context, seed [SeedSize]byte, nonce uint64) (uint64, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.mem.Write(h.seedPtr, seed[:]) {
		return 0, errors.New("hashwx seed buffer out of range")
	}
	if _, err := h.makeFn.Call(ctx, h.ctxPtr, uint64(h.seedPtr)); err != nil {
		return 0, fmt.Errorf("hashwx_make: %w", err)
	}
	res, err := h.execFn.Call(ctx, h.ctxPtr, nonce)
	if err != nil {
		return 0, fmt.Errorf("hashwx_exec: %w", err)
	}
	return res[0], nil
}

// Close 释放 wasm 运行时。
func (h *Hasher) Close(ctx context.Context) error {
	return h.rt.Close(ctx)
}

// LazyHasher 在第一次用到时才创建 Hasher。需要验证的情况很少见（detector 没有策略时），
// 平时不必为 wasm 实例占着内存。初始化失败后一直返回同一个错误，由调用方按 fail-open 处理。
type LazyHasher struct {
	once sync.Once
	h    *Hasher
	err  error
}

// Hash 实现 HashFunc。
func (l *LazyHasher) Hash(ctx context.Context, seed [SeedSize]byte, nonce uint64) (uint64, error) {
	l.once.Do(func() {
		// 实例要活过这一次请求，不能用请求的 ctx。
		l.h, l.err = NewHasher(context.Background())
	})
	if l.err != nil {
		return 0, l.err
	}
	return l.h.Hash(ctx, seed, nonce)
}

// Close 释放已经创建的 Hasher；之后再调用 Hash 会返回错误。
func (l *LazyHasher) Close(ctx context.Context) error {
	l.once.Do(func() { l.err = errors.New("hashwx is closed") })
	if l.h == nil {
		return nil
	}
	return l.h.Close(ctx)
}

// Wasm 返回内嵌的 hashwx.wasm 的副本，验证页把它交给浏览器求解。
func Wasm() []byte {
	return append([]byte(nil), hashwxWasm...)
}
