# hashwx.wasm

`hashwx.wasm` 是 [tevador/hashwx](https://github.com/tevador/hashwx)（LGPL-3.0-or-later）用 Emscripten 编译出来的 WebAssembly 1.0 模块，原样内嵌：

- 服务端用 [wazero](https://github.com/tetratelabs/wazero) 运行它验证答案（解释执行模式）。
- 同一份文件内嵌在验证页里，浏览器用编译模式求解。

| 项 | 值 |
|---|---|
| sha256 | `b1a0dbb3ef444d3c7069e0a5e0a0273ffa4cf8fef62cbbe43761c02f7cd6aff5` |
| 大小 | 12541 字节 |
| 导出 | `hashwx_alloc`、`hashwx_make`、`hashwx_exec`、`hashwx_free`，以及浏览器胶水代码用的 `hashwx_seed`、`hashwx_registers`、`hashwx_memory`、`hashwx_module`、`hashwx_module_size`、`hashwx_exec_begin`、`hashwx_exec_final`、`_initialize` |
| 导入 | 无 |
| 上游对照 | 与上游 `74b567a`（2026-09-20）的 API 一致，并通过上游 `src/tests.c` 的四组测试向量（见 `challenge_test.go`） |

更换这个文件时，同时更新上面的 sha256 和 `TestEmbeddedWasmChecksum`，并确认上游测试向量仍然通过。

LGPL 要求：本仓库没有修改 HashWX，源码见上游仓库；使用者可以把这个文件替换成自己编译的版本。
