# `SongYZZZ/moon-ssz` 终审与复审自查报告（`v0.3.0`）

- **自查日期**：2026-12-27（Asia/Shanghai）
- **公开仓库**：`https://github.com/SongYZZZ/moon-ssz`（默认分支：`main`）
- **Mooncakes 包**：`https://mooncakes.io/docs/SongYZZZ/moon-ssz`（版本：`0.3.0`）
- **自查依据**：《MoonBit 黑客松项目全生命周期开发、合规审计与最终验收规范》（27 节终审规范）、组委会十二月验收指南（9 项要求，`moonc >= 1.0.0-rc3`）及 26 条历史问题回归核查清单。
- **完整 20 项内部验收报告**：详见 [`docs/ACCEPTANCE_REPORT.md`](ACCEPTANCE_REPORT.md)。

---

## 核心能力升级与红队复审加固摘要（`v0.3.0`）

1. **标准 Apache-2.0 全文无保留一致性（自 `0.2.1` 起持续锁定）**：
   - 根目录 `LICENSE` 逐字节等于 Apache Software Foundation 官方完整原文（`https://www.apache.org/licenses/LICENSE-2.0.txt`，202 行、11,358 字节，SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`），完整包含第 1 至第 9 节全部子句与附录，附根目录 `NOTICE`。
   - CI 在源码检出与 `mooncakes.io` 在线安装后双重执行 `sha256sum -c` 硬性校验。
2. **零全量解码原位补丁、类型化路径级证明校验与红队算术边界加固（`0.3.0`）**：
   - 在 `schema.mbt`、`codec.mbt`、`slice.mbt` 中补齐变长元素 `Vector(elem, n)` 偏移表 `n * 4` 的 32 位有符号乘法溢出拦截与 `budget.max_list_elements` 元素上限检查。
   - 新增 `ssz_patch_by_path` 变长偏移增量原位二进制补丁、位字段 `[bit_idx]` 局部切片查询、类型化路径级证明校验器 `verify_single_proof_by_path` / `verify_multi_proof_by_paths`、CLI `patch` 子命令（共 14 个子命令）及第 11 个可运行示例 `examples/slice_and_patch`。
   - 在 `moonc v1.0.0-rc3+59b6157b9` 下通过全四后端（`native`、`js`、`wasm-gc`、`wasm`）Debug 与 Release 测试（各 **177/177**），并将外部 Python 差分测试（`scripts/diff_remerkleable.py`）扩充至 **126/126**（含 `remerkleable` 切片／变长补丁对拍与 24 组独立 EIP-7495 / EIP-7916 规范预言机向量）。
