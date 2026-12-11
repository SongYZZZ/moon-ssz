# `SongYZZZ/moon-ssz` 终审与复审自查报告（`v0.2.2`）

- **自查日期**：2026-12-11（Asia/Shanghai）
- **公开仓库**：`https://github.com/SongYZZZ/moon-ssz`（默认分支：`main`）
- **Mooncakes 包**：`https://mooncakes.io/docs/SongYZZZ/moon-ssz`（版本：`0.2.2`）
- **自查依据**：《MoonBit 黑客松项目全生命周期开发、合规审计与最终验收规范》（27 节终审规范）、`osc2026-guide` 验收标准、2026 MoonBit 黑客松飞书章程及 12 月初审反馈意见。
- **完整 20 项内部验收报告**：详见 [`docs/ACCEPTANCE_REPORT.md`](ACCEPTANCE_REPORT.md)。

---

## 初审驳回项修复与红队复审加固摘要

1. **标准 Apache-2.0 全文无保留一致性（`0.2.1` -> `0.2.2` 持续锁定）**：
   - 根目录 `LICENSE` 逐字节等于 Apache Software Foundation 官方完整原文（`https://www.apache.org/licenses/LICENSE-2.0.txt`，202 行、11,358 字节，SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`），完整包含第 1 至第 9 节全部子句与附录，附根目录 `NOTICE`。
   - `.gitattributes` 锁定 `LICENSE text eol=lf`；CI 在源码检出与 `mooncakes.io` 在线安装后双重执行 `sha256sum -c` 硬性校验。
2. **独立红队边界审查加固（`0.2.2`）**：
   - 将 `chunk_count`、`hash_tree_root`、`resolve_node_by_bits` 与 `compile_path` 中的块上限计算统一升级为无乘法溢出的 `ceil_div_u64` / `basic_seq_chunk_count`，消除 `limit` 接近 `2^60..2^64-1` 时的 `UInt64` 算术溢出隐患。
   - 在 `schema.mbt` 中增加 64 位受检定长字节数校验（`fixed_byte_length_i64`），拦截嵌套大定长向量 `Int32` 溢出，杜绝定长列表反序列化除零风险。
   - 移除 `scripts/diff_remerkleable.py` 与 `scripts/verify_all.ps1` 中的开发机绝对路径回退，确保任意干净环境可移植复现。
   - 新增 `redteam_boundary_test.mbt`（三后端具名测试达 **170/170**）并将官方 `ethereum/remerkleable` 差分测试扩充至 **90/90**（`0` 失败），补齐 [`docs/CONFORMANCE.md`](CONFORMANCE.md)、[`docs/REQUIREMENTS_TRACEABILITY.md`](REQUIREMENTS_TRACEABILITY.md) 与 [`docs/ACCEPTANCE_REPORT.md`](ACCEPTANCE_REPORT.md)。
