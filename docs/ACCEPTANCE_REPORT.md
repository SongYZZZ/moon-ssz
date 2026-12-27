# 内部终审交付验收报告（`SongYZZZ/moon-ssz` `v0.3.0`）

本文档严格按照《MoonBit 黑客松项目全生命周期开发、合规审计与最终验收规范》第二十五节与第二十六节编制。所有检查项状态仅使用 `PASS`、`FAIL`、`UNVERIFIED` 或带依据的 `NOT APPLICABLE`，每项结论均附实测证据来源。

---

## 1. 当前参赛规则及来源（状态：`PASS`）

- **核查日期**：2026-12-27（Asia/Shanghai）
- **适用赛期**：2026 MoonBit 黑客松十二月赛（验收快照截止：北京时间 2026-12-31 23:59，2027 年 1 月第一周验收）
- **已核验官方来源（实测 HTTP 200 及组委会验收指南通知）**：
  1. 十二月赛验收指南通知（2026-12-27）：明确 9 项验收要求（MoonBit 为主要实现语言且 **`moonc >= 1.0.0-rc3`**、GitHub 公开可访问且提交记录清晰、源码结构清晰完成声明核心功能、可复现 `README.md`、CI 覆盖检查／构建／测试、至少 1 个可运行示例、覆盖核心路径的测试、发布到 `mooncakes.io`、OSI 认可开源许可证及第三方合规），并以 `Milky2018/abc2midi` 作为 70 分基准参照。
  2. `https://moonbitlang.github.io/Hackathon2026/`、`https://moonbitlang.github.io/Hackathon2026/events/2026-12/` 与 `https://github.com/moonbitlang/Hackathon2026`。
  3. 飞书官方章程 `https://bxup9uklfcb.feishu.cn/wiki/Dx4Bwd6D1i3GfHkajQCcF7SznEd`：4 项各 25 分季度评选标准（工程深度与实现强度、技术贡献与攻关、生态增量、开发与验证能力）。
  4. `https://mooncakes.io/` 与 `https://docs.moonbitlang.com/`：核实官方最新发布工具链为 `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9`。
  5. 组委会初审反馈邮件（2026-12-11）：要求恢复标准 Apache-2.0 第五、七、九节完整条款，确认标准全文无保留适用并补齐一致的许可文本（自 `0.2.1` 起已逐字节对齐官方原文并在 CI 双重锁定 SHA-256）。

## 2. 项目核心价值与生态查重结果（状态：`PASS`）

- **检索范围与日期**：2026-12-09 初查、2026-12-11 二轮复查、2026-12-20 三轮复查、2026-12-26 四轮复查、**2026-12-27 五轮实时检索** `mooncakes.io` 注册表（`moon search`）与 GitHub MoonBit 仓库。
- **多词根关键词**：`ssz`、`simple serialize`、`hash_tree_root`、`HashTreeRoot`、`merkleize`、`gindex`、`generalized index`、`multiproof`、`remerkleable`、`eip-7495`、`eip-7916`。
- **近邻源码逐功能对比**：核查 `poteto0/endor`、`ShiChengxu/moonappend`（RFC 9162 顺序日志树）、`MoonSecureCodec` 源码树，确认 MoonBit 生态无其他 Ethereum SSZ 二进制编解码、零全量解码切片／补丁、零哈希稀疏 `HashTreeRoot` 及广义索引 Multi-Proof 实现。详见 [`docs/ECOSYSTEM_REVIEW.md`](ECOSYSTEM_REVIEW.md)。

## 3. 当前 Git Commit SHA 和版本（状态：`PASS`）

- **模块名称**：`SongYZZZ/moon-ssz`
- **当前版本**：`0.3.0`（`moon.mod` 与 `version.mbt` `library_version()` 单一真相源一致）
- **代码基准提交**：以本仓库 `main` 分支最新公开提交为准（累计连续有效提交 **25 次**，对应 CI Run 见 GitHub `commits/main`）。
- **有效代码规模**：实测 **52 个 `.mbt` 文件**，共 **14,730 行**有效非空非注释 MoonBit 代码（核心库 18 文件 `9,934` 行、测试 18 文件 `4,239` 行、CLI 入口 5 文件 `62` 行、11 个示例 `495` 行；总行数 `16,135` 行）。

## 4. 标准符合性检查结果（状态：`PASS`）

- **目标标准**：Ethereum Consensus Specifications — Simple Serialize (`simple-serialize.md`)、SSZ Merkle Proofs (`merkle-proofs.md`)、NIST FIPS 180-4 (SHA-256)，以及可选草案扩展 EIP-7495 (`StableContainer[N]`) 与 EIP-7916 (`ProgressiveList[T]`、`ProgressiveBitlist`)。
- **逐条款验证**：全部必选基础类型、复合类型、非法类型拦截（含变长 `Vector` `N * 4` 偏移表 `Int32` 溢出拦截）、偏移单调性与零间隙反序列化不变量、零全量解码局部切片与原位变长偏移重写补丁、零哈希稀疏 Merkleization、广义索引代数与单／多分支证明（含类型化路径级证明校验）均已实现并交叉验证。逐章节 8 列矩阵详见 [`docs/CONFORMANCE.md`](CONFORMANCE.md)。

## 5. 核心功能完成情况（状态：`PASS`）

- 12 项核心需求（`REQ-01` 至 `REQ-12`）全部实现并通过对应单测、示例、CLI 与外部差分验证，无 `TODO`、占位返回值或硬编码样例分支。9 列追踪矩阵详见 [`docs/REQUIREMENTS_TRACEABILITY.md`](REQUIREMENTS_TRACEABILITY.md)。

## 6. 工具链和依赖版本（状态：`PASS`）

- **操作系统及架构**：Windows 10/11 x86_64（本地开发环境）+ Ubuntu 24.04 x86_64（GitHub Actions CI 环境）
- **MoonBit 工具链**：`moon 0.1.20261218 (6ec65ea 2026-12-18)` / `moonc v1.0.0-rc3+59b6157b9 (2026-12-22)` / `moonrun 0.1.20261218`（满足 `moonc >= 1.0.0-rc3`）
- **运行时直接与传递依赖**：仅标准库 `moonbitlang/core`（零第三方 Mooncakes 依赖、零 C FFI）
- **外部测试对照环境**：Python 3.12/3.13 + `ethereum/remerkleable 0.1.28` + 独立 Python EIP-7495/7916 规范预言机（仅用于 `scripts/diff_remerkleable.py`，不随包分发）

## 7. 构建目标及构建结果（状态：`PASS`）

| 构建目标 | 静态检查 (`--deny-warn`) | Debug 构建与测试 | Release 构建与测试 (`--release`) | 状态 |
| --- | --- | --- | --- | --- |
| `native` | 0 警告、0 错误 | `main.exe` + `177/177` 测试通过 | `_build/native/release/build/cmd/main/main.exe` + `177/177` 测试通过 | `PASS` |
| `js` | 0 警告、0 错误 | `main.js` + `177/177` 测试通过 | `_build/js/release/build/cmd/main/main.js` + `177/177` 测试通过 | `PASS` |
| `wasm-gc` | 0 警告、0 错误 | `main.wasm` + `177/177` 测试通过 | `_build/wasm-gc/release/build/cmd/main/main.wasm` + `177/177` 测试通过 | `PASS` |
| `wasm` | 0 警告、0 错误 | `main.wasm` + `177/177` 测试通过 | `_build/wasm/release/build/cmd/main/main.wasm` + `177/177` 测试通过 | `PASS` |

## 8. 实际执行的命令及退出码（状态：`PASS`）

| 执行命令 | 退出码 | 结果摘要 |
| --- | ---: | --- |
| `moon version --all` | `0` | `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9` |
| `moon fmt --check` | `0` | 格式零差异 |
| `moon info` | `0` | 全仓 `*.mbti` 公共接口快照一致 |
| `moon check --target all --deny-warn` | `0` | 四后端 0 警告通过 |
| `moon test --target all --deny-warn` | `0` | 四后端 Debug 各 `Total tests: 177, passed: 177, failed: 0.` |
| `moon test --target all --release --deny-warn` | `0` | 四后端 Release 各 `Total tests: 177, passed: 177, failed: 0.` |
| `moon build --target <native\|js\|wasm-gc\|wasm> --release` | `0` | 四后端 Release 构建全部成功 |
| `moon run examples/<11 个示例>` | `0` | 11/11 示例运行输出正常 |
| `python scripts/diff_remerkleable.py` | `0` | `126/126 passed, 0 failed (valid=72, proofs=6, invalid=12, slice_patch=12, eip_7495_7916=24)` |
| `_build/native/release/build/cmd/main/main.exe decode '"bool"' 0x02` | `1` | 非法输入输出结构化 `InvalidBool` JSON 并以退出码 `1` 终止 |

## 9. 单元测试和集成测试结果（状态：`PASS`）

- 18 个 `*_test.mbt` 测试文件共 **177 个具名测试**在 `native`、`js`、`wasm-gc`、`wasm` 四后端 Debug 与 Release 模式全部 `177/177` 通过，覆盖 SHA-256、`UInt128`/`UInt256`、全类型 Schema/Value/JSON/DSL、编解码、零全量解码局部切片（含位索引 `[bit_idx]`）与原位变长偏移重写补丁（`ssz_patch_by_path`）、稀疏 Merkleization、单／多分支证明、类型化路径级证明校验（`verify_single_proof_by_path` / `verify_multi_proof_by_paths`）、`MerkleCache`、EIP-7495/7916、12 种信标链真实容器与公共 API 错误边界。

## 10. CLI 端到端验证结果（状态：`PASS`）

- 对编译产出的原生 Release 二进制 `_build/native/release/build/cmd/main/main.exe` 逐一实测全部 **14 个公开子命令**：`version`、`help`、`encode`、`decode`、`slice`、`patch`、`hash-tree-root`、`gindex`、`prove`、`verify-proof`、`multiproof`、`verify-multiproof`、`inspect`、`bench`，均返回 `{"ok":true,...}` 且退出码为 `0`。
- 对未知子命令、参数数量错误、非法布尔字节 `0x02`、非法路径实测返回 `{"ok":false,"error":{...}}` 且进程退出码为 `1`。

## 11. 边界测试与随机测试结果（状态：`PASS`）

- **确定性随机与属性测试**：内置固定种子 Park-Miller PRNG 共执行 **1,700 轮**跨后端一致的随机属性与畸形 fuzz 测试（`property_test.mbt` 1,050 轮、`conformance_test.mbt` 250 轮随机多证明、`adversarial_test.mbt` 400 轮随机畸形字节流）。
- **红队专项边界测试（`redteam_boundary_test.mbt`、`slice_patch_proof_test.mbt`）**：覆盖 `limit = 0` 的 `List`/`ByteList`/`Bitlist` 闭区间端点、128 变体 `Union` 上界 `selector = 127` 与 129 变体拒绝、`65536 * 65536` 定长向量及 `600,000,000` 变长向量 `N * 4` 偏移表 `Int32` 溢出拦截、`Vector` 元素上限预算拦截、`2^60` 至 `2^64 - 1` 列表 `chunk_count` 无乘法溢出求根与路径闭区间端点（`[0]` 与 `[limit - 1]`）、`7/8/9` 位与 `31/32/33` 字节与 `255/256/257` 位分块阈值邻域、伪造叶子值与位索引篡改的路径级证明拒绝。

## 12. 独立参考实现对比（状态：`PASS`）

- 通过 `scripts/diff_remerkleable.py` 调用 Ethereum 官方 Python 参考库 `ethereum/remerkleable 0.1.28` 及独立 Python EIP-7495 / EIP-7916 规范预言机对拍 **126 组用例**（72 组有效编解码与 `HashTreeRoot`、6 组单／多分支证明独立校验、12 组畸形 SSZ 拒绝测试、12 组局部切片与变长偏移重写 `patch` 对拍、24 组 EIP-7495 `StableContainer` 与 EIP-7916 `ProgressiveList` / `ProgressiveBitlist` 编码＋求根＋证明对拍），结果 **126/126 通过，0 失败**，机器可读明细保存于 [`docs/interop-results.json`](interop-results.json)。

## 13. 性能测试及复现方法（状态：`PASS`）

- 在 Windows x86_64、`moonc v1.0.0-rc3+59b6157b9` `--release` 模式下执行 `bench 5000`（每轮含 112 字节 `BeaconBlockHeader` 编解码 + 求根 + `List[uint64, 2^40]` 深度 38 稀疏求根 + 双目标 Multi-Proof 生成与校验）：
  - `wasm-gc`：`413.91 ms`（约 `12,080` 轮/秒）
  - `native`：`568.50 ms`（约 `8,795` 轮/秒）
  - `js`：`1,197.50 ms`（约 `4,175` 轮/秒）
  - 各后端输出 JSON 与 32 字节根逐字符一致。复现命令见 [`docs/BENCHMARKS.md`](BENCHMARKS.md)。

## 14. 开源许可证检查结果（状态：`PASS`）

- 根目录 [`LICENSE`](../LICENSE) 直接采用 `https://www.apache.org/licenses/LICENSE-2.0.txt` 官方完整原文（202 行、11,358 字节、LF 换行，SHA-256 为 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`），第 1 至第 9 节（含第 5、7、8、9 节）及附录完整无删改。
- 根目录 [`NOTICE`](../NOTICE)、[`moon.mod`](../moon.mod)（`license = "Apache-2.0"`）、[`README.md`](../README.md)、[`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) 与发布包内 `LICENSE` 一致，并在 GitHub Actions CI 中通过 `sha256sum -c` 自动强制校验。

## 15. 第三方来源检查结果（状态：`PASS`）

- 核心与示例源码 100% 为原创纯 MoonBit 实现，仅依赖 `moonbitlang/core`（Apache-2.0），未复制或重新授权任何无权再分发的第三方源码。
- 参考规范（Ethereum Consensus Specs CC0、EIP-7495/7916、NIST FIPS 180-4 公有领域向量）与外部仅测试工具（`ethereum/remerkleable`，MIT，未打包）已在 [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) 中完整记录。

## 16. GitHub 公开可访问性检查（状态：`PASS`）

- **公开仓库地址**：`https://github.com/SongYZZZ/moon-ssz`（默认分支 `main`）。
- 在不携带任何 `Authorization` 凭据的匿名 HTTP 请求下核验仓库主页与 Git 克隆端点均可公开访问（`HTTP 200`，`private: false`），且仓库名称、模块名 `SongYZZZ/moon-ssz` 与参赛材料一致。

## 17. CI 检查结果（状态：`PASS`）

- `.github/workflows/ci.yml` 包含三大作业：
  1. `moonbit`：`LICENSE` SHA-256 校验、`moon fmt --check`、四后端 `moon check --target all --deny-warn`、四后端 Debug & Release `moon test --target all [--release] --deny-warn`、Debug & Release 构建、`moon info` 差异检查、native Release CLI 14 子命令与错误退出码实测、11 个示例运行、`moon package --list`。
  2. `interop-remerkleable`：Ubuntu + Python 3.12 在线安装 `remerkleable` 并运行 126 组差分套件。
  3. `registry-install`：干净环境执行 `moon new` + `moon add SongYZZZ/moon-ssz@0.3.0`，校验下载包内 `LICENSE` SHA-256 并在四后端运行公开 API。

## 18. Mooncakes 发布及独立安装验证（状态：`PASS`）

- 已发布至 `https://mooncakes.io/docs/SongYZZZ/moon-ssz`（版本 `0.3.0`，下载地址 `https://download.mooncakes.io/user/SongYZZZ/moon-ssz/0.3.0.zip`），实测核验发布归档内含完整无删减 `LICENSE`（SHA-256 `cfc7749b...`）、`NOTICE` 及全部子包 `README.md`。
- 在脱离开发工作区的独立干净目录中通过匿名 `git clone` 冷启动复现 README 构建／测试指令，并创建独立消费者工程安装 `SongYZZZ/moon-ssz@0.3.0` 在 `native`、`js`、`wasm-gc`、`wasm` 四后端调用公开 API 验证通过。

## 19. 申报承诺与实际交付一致性（状态：`PASS`）

- 仓库实现、公开 API、14 命令 CLI、11 个示例、测试规模（177 具名测试 × 4 后端 + 126 组外部差分）、许可证全文及项目链接与技术素材一致，无夸大未实现功能或指向错误仓库问题。

## 20. 未完成事项、已知限制及剩余风险（状态：`PASS`）

- **已知合理边界**：
  1. `MAX_GINDEX_DEPTH = 62`：受 `UInt64` 位宽约束，广义索引最大树深为 62 层（足以覆盖 Ethereum SSZ `2^40` 乃至 `2^60` 列表上限），超过 62 层返回确定性 `GindexOverflow`。
  2. EIP-7495 与 EIP-7916 属于仍在演进中的 Ethereum Draft EIP：本项目实现 EIP-7495 `StableContainer[N]`（带 `Bitvector[N]` 活跃位向量）及 EIP-7916 `ProgressiveList[T]` 与 `ProgressiveBitlist`；后续草案另行拆分的无内联位掩码 `ProgressiveContainer` 变体不在本模块范围内。
  3. Windows PowerShell 5.1 向原生 `.exe` 传递内联 JSON 参数时需转义内部双引号 `\"`（已在 `README.md` 单独提供 PowerShell 5.1 示例）。

---

## 内部提交门禁结论

**READY：已核验的核心要求全部通过，可以进入人工提交复核。**
