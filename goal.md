# SongYZZZ/moon-ssz 项目目标与工程规格书

> 本文档定义 `SongYZZZ/moon-ssz` 的项目边界、数据流、架构取舍、初验（`0.1.0`）与终验（`0.2.0`）计划及验收标准。文中未实测的规模与性能数字均标注为「拟定验收目标」，最终交付以固定语料和 CI 实测数据为准。

## 1. 项目基本信息

| 项目字段 | 内容 |
| --- | --- |
| 模块名 | `SongYZZZ/moon-ssz` |
| 代码仓库 | `https://github.com/SongYZZZ/moon-ssz` |
| 开源协议 | `Apache-2.0`（根目录 `LICENSE` 完整无删减采用官方标准文本，附 `NOTICE`） |
| 开发语言 | 纯 MoonBit（仅依赖 `moonbitlang/core`，零外部第三方依赖、零 C FFI） |
| 工具链版本 | `moonc v1.0.0-rc3+59b6157b9`（支持 `native`、`js`、`wasm-gc`、`wasm` 四后端） |
| 初验版本 / 终验版本 | `0.1.0`（核心编解码、稀疏 Merkleization 与单字段证明）/ `0.3.0`（多字段证明、类型化路径级证明校验、局部切片与原位变长偏移补丁、增量缓存、EIP-7495 / EIP-7916 扩展、标准 Apache-2.0 全文核验与 126 组外部差分） |
| 规范依据 | Ethereum Consensus Specs SSZ（Simple Serialize）、Merkle Proofs（Generalized Index）、EIP-7495 `StableContainer`、EIP-7916 `ProgressiveList`、NIST FIPS 180-4 SHA-256 |

## 2. 项目最终定位与完整数据流

`SongYZZZ/moon-ssz` 定位为面向 Ethereum 共识层与可验证状态证明场景的纯 MoonBit SSZ 编解码与 Merkle 证明引擎。它覆盖从 Schema 描述、规范二进制编解码、零哈希稀疏 `HashTreeRoot` 计算、广义索引（Generalized Index，简称 Gindex）代数推导，到单字段/多字段 Merkle 证明生成与离线校验的完整链路。

```text
  +--------------------+      +-------------------------+      +------------------------+
  | Schema (DSL/API)   |      | 业务数据 (SszValue/JSON) |      | 不可信 .ssz 二进制流    |
  +---------+----------+      +------------+------------+      +-----------+------------+
            |                              |                               |
            +---------------+--------------+                               |
                            v                                              v
                  +--------------------+                         +--------------------+
                  | 规范 SSZ 编码器     |                         | 严格 SSZ 解码器     |
                  | (codec.mbt)        |                         | 偏移单调/无间隙/预算 |
                  +---------+----------+                         +---------+----------+
                            |                                              |
                            +----------------------+-----------------------+
                                                   v
                                      +-------------------------+
                                      | SszValue + SszType 校验  |
                                      +------------+------------+
                                                   |
                        +--------------------------+--------------------------+
                        v                                                     v
           +---------------------------+                         +-------------------------+
           | 零哈希稀疏 Merkleization   |                         | 路径 -> Gindex 编译器    |
           | (pack/merkleize/mix_in)   |                         | (path.mbt + gindex.mbt) |
           | EIP-7495 / EIP-7916       |                         | 受检 UInt64 树索引代数   |
           +------------+--------------+                         +------------+------------+
                        |                                                     |
                        +--------------------------+--------------------------+
                                                   v
                                      +-------------------------+
                                      | Single / Multi-Proof    |
                                      | 生成与最小辅助分支校验   |
                                      +------------+------------+
                                                   |
                                                   v
                                      +-------------------------+
                                      | 32 字节 HashTreeRoot    |
                                      | 与可验证状态证明 JSON/CLI|
                                      +-------------------------+
```

## 3. 项目解决的实际问题与真实使用场景

SSZ 不仅是序列化格式，也是 Ethereum 共识层把复杂嵌套状态映射为固定 32 字节承诺（`HashTreeRoot`）并支持任意子字段证明的底层基础。MoonBit 生态在浏览器 Wasm、Node.js 与原生工具链上缺少可直接运行的 SSZ 与 Merkle 证明实现。本项目面向以下 3 类真实使用场景：

1. **浏览器 / Wasm 轻客户端状态证明验证**：轻客户端收到区块头 `BeaconBlockHeader` 的 `state_root` 后，无需下载完整信标状态（Beacon State），只需通过 `wasm-gc` 或 `js` 编译产物验证单个或多个字段（例如 `validators[i].effective_balance`、`finalized_checkpoint.root`）的 Gindex Single-Proof / Multi-Proof，即可离线确认状态真伪。
2. **可验证审计快照的字段级选择披露**：业务系统或托管平台把状态快照建模为 SSZ `Container` 或 EIP-7495 `StableContainer`，对外公开 32 字节根承诺；面对外部审计时，通过路径编译器（如 `accounts[12].balance`）生成最小辅助哈希集合的 Multi-Proof，只披露被查字段而不暴露其余记录。
3. **节点 `.ssz` 离线夹具的严格反序列化与 JSON 桥接**：测试工具、浏览器插件或离线排查脚本需要读取节点导出的 `.ssz` 二进制文件，拒绝非规范偏移、尾部垃圾字节、非法布尔值或越界 `Bitlist`，并将合法数据转换为可读 JSON 或重新编码校验。

## 4. 与现有项目的区别及规范依据

2026-12-09 对 Mooncakes（4,353 个公开模块索引）与 GitHub MoonBit 仓库进行了双站检索排重，针对关键词 `ssz`、`hash_tree_root`、`HashTreeRoot`、`gindex`、`generalized index`、`remerkleable` 的命中结果均为 0。针对名称或领域相近的已有项目进行了源码核查：

| 参考项目 | 实际功能定位 | 与 `SongYZZZ/moon-ssz` 的本质差异 |
| --- | --- | --- |
| `poteto0/endor` | 核查其源码树后确认不包含 SSZ 编解码或 Merkleization 实现文件 | 不覆盖 SSZ 类型系统、偏移表校验与 Gindex 证明 |
| `ShiChengxu/moonappend` | 实现 RFC 9162 证书透明度风格的追加日志（Append-Only Log）Merkle 树 | 面向顺序日志一致性证明，不是 SSZ 固定 32 字节分块、零哈希填充或 `mix_in_length` 结构化树 |
| `MoonSecureCodec` | 面向文件清单的哈希树与通用编解码工具 | 不实现 Ethereum SSZ 二进制规范、偏移单调性规则、`Bitlist` 哨兵位或 Gindex 多分支证明 |

本项目严格遵循以下公开技术规范：

- Ethereum Consensus Specs — Simple Serialize (SSZ)：基础类型、复合类型、偏移量编码、`pack` / `merkleize` / `mix_in_length` / `mix_in_selector`。
- Ethereum Consensus Specs — SSZ Merkle Proofs：广义索引位运算、`get_branch_indices`、`get_path_indices`、`get_helper_indices`、单分支与多分支根重算。
- EIP-7495：`StableContainer[N]` 的 `active_fields` 位向量编码与 `mix_in_active_fields` 稳定 Merkleization。
- EIP-7916：`ProgressiveList` 的 1、4、16、64、256 渐进子树分块 Merkleization。
- NIST FIPS 180-4：纯 MoonBit SHA-256 哈希原语与标准测试向量。

## 5. 项目设计原则与架构方案取舍

- **零外部依赖、三后端一致**：所有 SHA-256、128/256 位无符号整数、SSZ 编解码、稀疏 Merkle 树与 CLI 退出适配全部使用纯 MoonBit 与 `moonbitlang/core` 实现，确保 `native`、`js`、`wasm-gc` 三后端输出一致。
- **内部 `raise`，边界转 `Result`**：库内部使用结构化 `suberror SszError` 快速短路错误；全部公开 API 返回 `Result[T, SszError]`，不向调用方泄漏未捕获异常或 `unwrap` 崩溃。
- **消费者只读枚举适配**：针对跨包枚举只读特性，为所有公开类型、错误阶段、错误类别提供工厂构造函数和 `.to_string()` 比较接口，避免消费者包无法构造枚举变体。
- **动态 Schema 驱动而非宏代码生成**：当前 MoonBit 宏/派生生态尚不适合复杂 SSZ 编译期展开；采用运行时显式 `SszType` + JSON/DSL 解析器，既能在库内静态组合类型，又支持 CLI 与外部差分脚本动态传入任意 Schema。
- **零哈希稀疏跳过而非全量建树**：对上限高达 `2^40` 的 `List` 只在有效数据范围与 log 深度内计算，缺失子树直接查表 `ZERO_HASHES[depth]`，避免 O(limit) 内存爆炸。

## 6. 功能边界与支持矩阵

| 能力域 | `0.1.0`（初验） | `0.2.0`（终验） |
| --- | --- | --- |
| 基础类型 | `Bool`、`Uint8/16/32/64/128/256`、`ByteVector`、`ByteList` | 继承全部并增强边界测试 |
| 复合类型 | `Vector`、`List`、`Bitvector`、`Bitlist`、`Container`、`Union` | 新增 EIP-7495 `StableContainer`、EIP-7916 `ProgressiveList` |
| 严格解码校验 | 偏移单调性、首偏移对齐、无尾部垃圾、布尔 0/1、位向量零填充、位列表哨兵位、Union 选择子 | 继承全部 + `StableContainer` 活跃位校验与资源预算联动 |
| Merkleization | `pack`、`pack_bits`、稀疏 `merkleize`、`mix_in_length`、`mix_in_selector`、`hash_tree_root` | 新增 `merkleize_progressive`、`mix_in_active_fields`、增量 `MerkleCache` |
| 证明体系 | 受检 `UInt64` Gindex 代数、Single-Proof 生成与校验 | 新增 Multi-Proof（`get_helper_indices` + `calculate_multi_merkle_root`）、路径编译器 `compile_path` |
| CLI 与示例 | 基础 CLI + 5 个可运行示例 | 完整 12 命令 CLI + 10 个可运行示例 |
| 外部差分验证 | 单元测试 + 属性/对抗 Harness | 接入 Ethereum 官方 Python `remerkleable` 60+ 组差分测试 |

**明确范围外（Out of Scope）**：

- 完整 Ethereum Beacon Chain 状态转移函数（STF）与分叉选择规则（Fork Choice）。
- libp2p / ReqResp 网络传输协议与 Snappy 压缩帧处理。
- BLS12-381 密码学签名验证或 KZG 多项式承诺。

## 7. 总体架构、模块职责与候选公共 API

根包 `SongYZZZ/moon-ssz` 按职责拆分为以下源码文件，CLI 位于 `cmd/main/`，示例位于 `examples/*/`：

| 模块文件 | 核心职责 | 代表公开 API |
| --- | --- | --- |
| `version.mbt` | 版本单一来源 | `library_version()` |
| `error.mbt` | 结构化错误与边界转换 | `SszError`、`stage()`、`kind()`、`byte_offset()`、`path()`、`to_display()` |
| `budget.mbt` | 资源预算与抗 DoS 上限 | `SszBudget`、`SszBudget::default()`、`SszBudget::strict()` |
| `hex.mbt` | 严格小写十六进制编解码 | `bytes_to_hex()`、`hex_to_bytes()` |
| `sha256.mbt` | FIPS 180-4 SHA-256 与 65 层零哈希表 | `sha256()`、`sha256_pair()`、`zero_hash(depth)` |
| `uint256.mbt` | 纯 MoonBit `UInt128` / `UInt256` 小端整数 | `UInt128::from_decimal()`、`UInt256::from_hex()`、`to_le_bytes()` |
| `schema.mbt` | SSZ 类型描述与构造器 | `ssz_bool()`、`ssz_uint64()`、`ssz_list()`、`ssz_container()`、`ssz_stable_container()`、`ssz_progressive_list()` |
| `value.mbt` | 动态 SSZ 值与 Schema 校验 | `SszValue`、`validate_value()`、`val_uint64()`、`val_container()` |
| `json_codec.mbt` / `schema_dsl.mbt` | JSON 值互转与 Schema DSL 加载 | `parse_schema_json()`、`value_from_json()`、`value_to_json()` |
| `codec.mbt` | 规范 SSZ 编码与严格解码 | `ssz_encode()`、`ssz_decode()`、`ssz_decode_with_budget()` |
| `merkle.mbt` | 零哈希稀疏 Merkleization 与节点提取 | `hash_tree_root()`、`merkleize_chunks()`、`merkleize_progressive()` |
| `gindex.mbt` / `proof.mbt` | 受检 Gindex 代数与单/多分支证明 | `gindex_concat()`、`get_helper_indices()`、`create_single_proof()`、`verify_single_proof()`、`create_multi_proof()`、`verify_multi_proof()` |
| `path.mbt` / `cache.mbt` | 路径编译与增量根缓存 | `compile_path()`、`prove_by_path()`、`MerkleCache::new()`、`update_field()` |

## 8. 核心数据模型与正确性/安全契约

1. **受检 `UInt64` Gindex 运算**：广义索引要求严格大于 0；左移、拼接和深度计算均做上界检查（默认 `max_gindex_depth <= 62`），杜绝静默溢出或死循环。
2. **零哈希稀疏跳过防 OOM**：对 `limit` 高达 `2^40`（`1_099_511_627_776`）的 `List` 与 `Bitlist`，`merkleize` 仅折叠当前实际 chunk 列表，并在每层遇到奇数节点时配对 `ZERO_HASHES[layer]`，最终向上折叠至目标深度，时间与空间复杂度分别为 $O(n + \log L)$ 与 $O(n)$。
3. **偏移单调性与零间隙校验**：可变长 `Container`、`Vector`、`List` 解码时强制校验：首偏移严格等于固定部长度、所有偏移量单调不减（`offset[i] <= offset[i+1]`）、所有偏移均落在输入长度内、且末端不允许残留未消费字节。
4. **位结构与选择子严格性**：`Bool` 仅接受 `0x00` 或 `0x01`；`Bitvector` 末字节未用高位必须全为 0；`Bitlist` 必须存在非零哨兵位、禁止尾随零字节、且位长不超过 `limit`；`Union` 选择子必须合法且 `None` 变体长度必须为 0。
5. **资源预算 `SszBudget`**：统一约束最大输入字节数、最大嵌套深度、最大列表元素数、最大证明节点数与最大 Gindex 深度，阻断深层递归和巨型偏移炸弹。

## 9. 初验阶段计划（`0.1.0`）

- **版本目标**：交付可用的核心 SSZ 编解码器、稀疏 `HashTreeRoot` 引擎、单字段 Gindex 证明和基础 CLI。
- **范围**：全部基础类型、`Vector`、`List`、`Bitvector`、`Bitlist`、`Container`、`Union`；完整严格解码校验；Single-Proof 生成与验证。
- **5 个可运行示例**：`basic_codec`、`bitlist_bitvector`、`beacon_header_root`、`sparse_large_list`、`single_merkle_proof`。
- **拟定验收目标**（以实测为准）：核心 + 测试有效代码 ≥ 2,400 行，具名测试 ≥ 90 个，属性测试 ≥ 500 轮，三后端 `moon test --deny-warn` 全通过，Git 提交 ≥ 7 次（至终验累计 ≥ 12 次）。

## 10. 终验阶段计划（`0.2.0`）

- **版本目标**：补齐 Multi-Proof、路径编译、增量 `MerkleCache`、EIP-7495 `StableContainer`、EIP-7916 `ProgressiveList`、完整 CLI、10 个示例及官方 `remerkleable` 差分验证。
- **新增能力**：
  - `get_helper_indices` 最小辅助哈希集合算法与 `create_multi_proof` / `verify_multi_proof`。
  - `compile_path` 人类可读路径到 Gindex 编译（支持字段、下标、`.__length__`、`.__selector__`、`.__active_fields__`）。
  - `MerkleCache` 顶层字段增量根更新。
  - EIP-7495 `StableContainer` 与 EIP-7916 `ProgressiveList`。
- **10 个可运行示例**：在初验 5 个示例基础上新增 `multi_merkle_proof`、`path_to_gindex`、`union_and_nested`、`stable_and_progressive`、`adversarial_malformed`。
- **拟定验收目标**（以实测为准）：有效非空非注释 MoonBit 代码 4,200–6,000 行，具名测试 ≥ 160 个，属性测试 ≥ 1,000 轮，Ethereum `remerkleable` 差分测试 ≥ 60 组且 0 不一致，三后端全通过。

## 11. 开发里程碑与有效 Git 提交规划（M0–M6）

| 里程碑 | 计划提交数 | 交付物摘要 |
| --- | --- | --- |
| M0：仓库骨架与契约 | 1 | `goal.md`、`moon.mod`、`moon.pkg`、`LICENSE`、`version.mbt`、`error.mbt`、`budget.mbt`、`hex.mbt` 及基础单测 |
| M1：密码原语与大整数 | 1 | `sha256.mbt`、`uint256.mbt` 及 NIST FIPS 180-4 / 大整数测试 |
| M2：Schema、JSON 与严格编解码 | 2 | `schema.mbt`、`value.mbt`、`json_codec.mbt`、`schema_dsl.mbt`、`codec.mbt` 及有效/畸形向量测试 |
| M3：稀疏 Merkleization | 1 | `merkle.mbt`（零哈希跳过、分块、混入长度/选择子）及测试 |
| M4：Gindex 单证明与 `0.1.0` 里程碑 | 2 | `gindex.mbt`、`proof.mbt`、初版 CLI、5 个示例、属性与对抗测试，版本定型 `0.1.0` |
| M5：`0.2.0` 扩展与高级特性 | 4 | Multi-Proof、路径编译与 `MerkleCache`、EIP-7495/7916、扩展 CLI 与示例 6–10 |
| M6：差分验证、基准、文档与终验发布 | 3 | `diff_remerkleable.py`、`count_code.py`、`verify_all.ps1`、全套文档、CI 与 `0.2.0` 正式发布 |

## 12. 测试体系与 Harness 设计

1. **模块单元测试**：覆盖 SHA-256 NIST 向量、`UInt128/UInt256` 边界、全类型 SSZ 编解码、`HashTreeRoot`、Gindex 代数、Single/Multi-Proof、路径编译、`MerkleCache`、EIP-7495/7916 与 CLI。
2. **确定性属性测试**：内置固定种子 Park-Miller PRNG（无墙钟依赖、跨后端序列一致），执行 ≥ 1,000 轮随机 Schema/值生成，验证编解码往返一致、单字节篡改必检出、证明验证必通过且篡改分支必失败。
3. **对抗性畸形输入 Harness**：系统生成非单调偏移、首偏移错位、截断输入、尾部垃圾、非法布尔、缺哨兵位 `Bitlist`、超限长度、高位非零 `Bitvector`、非法 `Union` 选择子与预算炸弹，断言全部返回结构化 `SszError` 且零崩溃。
4. **外部官方差分测试**：`scripts/diff_remerkleable.py` 调用 Ethereum 官方 Python `remerkleable` 库对比本仓库 CLI，覆盖 ≥ 60 组复杂类型、稀疏大列表与单/多分支证明，并将实测结果落盘 `docs/interop-results.json`。
5. **跨后端基准测试**：在 `native`、`js`、`wasm-gc` 三后端实测编解码、稀疏 `2^40` 列表求根及 Multi-Proof 耗时，记录于 `docs/BENCHMARKS.md`。

## 13. CI 设计

GitHub Actions（`.github/workflows/ci.yml`）使用 `hustcer/setup-moonbit@v1.27` 安装官方当前发布工具链（`moonc v1.0.0-rc3+59b6157b9`），包含：

- 许可证完整性门禁：`sha256sum` 强校验根目录及线上发布包 `LICENSE` 与官方 Apache-2.0 原文一致。
- 格式与静态检查：`moon fmt --check`、`moon check --target all --deny-warn`。
- 四后端 Debug 与 Release 测试：`moon test --target all --deny-warn` 与 `moon test --target all --release --deny-warn`（177/177）。
- Debug 与 Release 构建、接口与示例：`moon build` 与 `moon build --release`、`moon info`、全部 11 个示例运行、native Release CLI 14 子命令与错误退出码实测。
- 外部互操作与在线安装作业：安装 `remerkleable` 执行 126 组差分测试，并在干净环境执行 `moon add SongYZZZ/moon-ssz@0.3.0` 四后端消费者验证。

## 14. 文档目标

交付完整工程文档集：`README.md`、`docs/CONFORMANCE.md`、`docs/REQUIREMENTS_TRACEABILITY.md`、`docs/ACCEPTANCE_REPORT.md`、`docs/DESIGN.md`、`docs/SPEC_COVERAGE.md`、`docs/TESTING.md`、`docs/BENCHMARKS.md`、`docs/ECOSYSTEM_REVIEW.md`、`docs/REFERENCES.md`、`docs/SUBMISSION_NOTES.md`，以及仓库治理文档 `SECURITY.md`、`AI_USAGE.md`、`THIRD_PARTY_NOTICES.md`、`CHANGELOG.md`、`LICENSE`、`NOTICE`。所有文档中的代码行数、测试数、差分结果与基准数据均来自实测，杜绝虚构或过时数字。

## 15. 安全与资源目标

- 全部公开 API 禁止 panic / `unwrap`；任意恶意二进制输入仅返回结构化 `SszError`。
- 严格执行 `SszBudget` 默认限制，防止嵌套递归栈溢出、超大列表 OOM 与超长证明节点 DoS。
- 零网络访问、零文件写入（库核心纯内存计算）、零 C FFI 内存安全隐患。

## 16. 开源合规、数据来源与 AI 使用方案

- 项目采用标准 `Apache-2.0` 许可证：根目录 `LICENSE` 逐字无删减保留 Apache Software Foundation 官方完整协议正文（含第 1 至第 9 节全部条款与附录，无任何保留或修改），并在根目录 `NOTICE` 中附版权归属声明。
- 测试向量来源于公开标准（NIST FIPS 180-4、Ethereum Consensus Specs）与本地脚本针对 `remerkleable` 的实时计算，不夹带任何受版权限制的第三方私有代码。
- 在 `AI_USAGE.md` 中如实披露 AI 辅助范围与人工/自动化验证方式，在 `THIRD_PARTY_NOTICES.md` 中声明标准规范与测试期依赖（`remerkleable` 仅用于外部差分脚本，不打包进库）。

## 17. 主要风险与应对策略

| 风险 | 影响 | 应对策略 |
| --- | --- | --- |
| 跨包枚举只读限制 | 消费者测试或用户无法直接构造 `SszType` / `SszValue` 枚举 | 提供全套 `pub fn` 构造器与 `.to_string()` 查询接口 |
| 多字段 Multi-Proof 存在祖先/后代重叠或跨层深度 | 辅助节点索引重复、缺漏或顺序错乱导致根计算失败 | 实现标准自顶向下/自底向上排序去重 `get_helper_indices` 并用 `remerkleable` 差分对拍 |
| `List[T, 2^40]` 超大上限 Merkleization 内存溢出 | 朴素补零导致 OOM 或超时 | 采用预计算 `ZERO_HASHES[0..64]` 稀疏折叠，只处理非空前缀 |
| `js` / `wasm-gc` / `native` 后端 `argv` 与退出码差异 | CLI 跨后端行为不一致 | 复用 `strip_program_name` 与 `#cfg(target=...)` 分后端退出封装 |

## 18. 项目成功标准

1. `moon fmt --check`、`moon check --deny-warn` 与 `moon test --deny-warn` 在 `native`、`js`、`wasm-gc` 三后端全部零告警通过。
2. `scripts/diff_remerkleable.py` 对 Ethereum 官方 `remerkleable` 的全部有效/无效及证明用例 100% 一致（0 差异）。
3. 11 个示例与 14 个 CLI 命令均可直接运行，打包清单 `moon package --list` 干净无冗余构建产物。
4. 有效 MoonBit 代码量达到 4,200–6,000 行，文档与实测数字严格一致，Git 历史清晰可追溯。

## 19. 初验与终验目标摘要

| 维度 | `0.1.0` 初验拟定目标 | `0.2.0` 终验拟定目标 |
| --- | --- | --- |
| SSZ 类型覆盖 | 基础类型 + 6 种标准复合类型 | 新增 EIP-7495 `StableContainer`、EIP-7916 `ProgressiveList` |
| 证明能力 | Single-Proof + Gindex 代数 | 新增 Multi-Proof + `compile_path` + `MerkleCache` |
| 有效代码行数（MoonBit） | ≥ 2,400 行 | 4,200–6,000 行 |
| 具名测试 / 属性测试 | ≥ 90 个 / ≥ 500 轮 | ≥ 160 个 / ≥ 1,000 轮 |
| 外部差分验证 | 内部向量 + 对抗测试 | `remerkleable` ≥ 60 组用例 0 不一致 |
| 可运行示例 / CLI 命令 | 5 个示例 / 基础命令 | 10 个示例 / 12 个命令 |
| 目标后端 | `native` / `js` / `wasm-gc` | `native` / `js` / `wasm-gc` / `wasm` 全绿 + CI 验证 `moonc v1.0.0-rc3+59b6157b9` |
