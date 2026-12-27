# 标准符合性矩阵（`SongYZZZ/moon-ssz` `v0.3.0`）

本文档依据《MoonBit 黑客松项目全生命周期开发、合规审计与最终验收规范》第五节建立，逐条对照所选标准规范的章节、要求性质、代码实现位置、测试位置、独立参考实现交叉验证状态与已知边界。本文不使用未经逐条验证的概括性宣传语，所有「已验证通过」条目均对应仓库内可复现测试或 `scripts/diff_remerkleable.py` 外部差分记录。

## 1. 适用标准版本与模式说明

| 标准正式名称 | 版本 / 发布信息 | 在本项目中的定位 | 权威来源与对照基线 |
| --- | --- | --- | --- |
| Ethereum Consensus Specifications — Simple Serialize (SSZ) | Phase 0 基础规范及 Altair / Capella / Deneb / Electra 类型集（`specs/phase0/simple-serialize.md`） | 核心目标标准（全部必选数据类型、规范编码、严格反序列化与 Merkleization） | `https://github.com/ethereum/consensus-specs`；Python 官方参考实现 `ethereum/remerkleable` |
| Ethereum Consensus Specifications — SSZ Merkle Proofs | Generalized-Index 证明规范（`ssz/merkle-proofs.md`） | 核心目标标准（广义索引代数、Single-Proof 与 Multi-Proof 辅助节点推导及根重算） | `https://github.com/ethereum/consensus-specs/blob/dev/ssz/merkle-proofs.md`；独立 Python 规范校验器 + `remerkleable` 树根 |
| NIST FIPS PUB 180-4 | Secure Hash Standard (SHS)，2015 年 8 月修订版（SHA-256 章节） | 核心密码学哈希原语（纯 MoonBit 实现，支撑 32 字节二元 Merkle 折叠） | NIST FIPS 180-4 官方测试向量与 `ZERO_HASHES[0..64]` 链式核验 |
| EIP-7495: SSZ StableContainer | Draft 提案（`StableContainer[N]` 带内联 `Bitvector[N]` `active_fields` 模型） | 可选草案扩展（辅助功能） | `https://eips.ethereum.org/EIPS/eip-7495` |
| EIP-7916: SSZ ProgressiveList & ProgressiveBitlist | Draft 提案（渐进子树容量 `1, 4, 16, 64, ...` 模型） | 可选草案扩展（辅助功能） | `https://eips.ethereum.org/EIPS/eip-7916` |

### 合法范围边界（非 SSZ 标准本身的独立协议层）

- **不适用（独立上层协议）**：Ethereum 信标链区块执行与状态转移函数（`process_slot`、`process_block`、Fork Choice）、libp2p / Snappy 传输层封装、BLS12-381 椭圆曲线签名验证、KZG 多项式承诺。这些属于独立于 SSZ 编解码与 Merkle 证明之外的协议规范。

---

## 2. 逐章节标准符合性矩阵

| 标准章节 | 具体规范要求 | 要求性质 | 实现位置 | 测试位置 | 验证状态 | 参考实现 | 剩余问题 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SSZ §Basic types (`uintN`) | 支持 `uint8`、`uint16`、`uint32`、`uint64`、`uint128`、`uint256` 无符号小端固定字节编码（1/2/4/8/16/32 字节）与精确长度解码 | 强制 | `uint256.mbt`、`codec.mbt`、`schema.mbt` | `sha256_uint_test.mbt`、`codec_test.mbt`、`property_test.mbt` | 已验证通过 | `remerkleable.basic`（差分 13 组） | 无 |
| SSZ §Basic types (`boolean`) | `true` 编码为 `0x01`、`false` 编码为 `0x00`；反序列化必须拒绝 `0x02..0xff` 及非 1 字节输入 | 强制 | `codec.mbt`（`encode_inner` / `decode_inner`） | `codec_test.mbt`、`adversarial_test.mbt`（遍历全部 254 个非法字节） | 已验证通过 | `remerkleable.basic.boolean`（注：`remerkleable` 对 `0x02` 宽松放行，本项目严格按规范拒绝） | 无 |
| SSZ §Illegal types & Aliases | 禁止空向量 `Vector[T, 0]`、`ByteVector[0]`、`Bitvector[0]`；禁止空字段 `Container`；`Union` 变体数须在 `1..128`，`None` 仅允许位于索引 `0` 且不允许单 `[None]`；固定大小类型总字节数与变长 `Vector` 偏移表 `N * 4` 字节均不得溢出 32 位有符号上界 | 强制 | `schema.mbt`（`validate_schema_inner`、`fixed_byte_length_i64`） | `schema_value_test.mbt`、`spec_vectors_test.mbt`、`redteam_boundary_test.mbt`、`slice_patch_proof_test.mbt` | 已验证通过 | `remerkleable` 类型构造器校验 | 无 |
| SSZ §Composite (`Vector[T, N]` / `ByteVector[N]`) | 定长元素连续拼接；变长元素使用 `N * 4` 字节小端偏移表 + 变长数据区 | 强制 | `codec.mbt`、`schema.mbt` | `codec_test.mbt`、`conformance_test.mbt`、`redteam_boundary_test.mbt` | 已验证通过 | `remerkleable.complex.Vector` / `ByteVector` | 无 |
| SSZ §Composite (`List[T, N]` / `ByteList[N]`) | 支持 `limit == 0` 至 `UInt64` 上限（如 `2^40`、`2^60`）；定长元素按元素字节整除反推长度并校验 `<= N`；变长元素由首偏移 `first_off / 4` 推导元素数并校验 `<= N` | 强制 | `codec.mbt`、`schema.mbt` | `codec_test.mbt`、`merkle_test.mbt`、`redteam_boundary_test.mbt` | 已验证通过 | `remerkleable.complex.List` / `ByteList` | 无 |
| SSZ §Bitfields (`Bitvector[N]`) | 按 LSB-first 打包为 `(N + 7) / 8` 字节；末字节高于 `N % 8` 的未用填充位必须全为 `0`，非零必须拒绝 | 强制 | `codec.mbt` | `codec_test.mbt`、`adversarial_test.mbt`、`redteam_boundary_test.mbt`（覆盖 1/7/8/9/255/256/257 位） | 已验证通过 | `remerkleable.bitfields.Bitvector` | 无 |
| SSZ §Bitfields (`Bitlist[N]`) | 按 LSB-first 打包并在索引 `len` 处写入哨兵位 `1`（总长 `len / 8 + 1` 字节）；反序列化拒绝 0 字节、末字节全 `0`（无哨兵位）及有效位长 `> N`（含 `N == 0` 仅接受 `0x01`） | 强制 | `codec.mbt` | `codec_test.mbt`、`adversarial_test.mbt`、`redteam_boundary_test.mbt` | 已验证通过 | `remerkleable.bitfields.Bitlist` | 无 |
| SSZ §Composite (`Container`) | 固定部分按字段声明顺序存放定长字段值或 4 字节小端偏移量，变长部分按顺序紧密存放变长字段编码 | 强制 | `codec.mbt`、`schema.mbt` | `codec_test.mbt`、`ethereum_types_test.mbt`（12 种信标链结构） | 已验证通过 | `remerkleable.complex.Container` | 无 |
| SSZ §Composite (`Union[T_0, ..., T_k]`) | 1 字节 `selector`（`0..127`）加对应变体编码；`None` 变体（仅限 `selector == 0`）无后续字节，解码时若存在尾随字节必须拒绝 | 强制 | `codec.mbt`、`schema.mbt` | `codec_test.mbt`、`redteam_boundary_test.mbt`（含 128 变体上界 `selector == 127`） | 已验证通过 | `remerkleable.union.Union`（注：`remerkleable` 对 `None` 尾随字节未报错，本项目严格拒绝） | 无 |
| SSZ §Deserialization invariants | 变长偏移表必须满足：① 首偏移严格等于固定区总字节数（零前导空隙）；② 相邻偏移单调不减 `off[i] <= off[i+1]`；③ 所有偏移 `<= len`；④ 整个缓冲区无未消费尾随字节 | 强制 | `codec.mbt`（`checked_offset_to_int`、`decode_inner`） | `adversarial_test.mbt`、`conformance_test.mbt` | 已验证通过 | `remerkleable`（12 组畸形差分向量） | 无 |
| SSZ §Default values (`default_value`) | 基础类型为 `0` / `false`，`Vector`/`Bitvector` 为零填充，列表为空，`Container` 为各字段默认值，`Union` 为索引 `0` 变体默认值 | 条件性（构造零值时必需） | `value.mbt`（`default_value`） | `schema_value_test.mbt` | 已验证通过 | `remerkleable` 默认实例构造 | 无 |
| SSZ §Merkleization (`pack` / `pack_bits`) | 定长基础序列与字节序列按 32 字节分块、末块右侧补零；位序列去除 `Bitlist` 哨兵位后按 256 位（32 字节）分块补零 | 强制 | `merkle.mbt`（`pack_bytes`、`pack_bits`） | `merkle_test.mbt`、`conformance_test.mbt` | 已验证通过 | `remerkleable` | 无 |
| SSZ §Merkleization (`chunk_count` / `merkleize`) | 按类型推导 `chunk_count`（采用无乘法溢出的 `ceil_div_u64` 计算），补齐至 `next_power_of_two` 深度并利用 `ZERO_HASHES[0..64]` 稀疏折叠，时间复杂度 $O(n + \log L)$ | 强制 | `merkle.mbt`（`SszType::chunk_count`、`merkleize_sparse_inner`） | `merkle_test.mbt`（含 `List[uint64, 2^40]`）、`redteam_boundary_test.mbt`（含 `2^60` 与 `2^64-1` 上限） | 已验证通过 | `remerkleable`（含 `2^40` 稀疏列表对拍） | 无 |
| SSZ §Merkleization (`mix_in_length` / `mix_in_selector`) | `List` / `ByteList` / `Bitlist` 将数据子树根与 32 字节小端 `length` 做 `sha256(root \|\| length_chunk)`；`Union` 将值根（`None` 为 32 零字节）与 `selector` 做 `sha256(root \|\| selector_chunk)` | 强制 | `merkle.mbt`（`mix_in_length`、`mix_in_selector`、`hash_tree_root_inner`） | `merkle_test.mbt`、`property_test.mbt` | 已验证通过 | `remerkleable` | 无 |
| Merkle Proofs §Generalized index helpers | `get_generalized_index_length`、`get_generalized_index_bit`、`sibling`、`parent`、`child`、`concat_generalized_indices`、`get_branch_indices`、`get_path_indices`，并对 `UInt64` 深度 `> 62` 做受检溢出拦截 | 强制 | `gindex.mbt` | `proof_test.mbt`、`spec_vectors_test.mbt` | 已验证通过 | `ssz/merkle-proofs.md` 规范公式与 Python 参考校验器 | 无 |
| Merkle Proofs §Single-proof & Multi-proof | `get_helper_indices` 最小去重辅助节点集（降序）、`calculate_merkle_root`、`calculate_multi_merkle_root`（支持跨深度及祖先/后代重叠一致性检查）、`create_single_proof`、`create_multi_proof` | 强制 | `gindex.mbt`、`proof.mbt`、`merkle.mbt`（`resolve_node_by_bits`） | `proof_test.mbt`、`multiproof_test.mbt`、`property_test.mbt`（500 轮随机单/多证明） | 已验证通过 | `scripts/diff_remerkleable.py` 独立证明校验器（6 组复杂结构与 `2^40` 列表证明） | 无 |
| Merkle Proofs §Path compilation, Typed Proof Verification, Partial Slicing & Patching | 将人类可读路径（字段、下标、`.__length__`、`.__selector__`、`.__active_fields__`）编译为广义索引生成并按类型验证单／多分支证明（`verify_single_proof_by_path`、`verify_multi_proof_by_paths`）；基于偏移表零全量解码直接提取／解码（含位字段 `[bit_idx]`）及原位重写变长偏移增量更新（`ssz_slice_by_path`、`ssz_decode_by_path`、`ssz_patch_by_path`） | 辅助（工程易用性与轻客户端局部读写） | `path.mbt`、`slice.mbt` | `path_cache_test.mbt`、`slice_progressive_test.mbt`、`slice_patch_proof_test.mbt`、`redteam_boundary_test.mbt` | 已验证通过 | `scripts/diff_remerkleable.py`（含 12 组 `slice` / 变长 `patch` 对拍） | 无 |
| FIPS 180-4 §6.2 SHA-256 | 256 位消息摘要，支持空输入、单块、55/56 字节跨块填充边界、多块消息及 64 字节二元节点哈希 | 强制 | `sha256.mbt` | `sha256_uint_test.mbt`、`spec_vectors_test.mbt` | 已验证通过 | NIST FIPS 180-4 标准向量、Python `hashlib.sha256` | 无 |
| EIP-7495 `StableContainer[N]` | `Bitvector[N]` `active_fields` 前缀 + 活跃子容器编码；`merkleize(roots, limit=N)` + `mix_in_active_fields`；非声明字段置位严格拒绝 | 可选（EIP 草案扩展） | `schema.mbt`、`codec.mbt`、`merkle.mbt`、`path.mbt`、`slice.mbt` | `eip_extensions_test.mbt`、`slice_patch_proof_test.mbt` | 已验证通过 | `scripts/diff_remerkleable.py` 独立 Python EIP-7495 规范预言机（10 组双向编码／求根／证明／补丁对拍） | 后续 EIP-7495 草案演进出无内联位掩码的 `ProgressiveContainer` 变体，当前实现的是显式带 `Bitvector[N]` 的 `StableContainer[N]` 模型 |
| EIP-7916 `ProgressiveList[T]` & `ProgressiveBitlist` | `ProgressiveList[T]` 序列化同 `List[T]`，`ProgressiveBitlist` 序列化同哨兵位 `Bitlist`；Merkleization 采用 `merkleize_progressive`（子树容量 `1, 4, 16, 64, ...`）+ `mix_in_length`，支持跨层路径编译与单／多分支证明 | 可选（EIP 草案扩展） | `schema.mbt`、`codec.mbt`、`merkle.mbt`、`path.mbt`、`slice.mbt` | `eip_extensions_test.mbt`、`spec_vectors_test.mbt`、`slice_progressive_test.mbt`、`slice_patch_proof_test.mbt` | 已验证通过 | `scripts/diff_remerkleable.py` 独立 Python EIP-7916 规范预言机（14 组 Tier 0–3 编码／求根／证明对拍） | 无 |
