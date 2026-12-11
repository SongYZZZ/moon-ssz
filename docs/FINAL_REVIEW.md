# `SongYZZZ/moon-ssz` 终审与复审自查报告

- **自查日期**：2026-12-11（Asia/Shanghai）
- **公开仓库**：`https://github.com/SongYZZZ/moon-ssz`（默认分支：`main`）
- **Mooncakes 包**：`https://mooncakes.io/docs/SongYZZZ/moon-ssz`（版本：`0.2.1`）
- **自查依据**：本机 `C:/Users/Lenovo/.codex/skills/osc2026-guide/SKILL.md` 的 `Review Mode / Acceptance Review Checks`，结合 2026 MoonBit 黑客松飞书官方章程与 12 月初审反馈意见。

---

## 初审驳回项专项修复验证（`0.2.1`）

- **初审反馈**：「SSZ 编解码与字段多证明已有实质实现，但 LICENSE 删去了标准 Apache-2.0 第五、七、九节的部分条款，与文件末尾及模块的标准许可声明不一致；需确认标准全文无保留适用并补齐一致的许可文本。」
- **根因与修复措施**：
  1. 已将根目录 `LICENSE` 逐字节替换为 The Apache Software Foundation 官方完整无删减版 `Apache License, Version 2.0` 正文（`https://www.apache.org/licenses/LICENSE-2.0.txt`，202 行、11,358 字节，SHA-256 为 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`），完整恢复第 1 至第 9 节全部子句与附录全文，无任何保留或修改。
  2. 新增根目录 `NOTICE` 文件（`Copyright 2026 SongYZZZ`），并在 `README.md`、`THIRD_PARTY_NOTICES.md`、`goal.md` 与 `moon.mod`（`license = "Apache-2.0"`）中统一确认标准 Apache-2.0 全文无保留适用于本仓库及已发布模块。
  3. 通过 `.gitattributes` 锁定 `LICENSE` 为 LF 换行，并在 `.github/workflows/ci.yml` 中增加 `sha256sum` 硬性门禁，同时检验仓库根目录 `LICENSE` 与从 `mooncakes.io` 在线安装的 `.mooncakes/SongYZZZ/moon-ssz/LICENSE` 均严格等于 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`。
  4. 已将修复版本 `0.2.1` 正式发布至 `mooncakes.io`，实测下载线上归档 `https://download.mooncakes.io/user/SongYZZZ/moon-ssz/0.2.1.zip`（147,309 字节，归档 SHA-256 `93456cddab9374b7bfa28089d98f3890a9b5150e51ae42aa22d3a090e1219d76`），包内 `LICENSE` SHA-256 为 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`。

---

## 总体判断

**工程侧、标准许可证全文一致性、远程 CI、Mooncakes `0.2.1` 线上发布与独立消费者安装复验已全部满足终审硬标准。**

---

## 已检查的证据

| 检查项 | 实测结果与依据 |
| --- | --- |
| 工具链版本 | 官方 `moon 0.1.20261207` / `moonc v1.0.0-rc2+ca74ebe6d`（2026-12-04） |
| 模块元数据与许可一致性 | `moon.mod`：`name = "SongYZZZ/moon-ssz"`、`version = "0.2.1"`、`license = "Apache-2.0"`；根目录及线上 `0.2.1.zip` 内 `LICENSE` 均逐字节匹配官方 Apache-2.0 全文（SHA-256 `cfc7749b...`），附标准 `NOTICE` |
| 有效 MoonBit 代码量 | `python scripts/count_code.py`：**11,669 行**有效代码（47 个 `.mbt` 文件：核心库 7,563 行、测试 3,624 行、CLI 入口 62 行、10 个示例 420 行），零第三方依赖、零 C FFI |
| 格式与静态检查 | `moon fmt --check` 通过；`moon check --target native/js/wasm-gc --deny-warn` 三后端 0 警告通过 |
| 单元测试与 Harness | `moon test --target native/js/wasm-gc --deny-warn` 三后端均 **165/165 passed, 0 failed**（含 NIST FIPS 180-4 SHA-256、稀疏 $2^{40}$ 列表、EIP-7495/7916、1,700 次固定种子 PRNG 属性与对抗测试） |
| 外部成熟工具差分 | `python scripts/diff_remerkleable.py` 对照官方 `remerkleable`：**84/84 passed, 0 failed（100.0%）**，记录于 `docs/interop-results.json` |
| Mooncakes `0.2.1` 线上校验 | `POST https://mooncakes.io/api/v0/publish` 返回 `HTTP 200 {"status":"ok"}`；`https://download.mooncakes.io/user/SongYZZZ/moon-ssz/0.2.1.zip` 实测 `HTTP 200`（147,309 字节，内含完整无删减 Apache-2.0 `LICENSE` 与 `NOTICE`）；CI `registry-install` 作业在干净 Ubuntu 上执行 `moon add SongYZZZ/moon-ssz@0.2.1`、校验 `LICENSE` SHA-256 并在三后端运行公开 API |
