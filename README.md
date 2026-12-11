# Android Privacy Guard (`android-privacy-guard`)

[![Platform](https://img.shields.io/badge/Platform-Xiaomi%20HyperOS%20%7C%20MIUI%20%7C%20China%20OEMs-FF6900?logo=xiaomi&logoColor=white)](#)
[![Mode](https://img.shields.io/badge/Privileges-Root%20%7C%20Temp%20Root%20%7C%20Standard%20ADB-blue)](#)
[![Safety](https://img.shields.io/badge/Guarantee-Zero%20Crash%20%7C%20VPN%20Safe%20%7C%20Zygisk%20Safe-success)](#)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**`android-privacy-guard`** 是一个面向 AI Agent（Antigravity / Claude Code / Cursor 等）的**系统级隐私泄露检测、保守加固、规则集导出与重启持久性验证 Skill**。

它主要针对 **Xiaomi HyperOS / MIUI**（同时覆盖 **OPPO ColorOS、vivo OriginOS、Honor MagicOS** 对应运营商 DM 与遥测包名）内置的 **72 小时用户行为记录数据库、跨应用风控查询接口（ContentProvider）、运营商设备管理（DM）注册上报组件、云端应用扫描引擎、系统云控宿主组件（HTML查看器）内置遥测以及系统级统计服务**，提供一套**停止本地数据采集与外联上报，同时保证系统云控与更新正常、第三方应用不闪退、不影响 VPN 代理路由、不产生额外挂载点（兼容 Zygisk Next）且支持一键还原**的技术方案。

---

## 核心特性与检测治理范围

本 Skill 内置 **[《Android / 国产 ROM 隐私与遥测泄露接口全景备忘录》](references/leakage_reference_memo.md)** 与单一数据源域名策略 **[`rules/domains.json`](rules/domains.json)**，针对常见直接删除或冻结系统组件导致的应用闪退、云控失效、耗电重试、Root 暴露与 VPN 断网问题，采用如下处理机制：

| 类别 | 典型包名 / 接口 / 路径 | 采集或上报内容 | 处理方式与兼容性设计 |
| :--- | :--- | :--- | :--- |
| **1. 72 小时行为记录数据库** | `/data/misc/user/0/securitycenter/fraud_detection_data.db`<br>（`install_app`、`fraud_phone`、`voip_record`、`screen_share`、`screenshot` 等 8 张表） | 近期安装应用包名与 MD5、通话起止与号码 MD5、网络音视频通话时长、录屏与截屏毫秒级时间戳 | **SQLite 触发器拦截写入 + 原位文件替换**：<br>• 清空 8 张表并 `VACUUM`，注入 16 个 `BEFORE INSERT / UPDATE` 触发器（`SELECT RAISE(IGNORE);`），写入静默忽略且不抛异常。<br>• 直接替换原路径文件并配合开机脚本校验，**不使用 `mount --bind`**，零 `/proc/mounts` 挂载痕迹。<br>• 配套离线只读脱敏取证器 `scripts/inspect_fraud_db.py`，核查留存时间跨度与触发器完整性而不读取或打印任何 PII 明文。 |
| **2. 跨应用风控查询接口** | `com.miui.securitycenter.provider.XSOFProvider`<br>`FraudDetectionProvider` | 向持有普通权限 `ACCESS_XSOF` 的第三方应用提供风险环境查询 | **保持接口启用 + 返回 0 条记录**：<br>• 保持 ContentProvider 启用防止第三方应用启动或支付异常，底层数据库触发器拦截使其正常返回 `0` 行。 |
| **3. 安全中心内部采集服务与内部遥测库** | `MiFraudDetectionService`、`MiSafetyDetectService`、`OperationListCollectService`、`ImageProtectService` 等 11 个组件及 `risky_app.db*` / `onetrack*` 等 8 类内部库 | 窗口与操作采集、本地相册检测、启动预测及内置 OneTrack 统计库 | **按组件禁用 + 开机清理内部遥测库**：<br>• 保留 `com.miui.securitycenter` 主包防止系统启动或权限管理异常。<br>• 跨活动多用户禁用 11 个采集组件，并在 `99_privacy_guard.sh` 中每次开机自动清理 8 类内部遥测库（应对 OTA 或管家升级重建）。 |
| **4. 运营商终端管理（DM）上报组件** | 小米：`com.mobiletools.systemhelper`、`com.miui.dmregservice`、`com.xiaomi.registration`<br>ColorOS / OriginOS / MagicOS：`com.coloros.regservice`、`com.oplus.dm`、`com.vivo.dm`、`com.hihonor.regservice` 等 | IMEI/MEID、IMSI、ICCID、GPS 坐标、基站、Wi-Fi SSID/BSSID、全机应用时长与流量，流量可穿透 VPN 隧道 | **清理本地明文库 + 多用户停用/卸载 + 域名拦截**：<br>• 审计导出服务暴露面与数据库；跨活动用户清理并停用/卸载；防火墙与规则集同步拦截联通 (`dm.wo.com.cn`)、电信 (`m.zzhc.vnet.cn`)、移动 (`a.fxltsbl.com`, `c.g.m.fxltsbl.com`) 上报域名。 |
| **5. 云端应用扫描引擎** | `com.miui.guardprovider`（集成腾讯 TMS、安天、小米引擎） | 已安装及新安装 APK 包名、签名哈希、MD5、安装来源 | **清理数据库 + 停用 + UID/域名隔离**：<br>• 清空本地扫描库，创建独立 `PRIVACY_GUARD` 子链（不执行 `iptables -F OUTPUT`，保留 VPN `tun0` 路由）及域名规则阻断 `virus-engine.sec.miui.com`、`avlyun.sec.miui.com`、`beacon.qq.com`。 |
| **6. 系统遥测、广告与免 Root 原生防火墙** | 小米 CN/Global：`com.miui.analytics`、`com.xiaomi.security.onetrack`、`com.miui.systemAdSolution`、`com.miui.msa.global`、`com.miui.daemon`、`com.bsp.catchlog`、`com.miui.misightservice`<br>他牌：`com.oplus.olc`、`com.oplus.postmanservice`、`com.oplus.statistics.rom`、`com.vivo.abe`、`com.bbk.iqoo.logsystem` 等 | OAID/VAID 广告标识、系统统计、诊断日志、系统性能快照 | **多用户同步停用 + `uid > 10000` 安全断网**：<br>• 覆盖主空间与双开空间（`User 999` 等动态枚举）。<br>• 免 Root ADB 模式引入 Android 11+ 原生 **BPF Chain 3**（`cmd connectivity set-chain3-enabled true`），严格校验 `uid > 10000` 后再禁用包联网，避免误伤共享 `uid=1000` (`android.uid.system`) 的核心系统网络。 |
| **7. 系统云控宿主组件（HTML查看器）** | `com.android.htmlviewer`（`/system/priv-app/HTMLViewer/HTMLViewer.apk`）<br>及可选组件 `com.miui.carlink`（按需） | 云控配置（`cloud_all_data.db`）与设置搜索（`global_search_result_database`）之外的内置 OneTrack/MiPush 遥测及标识符读取 | **保留云控核心 + 撤销标识符权限 + 清理遥测文件**：<br>• **保留主包及 `cloud_all_data.db`、`global_search_result_database`**，保障系统更新、温控/显示云控与设置搜索正常。<br>• 撤销 `READ_PHONE_STATE` 与 `READ_DEVICE_IDENTIFIERS`，清理 `/data/data/` 与 `/data/user_de/0/` 遥测文件。仅在显式传入 `--disable-carlink` 时处理闲置的 CarWith。 |

---

## 仓库目录结构

```text
android-privacy-guard/
├── .github/workflows/ci.yml                 # ShellCheck、sh -n、规则集同步校验与单元测试 CI
├── LICENSE
├── README.md                                # 项目说明文档
├── SKILL.md                                 # AI Agent 技能指令文件（3 步标准工作流）
├── references/
│   └── leakage_reference_memo.md            # 隐私泄露接口、多品牌包名映射、域名考证与架构备忘录
├── rules/
│   ├── domains.json                         # 单一数据源域名清单（19 个拦截域名 + 4 个核心白名单）
│   └── generated/
│       ├── clash_mihomo.yaml                # Clash / Mihomo / FlClash classical rule-provider
│       ├── singbox_ruleset.json             # Sing-box v2 无头规则集
│       └── adguard_filter.txt               # AdGuard / AdGuardHome / NextDNS 过滤规则（含 @@ 放行）
├── scripts/
│   ├── audit_privacy_leaks.sh               # [第 1 步] 10 项只读隐私泄露与暴露面审计脚本（Root & ADB）
│   ├── inspect_fraud_db.py                  # [第 1/3 步] 本地只读脱敏 DB 审计与黑洞完整性校验工具
│   ├── build_trigger_blackhole_db.py        # [第 2 步] 生成包含 16 个 RAISE(IGNORE) 触发器的空数据库模板
│   ├── generate_rules.py                    # [规则生成] 从 domains.json 生成各代理/DNS/iptables 规则
│   ├── apply_root_remediation.sh            # [第 2 步 - Root] 部署触发器库、停用采集、iptables 与开机脚本
│   ├── apply_adb_remediation.sh             # [第 2 步 - 免 Root ADB] 多品牌包治理、Chain 3 防火墙与设置加固
│   ├── verify_post_reboot.sh                # [第 3 步] 8 项重启后持久性、CPU 占用与 0 闪退核查脚本
│   └── rollback_privacy_guard.sh            # [还原脚本] 一键还原数据库、组件、Chain 3、HTMLViewer 与设置
└── tests/
    └── test_privacy_guard.py                # Python 标准库自动化测试（DB、脱敏、规则同步、安全不变量）
```

---

## 快速开始与使用指南

### 1. 安装 Skill

将本仓库克隆到 AI 编程助手（如 Antigravity / Claude Code）的全局 `skills` 目录下：

```bash
git clone https://github.com/<your-username>/android-privacy-guard.git ~/.gemini/config/skills/android-privacy-guard
```

### 2. 标准 3 步工作流（检测 ➔ 预览/加固 ➔ 重启验证）

在设备上开启 **开发者选项 ➔ USB 调试**（以及 **USB 调试（安全设置）**），通过对话向 AI 下达指令，或手动在终端按需调用脚本（均支持 `--dry-run` 预演）：

- **第一步（只读检测与离线脱敏核查）**：
  - 设备端运行 `scripts/audit_privacy_leaks.sh`（支持 Root 与普通 ADB）。
  - 若提取了 `/data/local/tmp/audit_fd_copy.db`，在本地执行脱敏检查（不读取手机号 MD5、包名等 PII 字段）：
    ```bash
    python scripts/inspect_fraud_db.py audit_fd_copy.db
    python scripts/inspect_fraud_db.py audit_fd_copy.db --json
    ```
- **第二步（保守加固 — Root / 临时 Root / 免 Root ADB）**：
  - **Root / 临时 Root 路径**：
    1. 用 `scripts/build_trigger_blackhole_db.py` 生成 `fd_clean.db` 并推送到 `/data/local/tmp/fd_clean.db`。
    2. 先可带 `--dry-run` 预览，再以 `su -c sh` 运行 `scripts/apply_root_remediation.sh`（可选 `--disable-carlink` 停用闲置 CarWith，或 `--core-domains-only` 仅加载 11 个核心域名）。
  - **免 Root ADB 路径**：
    - 运行 `scripts/apply_adb_remediation.sh`（支持 `--dry-run`、`--disable-carlink`、`--no-chain3`）。
    - 注意：Android 原生 Chain 3 BPF 规则在设备重启后会由系统重置，免 Root 或临时 Root 用户建议同步导入下方生成的代理/DNS 规则集以实现重启后域名级持续拦截。
- **第三步（重启或 OTA/管家更新后复检）**：
  - 重启后运行 `scripts/verify_post_reboot.sh`（若在已开机的设备上做 OTA 或安全中心版本升级后巡检，可加 `--no-wait`）。
  - 拉取 `/data/local/tmp/verify_fd_post_reboot.db` 并执行黑洞完整性断言：
    ```bash
    python scripts/inspect_fraud_db.py verify_fd_post_reboot.db --verify-blackhole
    ```

### 3. 规则集导出与代理 / DNS 客户端集成

`rules/domains.json` 统一维护 19 个待拦截域名与 4 个严禁误杀白名单域名，预生成的规则位于 `rules/generated/`：

- **Clash / Mihomo / FlClash**：`rules/generated/clash_mihomo.yaml`（`behavior: classical` rule-provider，或直接附加 `,REJECT` 导入规则列表）
- **Sing-box**：`rules/generated/singbox_ruleset.json`（v2 无头规则集，可直接作为 `rule_set` 引用）
- **AdGuard / AdGuardHome / NextDNS**：`rules/generated/adguard_filter.txt`（包含 `||domain^` 拦截与 `@@||domain^` 关键白名单放行）

校验规则集与 `domains.json` 一致性或生成 `iptables` 规则片段：

```bash
python scripts/generate_rules.py --check
python scripts/generate_rules.py --iptables-snippet
```

### 4. 一键还原到初始状态（Rollback）

运行 `scripts/rollback_privacy_guard.sh`（支持 `--dry-run` 与 `--restore-carlink`）：
1. 移除 `99_privacy_guard.sh` 与 `fd_clean_template.db`，清空并移除 `PRIVACY_GUARD` `iptables`/`ip6tables` 链。
2. 从备份还原 `fraud_detection_data.db.bak`。
3. 跨活动用户重新启用安全中心全部 13 个内部组件及被停用/卸载的包，恢复 `AppOps` 后台权限与 Chain 3 网络访问权限。
4. 完整恢复 `com.android.htmlviewer` 的 `READ_PHONE_STATE`（`allow`）与 `READ_DEVICE_IDENTIFIERS`（`default`），以及备份的 `secure`/`global`/`system` 系统设置。

---

## 白名单与兼容性说明

为保证日常功能正常可用，所有脚本与生成的规则集默认严格保护以下对象：

1. **核心系统包**：严禁停用或卸载 `com.miui.securitycenter`、`com.miui.securitycore`、`com.xiaomi.xmsf`、`com.xiaomi.finddevice`、`com.android.htmlviewer`、`com.qualcomm.qti.poweroffalarm`。
2. **HTML查看器核心库**：严禁删除 `com.android.htmlviewer` 的 `cloud_all_data.db`（系统云控数据库）与 `global_search_result_database`（设置搜索索引库）。
3. **系统关键放行域名（`allow_critical`）**：
   - `fraud-detection.engine.miui.com`：小米钱包 NFC 门禁卡模块 (`com.miui.nfcaccess`) 实名与白名单校验。
   - `eps.caict.ac.cn`、`gateway-papa.cloud.weizhi.com`：国家 110 / 120 紧急呼叫位置上报通道。
   - `resolver.msg.xiaomi.net`：系统级小米推送（`com.xiaomi.xmsf`）核心路由节点。
4. **`uid <= 10000` 保护**：在配置 `iptables` UID 规则和 Chain 3 包级断网前强制校验 `uid > 10000`，避免误阻断共享 `uid=1000`（`android.uid.system`）的系统网络通道。

---

## 本地测试与质量校验

仓库使用 Python 标准库编写自动化测试，覆盖触发器黑洞构建、离线脱敏审计、域名冲突校验、生成规则集同步性、`sh -n` POSIX 语法校验、LF 换行符与核心安全不变量：

```bash
python scripts/generate_rules.py --check
python -m unittest discover -s tests -v
```

---

## 相关开源项目与致谢

本项目的部分机制验证、包名/域名覆盖与离线核查思路参考或得益于以下社区开源项目：

- [acnekot/frauddb](https://github.com/acnekot/frauddb) — `fraud_detection_data.db` 离线解析参考
- [ShizuWall](https://github.com/ahmmedrejowan/ShizuWall) — Android 11+ `cmd connectivity` Chain 3 原生 BPF 防火墙思路
- [hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists) — 多品牌原生遥测域名清单参考
- [Universal-Debloater-Alliance/universal-android-debloater-next-generation](https://github.com/Universal-Debloater-Alliance/universal-android-debloater-next-generation) & [fadeltd/xiaomi-debloater](https://github.com/fadeltd/xiaomi-debloater) — OEM 包安全分级参考
- [LING71671/systemhelper-privapp-audit](https://github.com/LING71671/systemhelper-privapp-audit) & [Mrkalilunx/systemhelperprobe](https://github.com/Mrkalilunx/systemhelperprobe) — `com.mobiletools.systemhelper` 权限与导出服务安全审计
- [Eynnzerr/TelemetryCleaner](https://github.com/Eynnzerr/TelemetryCleaner) & [Richard-NDC/dont-track-me](https://github.com/Richard-NDC/dont-track-me) — 国产 ROM 运营商 DM 与 ColorOS 遥测清理清单
- [OutrageousStorm/android-privacy-hardener](https://github.com/OutrageousStorm/android-privacy-hardener) — 免 Root ADB `settings` / `appops` 加固实践
- [yunyizea/xsof-privacy](https://github.com/yunyizea/xsof-privacy) — HyperOS XSOF 框架运行时 Hook 研究

---

## 免责声明与许可

1. 本项目仅用于个人设备隐私审计、安全研究与系统配置管理。所有脚本不含特定设备序列号或个人数据，执行前自动备份原始状态至设备本地备份目录。
2. 请勿在开启 `dm-verity` / `AVB` 校验且未解锁 Bootloader 的设备上直接修改 `/system` 或 `/vendor` 只读系统分区。
3. 本项目采用 [MIT License](LICENSE) 开源。
