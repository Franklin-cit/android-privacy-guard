# Android / 国产 ROM 隐私与遥测泄露接口全景备忘录 (Cross-Agent & Cross-Brand Reference Memo)

> **用途说明**：本备忘录汇总了经过实机取证与开源社区分析证实的系统级隐私收集组件、后台守护进程、本地明文/风控画像数据库、跨应用调取接口（Provider/Permission）、网络上报域名及主流国产 Android ROM（小米 HyperOS/MIUI、OPPO/一加/真我 ColorOS、vivo/iQOO OriginOS、荣耀 MagicOS 等）的对应组件映射。**本文档已彻底脱敏，不含任何特定用户或设备的私有标识信息。**

---

## 一、 运营商终端管理探针（DM 探针）与静默注册组件（全品牌通病）

国行手机（无论插入哪家运营商 SIM 卡，甚至拔卡仅连 Wi-Fi）普遍在 `/system/priv-app/` 或 `/product/priv-app/` 下预置三大运营商的终端管理（Device Management, DM）探针与自注册服务。

### 1. 核心包名、进程与跨品牌映射表

| 组件类别 | 小米 (MIUI / HyperOS) | OPPO / 一加 / 真我 (ColorOS) | vivo / iQOO (OriginOS) | 荣耀 / 华为 (MagicOS / EMUI) | 三星 / 摩托罗拉 / 通用国行 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **联通 DM 探针（最典型）** | `com.mobiletools.systemhelper` | `com.mobiletools.systemhelper` | `com.mobiletools.systemhelper` | `com.mobiletools.systemhelper` | `com.mobiletools.systemhelper` |
| **电信/移动 DM 自注册** | `com.miui.dmregservice` / `com.xiaomi.registration` | `com.coloros.regservice` / `com.oppo.ctautoregist` / `com.oplus.dm` | `com.vivo.dm` / `com.vivo.regservice` | `com.hihonor.regservice` / `com.huawei.regservice` | `com.samsung.android.dm` / `com.ct.client.dm` |
| **虚拟 SIM / 漫游探针** | `com.miui.virtualsim` / `com.miui.vsimcore` | `com.redteamobile.roaming` | `com.vivo.vsim` | `com.hihonor.skytone` | `com.redteamobile.*` |

### 2. 实证泄露内容、暴露面与工作机制（以 `com.mobiletools.systemhelper` 为代表）
- **跨网常驻唤醒**：即便设备插入的是**中国移动或中国电信 SIM 卡**，`com.mobiletools.systemhelper`（中国联通探针）依然常驻后台，并通过 `AlarmManager` 注册高优先级 `ELAPSED_WAKEUP` 唤醒锁，全天数十次唤醒设备：
  - `com.mobiletools.systemhelper/.control.GetSignalInfoReceiver`（高频基站与信号采集）
  - `com.mobiletools.systemhelper/.control.SignalInfoRegisterReceiver`（信号与定位上报）
  - `com.mobiletools.systemhelper/.control.AppInfoRegisterReceiver`（全机应用使用情况上报）
  - `com.mobiletools.systemhelper/.control.ScheduleRegisterReceiver`（定时设备信息注册）
  - `com.mobiletools.systemhelper/.control.SIMStateReceiver` / `OnBootReceiver` / `ConnectStateReceiver`
- **本地明文数据库路径**：
  - `/data/data/com.mobiletools.systemhelper/databases/systemhelper`
  - `/data/data/com.mobiletools.systemhelper/databases/signalhelper`
- **数据库明文记录并上报的具体字段（JSON 载荷）**：
  1. **硬件与身份强标识**：双卡槽 `imei1` / `imei2`、`meid`、`imsi`、`iccid`、手机型号、ROM 版本、系统指纹、MAC 地址。
  2. **高精度地理位置与网络拓扑**：精确到小数点后 6 位的 **GPS 经纬度坐标（`longitude`, `latitude`）**、中文省市区县地理名称、蜂窝基站 `tac` / `lac` / `cid`、信号强度 `rsrp`/`sinr`、当前连接的 **Wi-Fi SSID 名称与路由器 BSSID（MAC 地址）**、本机公网/内网 IPv4 与 IPv6 地址。
  3. **全机应用行为统计（`AppInfo` 数组）**：依赖 `PACKAGE_USAGE_STATS` 特权，记录手机上**所有第三方应用**的包名、应用名、版本号、前台运行时长（`runTime`）、启动次数（`launchCount`）以及消耗的移动/Wi-Fi 流量字节数。
- **导出服务暴露面风险**：开源安全审计（如 `systemhelperprobe`、`systemhelper-privapp-audit`）指出 `com.mobiletools.systemhelper` 在部分固件版本上存在未充分鉴权的导出组件/Binder 接口风险，因此审计阶段（`scripts/audit_privacy_leaks.sh` 第 4 步）会同步检查其 `exported=true` 服务与接收器列表。
- **穿透 VPN 隧道**：系统 `dumpsys netstats detail` 证实，该进程流量会直接进入 `type=17 (TYPE_VPN)` 虚拟网卡，将上述本机真实标识与定位信息通过 VPN 代理节点外传（如联通 DM 上报域名 `dm.wo.com.cn:18080`；电信自注册域名 `m.zzhc.vnet.cn`；移动 DM 上报域名 `a.fxltsbl.com` / `c.g.m.fxltsbl.com`）。

---

## 二、 本地 72 小时涉诈行为画像库与跨应用风控框架 (`XSOF`)

### 1. 本地行为画像数据库：`/data/misc/user/0/securitycenter/fraud_detection_data.db`
- **基本特征**：
  - 归属：`system:system`，权限 `0660`，SELinux 上下文 `u:object_r:misc_user_data_file:s0`，SQLite `PRAGMA user_version = 1`。
  - **无关闭开关**：即便用户在系统设置及手机管家中**关闭所有“电诈防护 / 安全守护”开关**，该本地行为记录器依然在后台默默记录用户操作（且在无 SIM 卡的纯 Wi-Fi 平板上同样存在并工作）。
  - **留存周期异常**：官方宣称记录滚动保留 72 小时，但实机数据库取证发现 **`screen_share`（屏幕共享/录屏表）存在跨月留存未自动清除的情况**，且 `sqlite_sequence` 自增主键会永久暴露历史累计触发总次数（例如累计截屏次数）。可通过离线脚本 `scripts/inspect_fraud_db.py` 在本地以只读脱敏方式核查每张表的行数与跨度是否超过 72 小时。
- **数据库内含的 8 张核心监控表及字段明细**：

| 表名 | 监控行为类别 | 详细字段 (`CREATE TABLE` Schema) | 隐私泄露风险说明 |
| :--- | :--- | :--- | :--- |
| **`install_app`** | 应用安装监控 | `_id`, `pkg_name`, `app_name`, `source` (安装器包名), `version_code`, `md5` (安装包哈希), `install_finish_time`, `app_tag_id`, `security_tag_id` | 记录用户安装的每一个非商店/Root/侧载应用包名、来源及 APK 文件的 MD5 哈希 |
| **`fraud_phone`** | 传统电话特征 | `_id`, `call_start_time`, `call_end_time`, `is_fraud_call`, `tel_location` (归属地), `tel_number_md5` (对方号码 MD5), `operator`, `is_chinese_number`, `is_virtual_operator`, `is_active` (主被叫), `duration` | 记录通话起止时间、时长及对方电话号码的 32 位 MD5（手机号空间极小，MD5 可被轻易彩虹表反查还原明文号码） |
| **`voip_record`** | 网络音视频通话 | `_id`, `voip_record_package_name` (如微信/QQ/会议软件), `voip_record_start_time`, `voip_record_end_time`, `is_active`, `is_fraud_call`, `duration` | 记录用户使用微信、QQ 等进行语音/视频通话的精确起止时间与时长 |
| **`screen_share`** | 录屏与屏幕共享 | `_id`, `screen_share_package_name` (如 `com.miui.screenrecorder`), `screen_share_start_time`, `screen_share_end_time`, `is_active`, `duration` | 记录每一次系统录屏或会议软件投屏的精确毫秒级时间戳与持续时长 |
| **`screenshot`** | 系统截屏监控 | `_id`, `screenshort_time` | 记录每一次系统截屏的精确毫秒级时间戳，`_id` 暴露历史截屏总次数 |
| **`fraud_url`** | 网页访问特征 | `_id`, `access_time`, `url_type` | 记录触发风控规则的网页访问时间戳与分类标签 |
| **`airplane_mode`** | 飞行模式切换 | `_id`, `airplane_mode_on`, `airplane_mode_change_time` | 记录每一次开启/关闭飞行模式的时间点 |
| **`call_forwarding`** | 呼叫转移监控 | `_id`, `reason`, `enabled`, `timestamp` | 记录呼叫转移状态变更 |

### 2. 第三方商业 App 跨应用调取接口（`XSOF` 框架）
- **暴露原理（普通权限设计）**：
  - `com.miui.securitycenter` 声明了权限 `com.xiaomi.security.permission.ACCESS_XSOF`，并将其保护级别设为 **`protectionLevel="normal"`（普通权限）**。
  - 这意味着**任何第三方商业 App 只需在 `AndroidManifest.xml` 中声明 `<uses-permission android:name="com.xiaomi.security.permission.ACCESS_XSOF"/>`，安装时系统即自动静默批准，不需要用户弹窗授权，也不在权限管理界面向用户展示**。
- **暴露的 ContentProvider 接口与后台服务**：
  - Provider 1：`com.miui.securitycenter/com.xiaomi.security.xsof.XSOFProvider` (Authority: `com.xiaomi.security.xsof.provider`)
  - Provider 2：`com.miui.securitycenter/com.xiaomi.security.xsof.frauddetection.provider.FraudDetectionProvider` (Authority: `com.xiaomi.security.xsof.FraudDetectionProvider`)
  - 后台服务 1：`com.miui.securitycenter/com.xiaomi.security.xsof.frauddetection.service.MiFraudDetectionService`
  - 后台服务 2：`com.miui.securitycenter/com.xiaomi.security.xsof.MiSafetyDetectService`
- **常见持有 `ACCESS_XSOF` 权限的典型应用类别**：
  - **商业 App (`ACCESS_XSOF`)**：部分大型电商、支付、短视频、出行与本地生活客户端。
  - **系统级特权应用 (`ACCESS_XSOF_FRAUD_DETECTION`, `prot=signature`)**：应用包安装器 (`com.miui.packageinstaller`)、应用商店 (`com.xiaomi.market`)、系统浏览器 (`com.android.browser`)、数字车钥匙 (`com.xiaomi.digitalkey`)。
- **本地调用审计日志路径**：
  - `/data/data/com.miui.securitycenter/shared_prefs/xsof_authority_preferences.xml`（以 `<long name="包名" value="时间戳" />` 格式记录近期调取过 `XSOF` 接口的第三方 App 名单）
  - `/data/data/com.miui.securitycenter/shared_prefs/xsof_network_detector.xml`

---

## 三、 安全中心云查杀、行为预测与系统遥测组件

### 1. 安全扫描与云查杀引擎插件 (`com.miui.guardprovider`)
- **角色与危险权限**：独立于手机管家主包之外的云查杀引擎插件（集成腾讯 TMS `qqsecure`、安天 `avlsecdata`、小米 `flamingo` 引擎），拥有 `MANAGE_EXTERNAL_STORAGE`（所有文件访问权）、`CAPTURE_AUDIO_OUTPUT`、`CAPTURE_VOICE_COMMUNICATION_OUTPUT`（通话音频捕获）、`PEERS_MAC_ADDRESS` 等高危特权。
- **常驻服务**：`com.miui.guardprovider/.server.VirusScanService`（被 `com.miui.securitycenter` 跨进程常驻绑定，且其流量同样会穿透 VPN 隧道）。
- **本地敏感数据库 (`/data/data/com.miui.guardprovider/databases/`)**：
  - `flamingo.db`、`miui_antivirus.db`、`qqsecure.db`、`avlsecdata`、`virus_scan_server.db`（记录本地扫描过的所有 APK 路径、签名哈希、风险评级）及 `onetrack*` 遥测库。

### 2. 手机管家 (`com.miui.securitycenter`) 内部采集子服务与本地数据库
- **注意：严禁卸载或禁用 `com.miui.securitycenter` 主包（会导致系统无法正常启动、权限管理异常）。** 可通过 Root 精准禁用其内部的隐私采集子组件：
  - `com.xiaomi.security.xsof.frauddetection.service.MiFraudDetectionService`（72h 涉诈行为采集核心服务）
  - `com.xiaomi.security.xsof.MiSafetyDetectService`（设备环境安全检测服务）
  - `com.miui.antifraud.AntiFraudReceiver`（反诈广播接收器）
  - `com.miui.antivirus.service.GuardService` / `DialogService` / `com.miui.antivirus.receiver.UpdaterReceiver`（实时病毒监控与云库更新）
  - `com.miui.securityscan.fileobserver.ImageProtectService`（相册/截屏文件观察服务）
  - `com.miui.ai.service.OperationListCollectService`（用户操作序列收集服务）
  - `com.miui.apppredict.service.AppPredictService` / `AiService`（应用启动行为预测采集服务）
  - `com.miui.analytics.AnalyticsService`（内置统计分析服务）
- **手机管家内部敏感数据库 (`/data/data/com.miui.securitycenter/databases/`)**：
  - `risky_app.db*`（风险应用库）、`app_predict_data.db*`（应用使用预测库）、`global_satisfaction_data.db*`、`month_report.db*`、`one_track_cloud*`、`onetrack*`、`universal_ot_monitor_db*`、`preload.db*`。
  - 系统升级或安全中心版本更新后可能重新生成上述 8 类内部数据库，建议纳入 `/data/adb/service.d/99_privacy_guard.sh` 开机清理规则。

### 3. 系统级遥测、广告、日志抓取与跨品牌组件映射

| 功能角色 | 小米 / HyperOS 包名或进程 | OPPO / ColorOS 对应包名 | vivo / OriginOS 对应包名 | 泄露内容与处理注意事项 |
| :--- | :--- | :--- | :--- | :--- |
| **核心埋点统计** | `com.miui.analytics` | `com.nearme.statistics.rom` / `com.oplus.statistics.rom` / `com.oplus.postmanservice` | `com.vivo.abe` / `com.vivo.epm` | 会在 `/data/app` 静默自升级；**在开启应用双开（`User 999`）的设备上，`XSpaceManagerService` 会在每次开机时在 `User 999` 重新释放并启动双开空间进程，需同步覆盖所有活动 User** |
| **安全中心独立埋点** | `com.xiaomi.security.onetrack` | `com.oplus.onetrace` | `com.vivo.security.collect` | 独立后台进程，专门上报安全组件遥测日志 |
| **系统广告服务 (MSA)** | `com.miui.systemAdSolution`（CN）<br>`com.miui.msa.global`（Global） | `com.opos.ads` | `com.vivo.magazine` / `com.bbk.theme.ad` | 拉取系统开屏广告、摇一摇广告配置与广告归因遥测 |
| **系统性能/行为守护** | `com.miui.daemon` | `com.oplus.obrain` | `com.vivo.rms` | 常以 `system (uid=1000)` 权限运行，采集全系统性能、温控与应用使用快照；**禁止把 `uid <= 10000`（如共享 `uid=1000`）写入防火墙 UID 拦截**，仅做包停用与 `killall` |
| **基带与诊断日志抓取** | `com.bsp.catchlog` | `com.oplus.logkit` / `com.oplus.olc` | `com.vivo.logger` / `com.bbk.iqoo.logsystem` | 抓取基带、Wi-Fi、内核崩溃与诊断日志 |
| **用户反馈与打点上报** | `com.miui.bugreport` / `com.miui.uireporter` | `com.oplus.ocar` / `com.coloros.oshare` | `com.bbk.iqoo.logsystem` | 后台错误报告与 UI 交互埋点上报 |
| **硬件/内核遥测守护** | `com.miui.misightservice` + native `misight` | `com.oplus.nhs` | `com.vivo.pem` | 包含 Java 层服务与底层 native `misight` 守护进程（需执行 `stop misight`）；上层服务卸载后底层 HAL 无上层调用且无网络权限，勿强行破坏 HAL |
| **AI 通话防换脸预警** | `com.xiaomi.aiasst.service` / `.vision` | `com.oplus.aicall` | `com.vivo.ai.copilot` | 开启“AI 通话预警”后在通话期间抓取画面与语音特征送云端 (`detection-aigc.engine.miui.com`) 研判；若需使用自动接听可保留应用并仅在防火墙拦截 AIGC 上报域名 |
| **车机互联可选组件 (CarWith)** | `com.miui.carlink`（部分平板未预装） | - | - | 内置 OneTrack 库（`onetrack*`, `one_track_cloud*`, `one_track_pref.xml`）并读取 `READ_PHONE_STATE` / `READ_DEVICE_IDENTIFIERS`；仅在用户不使用 CarWith 时按需通过 `--disable-carlink` 停用 |
| **关机闹钟桥接（保留）** | `com.qualcomm.qti.poweroffalarm` | 同属高通平台组件 | 同属高通平台组件 | `/system_ext/app/PowerOffAlarm`，无网络权限（`gids=[]`），仅写硬件 RTC 时间戳，不含小米 SDK 且不拉起已禁用服务，**保持原样保留** |

### 4. 系统云控宿主组件 (`com.android.htmlviewer` / HTML查看器) 的双重角色与遥测剥离
- **基本定位**：
  - 安装路径：`/system/priv-app/HTMLViewer/HTMLViewer.apk`
  - 常驻进程：`com.android.htmlviewer:remote`（手机与平板均常驻后台）
- **为什么不能直接卸载或冻结该组件（承载的 3 项核心系统功能）**：
  1. **`SettingsCloudControlService` 与 `SettingsProvider`（全系统云控配置中枢）**：负责从小米云端同步全系统各模块的云控参数（包括系统相机、显示、温控、WebView、安全组件等上万条配置项），并存储在 `/data/data/com.android.htmlviewer/databases/cloud_all_data.db` 或 `/data/user_de/0/com.android.htmlviewer/databases/cloud_all_data.db`（大小通常为 `3.5 MB ~ 4.5 MB`）中，供系统各应用通过 ContentProvider 实时查询。
  2. **`SearchIndexablesProvider`（系统设置全局搜索索引）**：维护 `global_search_result_database`，为系统“设置”顶部的搜索栏提供索引支持。
  3. **`FileViewerActivity`（本地 HTML 与法务声明查看器）**：用于打开本地 `.html` 文件及系统设置中的开源许可、认证信息页面。
- **附加遥测与权限读取行为**：
  1. **云控同步时读取电话状态与硬件标识符**：在同步 `cloud_all_data.db` 时，该组件会调用 `READ_PHONE_STATE` 并尝试调用 `READ_DEVICE_IDENTIFIERS`。
  2. **内置 OneTrack 统计与监控数据库**：在 `/data/data/com.android.htmlviewer/databases/` 与 `/data/user_de/0/com.android.htmlviewer/databases/` 下生成 `onetrack_cache`、`one_track_cloud`、`universal_ot_monitor_db`，并在 `shared_prefs/` 下生成 `one_track_pref.xml`。
  3. **内置 MiPush 性能统计与 WebView 访问记录**：在 `files/perf/` 下生成性能上报日志，在 `shared_prefs/` 下生成 `sp_client_report_status.xml` 与 `AwOriginVisitLoggerPrefs.xml`。
- **无损剥离方案**：
  - **保留主应用与核心数据库**：严禁冻结 `com.android.htmlviewer`，完整保留 `cloud_all_data.db` 与 `global_search_result_database`。
  - **撤销标识符读取权限**：同时对 `--uid` 与包级设置 `READ_PHONE_STATE ignore` 及 `READ_DEVICE_IDENTIFIERS ignore`（回滚时同步恢复两项权限）。
  - **清理遥测文件**：清理 `/data/data/com.android.htmlviewer/` 与 `/data/user_de/0/com.android.htmlviewer/` 下的 `onetrack*`、`one_track_cloud*`、`universal_ot_monitor_db*`、`one_track_pref.xml`、`sp_client_report_status.xml`、`AwOriginVisitLoggerPrefs.xml` 及 `files/perf/*`。

### 5. 关键系统设置项 (`settings`) 泄露源
- `secure` / `global` `upload_apk_enable`：`1` 表示开启“上传未知安装包至云端检测”。
- `system` `virus_scan_install`：`1` 表示开启安装时病毒扫描上报。
- `secure` `cloud_antispam`：`1` 表示开启云端防骚扰实时查询。
- `secure` `fraud_num_state` / `fraud_num_state_sim_2`：`1` 表示开启双卡电诈号码云端联动校验。
- `secure` `sec_pc_config_scenario_policies_open`：`1` 表示开启隐私场景策略云控。
- `secure` `upload_log_pref` / `upload_debug_log_pref`：诊断日志自动上传开关。
- `global` / `secure` `FBO_UPLOAD_LIST`：以 JSON 数组明文存储高频应用包名列表（供存储碎片整理与云端统计读取）。
- （注：`secure` `lock_unit_mapping` 为 HyperOS 最近任务/后台锁屏记忆映射表，不属于遥测字段，应予保留。）

---

## 四、 网络域名用途考证与“精准拦截 vs 严禁误杀”矩阵

所有域名策略均以仓库 [`rules/domains.json`](../rules/domains.json) 为单一数据源（Single Source of Truth），并通过 [`scripts/generate_rules.py`](../scripts/generate_rules.py) 自动生成 Clash/Mihomo/FlClash YAML、Sing-box JSON 规则集、AdGuard/NextDNS 过滤规则及 `iptables` DNS 线格式匹配条目。

### 1. 必须拦截的遥测、云查杀与运营商 DM 域名（共 19 个，分三层）

#### A. 核心遥测与联通 DM 域名 (`block_core`，11 个，默认与 `--core-domains-only` 均生效)
1. **`flash.sec.miui.com`**：安全中心通用接口——其中 `/user/ra` 接口用于上传本机已安装应用的包名与版本号做风险检测；`/gc/dir` 用于拉取清理规则库。
2. **`virus-engine.sec.miui.com`**：安全中心云查杀与 APK 特征上报接口。
3. **`api.sec.miui.com`**：安全中心云控与风控数据交互主接口。
4. **`notify.sec.miui.com`**：安全中心风控推送与状态回传接口。
5. **`pwn.sec.miui.com`**：安全中心漏洞与威胁情报上报接口。
6. **`detection-aigc.engine.miui.com`**：AI 通话防换脸预警的云端音视频特征研判接口。
7. **`dm.wo.com.cn`**（含 `:18080` 端口）：中国联通终端管理探针 (`com.mobiletools.systemhelper`) 遥测上报服务器。
8. **`data.mistat.xiaomi.com`**：小米 OneTrack / MiStat 核心统计上报域名。
9. **`tracking.miui.com`**：MIUI/HyperOS 系统行为追踪上报域名。
10. **`sdkconfig.ad.xiaomi.com`**：小米系统广告 SDK 配置下发与归因域名。
11. **`beacon.qq.com`**：`com.miui.guardprovider` 内置腾讯安全模块（TMS / 灯塔）遥测上报域名。

#### B. 电信/移动运营商 DM 自注册域名 (`block_carrier_dm`，3 个)
12. **`m.zzhc.vnet.cn`**：中国电信终端自注册 DM 上报接口（`com.xiaomi.registration` / `com.oppo.ctautoregist`）。
13. **`a.fxltsbl.com`**：中国移动终端公司 DM 上报节点。
14. **`c.g.m.fxltsbl.com`**：中国移动 / Richinfo DM 注册心跳节点（`com.miui.dmregservice`）。

#### C. 小米扩展云查杀、MSA 与国际版遥测域名 (`block_xiaomi_extended`，5 个)
15. **`avlyun.sec.miui.com`**：`com.miui.guardprovider` 内置安天（AVL）云查杀与特征上报域名。
16. **`api.ad.xiaomi.com`**：小米系统广告服务（MSA）广告配置与拉取主接口。
17. **`data.mistat.intl.xiaomi.com`**：小米国际版 ROM OneTrack / MiStat 统计上报域名。
18. **`tracking.intl.miui.com`**：MIUI / HyperOS 国际版行为追踪上报域名。
19. **`sdkconfig.ad.intl.xiaomi.com`**：小米国际版广告 SDK 配置与归因域名。

### 2. 严禁拦截的核心白名单域名 (`allow_critical`，4 个)
1. **放行 `fraud-detection.engine.miui.com`（保障 NFC 门禁卡功能）**：
   - 该域名在系统中由小米安全中心的 **NFC 门禁模块 (`com.miui.nfcaccess`)** 调用，用于下发 NFC 门禁卡白名单校验配置。由于本地 `fraud_detection_data.db` 已通过 SQLite 触发器黑洞保持 0 行且 `MiFraudDetectionService` 已停用，放行该域名可在不泄露本地记录的前提下保障小米钱包 NFC 门禁卡正常刷卡。
2. **放行 `eps.caict.ac.cn` 与 `gateway-papa.cloud.weizhi.com`（保障 110/120 紧急救援定位）**：
   - 国家统一紧急报警辅助通道，仅在用户拨打 110 / 120 紧急电话时辅助上传本机定位用于生命救援，日常无数据传输。
3. **放行 `resolver.msg.xiaomi.net`（保障系统级小米推送 MiPush）**：
   - `com.xiaomi.xmsf` 核心消息推送路由域名，封锁会导致所有接入小米推送的系统与应用消息延迟或丢失。

---

## 五、 防御架构对比、系统更新维护与良性特征识别

### 1. 四层开源防线的定位与互补关系

| 防御方案 | 代表项目 / 实现方式 | 优势 | 局限与适用场景 |
| :--- | :--- | :--- | :--- |
| **Root 零挂载黑洞 + Netfilter 子链** | 本项目 `apply_root_remediation.sh` | 零 `/proc/mounts` 痕迹（兼容 Zygisk Next）；SQLite `RAISE(IGNORE)` 返回 0 行不触发 `SQLiteCantOpenDatabaseException` 或第三方 App 闪退；独立 `PRIVACY_GUARD` 子链不干扰 VPN 路由 | 需要 Root（永久 Root 或临时 Root；临时 Root 丢失后 SQLite 与包禁用永久保留，网络层需配合代理规则集） |
| **免 Root ADB / Shizuku + Chain 3 BPF** | 本项目 `apply_adb_remediation.sh`、`ShizuWall` | 利用 Android 11+ 原生 `cmd connectivity set-chain3-enabled` / `set-package-networking-enabled` 实现内核级应用断网（可通过 `cmd connectivity get-chain3-enabled` 查询状态），无需占用 VPN 槽位 | 仅支持包 UID 级拦截（必须过滤 `uid > 10000` 以免阻断 `uid=1000` 系统网络）；Android 重启后会自动清空 Chain 3 状态 |
| **LSPosed 运行时 Hook** | `yunyizea/xsof-privacy` (`XsofPrivacy`) | 在手机管家进程内直接 Hook XSOF 监听回调与写入方法，适合做动态行为观测 | 依赖 LSPosed 框架与签名/混淆适配，随安全中心升级可能需要重新索引类/方法 |
| **代理客户端 / DNS 拦截规则集** | `hagezi/dns-blocklists` (`native.*.txt`)、本项目 `rules/generated/*` | 跨 Root/免 Root/临时 Root 通用；可在 FlClash/Mihomo、Sing-box 或 AdGuard/NextDNS 生效 | 需注意避免误封 `allow_critical`（NFC 门禁、110/120 定位、MiPush）及保留与云控相关联的正常服务域名 |

### 2. 系统 OTA 升级与安全中心更新后的维护要点
- HyperOS OTA 覆盖升级或通过应用商店更新 `com.miui.securitycenter` 后，新版本 APK 可能会：
  1. 在 `/data/data/com.miui.securitycenter/databases/` 下重新生成 `onetrack*`、`risky_app.db*`、`preload.db*` 等内部遥测库；
  2. 重置部分 `SEC_COMPONENTS` 启用状态或恢复系统预装遥测组件更新。
- 维护方法：更新后执行 `sh scripts/verify_post_reboot.sh --no-wait` 复检，若发现子组件被还原或内核规则失效，重新运行 `apply_root_remediation.sh`（或 `apply_adb_remediation.sh`）并重启或调用 `99_privacy_guard.sh --now` 即可恢复。

### 3. Android 16 / HyperOS 3 常见良性现象（排查防误判）
1. **KernelSU 早期 `init SIGABRT` 日志**：重启后 `logcat -b crash` 出现 1 条开机早期 `init` `SIGABRT`（`crash_dump helper failed to exec`）属于内核与 KernelSU 早期初始化正常日志，不代表应用或系统服务崩溃。
2. **HTMLViewer 的 AppOps 双行输出**：执行 UID 级与包级 `ignore` 后，在 Android 16 上执行 `cmd appops get com.android.htmlviewer READ_PHONE_STATE` 会同时输出 `Uid mode: READ_PHONE_STATE: ignore` 与历史包级时间戳行（如 `READ_PHONE_STATE: allow; time=+... ago`）；此时 UID 级规则已生效阻断。
3. **WebView 静态共享库空壳重建**：解锁进入桌面时，系统 `PackageManager` 会自动重建轻量级的 `com.google.android.trichromelibrary_*` 数据目录，属系统正常行为。
4. **FBE 未解密期存储不可见**：重启后首次解锁锁屏密码前，`/data/media/0/*` 处于加密锁定状态，提示 `No such file or directory`，解锁后再执行存储审计即可。

---

## 六、 相关开源研究与参考项目
- [`acnekot/frauddb`](https://github.com/acnekot/frauddb)：本地 `fraud_detection_data.db` 离线解析思路参考（本项目据此新增只读脱敏核查工具 `scripts/inspect_fraud_db.py`）。
- [`ShizuWall`](https://github.com/ahmmedrejowan/ShizuWall) / `cmd connectivity` Chain 3 机制：免 Root 原生 BPF 包级断网参考。
- [`hagezi/dns-blocklists`](https://github.com/hagezi/dns-blocklists)（`native.xiaomi.txt`, `native.oppo-realme.txt`, `native.vivo.txt`, `native.huawei.txt`）：多品牌原生遥测域名特征参考。
- [`Universal-Debloater-Alliance/universal-android-debloater-next-generation`](https://github.com/Universal-Debloater-Alliance/universal-android-debloater-next-generation) & [`fadeltd/xiaomi-debloater`](https://github.com/fadeltd/xiaomi-debloater)：MIUI / HyperOS 安全精简与依赖分级参考。
- [`LING71671/systemhelper-privapp-audit`](https://github.com/LING71671/systemhelper-privapp-audit) & [`Mrkalilunx/systemhelperprobe`](https://github.com/Mrkalilunx/systemhelperprobe)：`com.mobiletools.systemhelper` 静态权限与导出接口安全审计。
- [`Eynnzerr/TelemetryCleaner`](https://github.com/Eynnzerr/TelemetryCleaner) & [`Richard-NDC/dont-track-me`](https://github.com/Richard-NDC/dont-track-me)：国产 ROM 运营商 DM 与 ColorOS (`com.oplus.olc` / `com.oplus.postmanservice`) 遥测包名清单参考。
- [`OutrageousStorm/android-privacy-hardener`](https://github.com/OutrageousStorm/android-privacy-hardener)：免 Root ADB `settings` 与 `appops` 加固参考。
- [`yunyizea/xsof-privacy`](https://github.com/yunyizea/xsof-privacy)：HyperOS XSOF 框架运行时 Hook 机制参考。
