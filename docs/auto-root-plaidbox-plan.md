# 自动 Root → 自动 SSH → 自动装 PlaidBox 完整方案

> 目标：ESP32-S3 板子（LVM 通道）插上车机 USB 后，**无需人工下发命令**，自动完成
> root → SSH 反向隧道 → PlaidBox（及可选应用/补丁）→ 车机重启后自动恢复。
> 前提：手机热点提前就位（2.4GHz）、车机与电脑都已连该热点。

---

## 1. 现状基线（2026-12-30 实测）

| 组件 | 现状 |
|---|---|
| S3 板子 | Waveshare ESP32-S3-RS485-CAN（S3R8/16MB/8MB PSRAM）；已刷改造固件：AP `lvm-gadget`(192.168.4.1) + STA 连热点 `MyHotspot2G`(2.4GHz, ch11) → `192.168.1.39`；token `<CONTROL_TOKEN>`（NVS） |
| 固件能力 | B_66030 LVM PV blob（sector 0 loader → LBA 131072 读 8KB agent）；`/cmd` `/out` `/ui` `/config` `/token`；token 鉴权（AP 信任 / STA 需 `?t=` 或 `X-Gadget-Token`）；agent 单实例 + 命令去重（`/home/tesla/.lvmagent.last`） |
| 已知缺陷 | ① `X-Gadget-Token` 头鉴权 bug 已修源码并编译（未刷板）；② 板子重启后 STA 未自动重连（需重发 `/config`）；③ 板子 20:44 重启后车机未重新触发 pvscan，agent 不轮询（遥测 `reads=96/writes=2` 停住，`/cmd` 返回 pending） |
| 车机 | Tesla INFOZ（AMD Ryzen），固件 `2026.26.300.12`，`/etc/build-info` = `mcu-infoz_3y.ssq` fsd-cn-v2；wlan0 已连热点 `192.168.1.40`（已保存密码，自动加入）；REMOVE_CMD 已被厂商删除（`50-udev-default.rules` 命中 0） |
| 车机 root | 已通过 S3 的 LVM 通道拿到 `uid=0`；`/home/tesla/{fixip.sh,revwatch.sh,.ssh/*}` 已落地；revwatch 连 PC `192.168.1.38:2222` 在 `127.0.0.1:2200` 建反向隧道 |
| 电脑 | `<Tesla-USB-Root>`（Tesla-USB-Root 并入版）；`gadget_channel.py` 常驻（HTTP `192.168.1.38:8000` + 反向 SSH `0.0.0.0:2222`，PID 48500）；UI `app.py`（PID 23772，:8686） |
| 车机已装 | PlaidBox v2.9.9（`/opt/games/usr/appstore`）、PlaidBox-Apps 6 款（sys.hud/tesla.toolbox/carplay.native/root.cockpit/tailscale.vpn/zerotier.one，全 L4）、CN 摄像头解锁（mcu_mod 符号定位，内存挂载，重启失效） |
| 网络注意 | 电脑有 3 个网卡同在 `192.168.1.0/24`：WLAN `.38`（Intel BE200，用这个）、RNDIS 共享 `.2`、Siemens PLCSIM 虚拟 `.36` —— 路由可能抢包，编排器必须**显式用 WLAN IP** |

---

## 2. 总体架构

```
┌────────────── 手机热点 MyHotspot2G (2.4GHz, 192.168.1.1/24) ──────────────┐
│                                                                            │
│  电脑 192.168.1.38                         车机 wlan0 192.168.1.40         │
│  ┌─────────────────────────────────┐       ┌────────────────────────────┐  │
│  │ auto_chain.py（编排器，自启）    │       │ udev → pvscan → LVM exploit │  │
│  │  ├ gadget_channel 服务          │       │   → loader → agent (root)   │  │
│  │  │   HTTP :8000 (fixip.sh)      │◀──────│   → sshd 127.0.0.1:2222     │  │
│  │  │   反向 SSH :2222             │  ssh  │   → revwatch ssh -R 2200    │  │
│  │  │   本地隧道 127.0.0.1:2200    │       └────────────────────────────┘  │
│  │  └ /cmd 驱动板子 192.168.1.39   │                 ▲ USB-C               │
│  └─────────────────────────────────┘                 │                     │
│               │ HTTP /cmd, /out                      │                     │
│               ▼                                      │                     │
│        S3 板子（AP+STA）──────────────────────────────┘                     │
│         USB MSC: B_66030 blob + agent 脚本 + cmd/out 扇区                  │
└────────────────────────────────────────────────────────────────────────────┘
```

- **车机 ←→ 电脑**：车机 wlan0 在热点上；SSH 反向隧道（`ssh -R 2200:127.0.0.1:2222 rev@PC:2222`）。
- **板子 ←→ 电脑**：板子 STA 在热点上（`192.168.1.39`），编排器通过 `/cmd` `/out` 驱动；板子 AP 只作现场兜底。
- **车机 ←→ 板子**：USB MSC 扇区（LBA 131072 agent、131200 命令、131264 输出、131328 状态、131400+ 心跳）。

---

## 3. 自动流程（时序）

```
[一次性准备] 热点 2.4GHz → 板子 /config 写热点凭据 → 车机屏连一次热点（保存）→ 电脑登自启编排器
                            │
[每次上车] 板子上电 → STA 连热点（固件自愈）→ AP 兜底
                            │
   车机 udev 扫到 128MiB 盘 → 69-dm-lvm.rules pvscan → usblvm2 B_66030 → root
                            │
                     loader 拉起 agent（根）
                            │
        agent 启动时：① 单实例锁 ② 读上次命令 id ③ 若 NVS 里有 fixip_url
                     → 自动 `curl -fsS -m5 "$URL" | sh`（在后台）
                            │
         fixip.sh：写 authorized_keys/id_rev/sshd 配置 → 起 sshd:2222 → setsid revwatch
                            │
        revwatch：ssh -N -T -i id_rev -R 127.0.0.1:2200:127.0.0.1:2222 rev@PC:2222
                            │
[电脑编排器] 轮询 127.0.0.1:2200 → ssh -i id_tesla -p 2200 root@127.0.0.1 'id -u'
                            │
        检查 /opt/games/usr/appstore/current_version
        ├─ 无 → 跑 PlaidBox install.sh（车机经热点出网）
        ├─ 有但重启后未激活 → 再跑 install.sh（3 秒免下载重激活）
        └─ 已激活 → sync 检查
                            │
        可选：appstore-ctl install 目标应用；mcu_mod --apply 回放补丁
                            │
        进入监控循环：隧道断了等 revwatch 重连；车机重启→板子重新触发→agent→fixip→隧道→重激活
```

**关键点**：把「root 之后要做的 SSH 引导」塞进 **agent 脚本自身**（出厂/配置阶段写进固件），这样不再是“电脑点一下才动”，而是**车机 root 完就自动拉 fixip、自动建隧道**。电脑端只剩“等隧道、装 PlaidBox、监控”的编排职责。

---

## 4. 固件改造（ESP32-S3，`esp32-lvm-gadget.ino`）

### 4.1 必做

| # | 改动 | 说明 |
|---|---|---|
| F1 | **STA 自愈监管** | `loop()` 每 8s 检查：`g_sta_ssid` 非空且 `WiFi.status()!=WL_CONNECTED` → `WiFi.disconnect(false,false); WiFi.begin(ssid, pass);`；保留 `WiFi.setAutoReconnect(true)`；必要时重启 mDNS |
| F2 | **刷入 header 鉴权修复** | 源码已加 `server.collectHeaders({"X-Gadget-Token"},1)`（`X-Gadget-Token` 头现在可用）；刷新 `merged.bin` |
| F3 | **agent 自动拉 fixip（自动 SSH）** | 新增 NVS 键 `fixip_url`（如 `http://192.168.1.38:8000/fixip.sh?t=<fixip_token>`）。运行时把 `AGENT_TEMPLATE` 中的 `{{FIXIP_URL}}` 替换后供主机读取；agent 启动做完单实例/去重后：`U="<url>"; [ -n "$U" ] && (curl -fsS -m 5 "$U" \| /bin/sh) >/dev/null 2>&1 &`。URL 需白名单字符 `[A-Za-z0-9._~:/?&=%+-]`，长度 ≤ 180（AGENT_MAX=8192 足够） |
| F4 | **`/config` 支持 `fixip=<url>`** | 特权接口（AP 或 token）写 NVS；空值清空；回显 `fixip_set:true/false`。PC 编排器启动/IP 变化时通过概让板子更新 URL |
| F5 | **agent 设备节点自愈** | 现在写死 `D=/dev/sda`；板子重启重新枚举后车机里可能变 `/dev/sdb` → agent 空转。改为：启动时 + 每 30 轮用 `blockdev --getsize64` 在 `/dev/sd[a-d]` 里找 **134217728 字节**的设备；找不到则沿用旧值并等待 |
| F6 | **agent 心跳检测 + 重触发兜底** | 固件记录最近一次 agent 写标记时间（`msc_write` 命中 LBA 131400..131460 即 `g_agent_last_ms=millis()`）。若 `read_mda==true` 且超过 30s 无心跳且总超时未处理 → 尝试 `MSC.mediaPresent(false); delay(1200); MSC.mediaPresent(true);` 重新枚举触发 udev（最多 N 次，间隔 20s；成功（有心跳）即停）。**需实车先验证一次 mediaPresent 切换能否让 Tesla 重新跑 pvscan；不行则保留“拔插板子”兜底** |
| F7 | **`/` 遥测加字段** | `agent_alive`（最近 5s 有心跳）、`last_agent_ms`、`fixip_set`、`sta_ssid`（方便编排器判断） |

### 4.2 可选增强
- `/config` 支持 `hostname`、`fixip_url` 多值（逗号分隔备用，如 IP 变了用旧列表碰运气）。
- 板子重连热点后自动重试 `fixip_url`（agent 侧每 60s 尝试一次带重连判断的 `curl`，避免错过）。
- 如果车机重启/无人值守，agent 启动本身会重跑 `fixip.sh`（幂等），所以**不用**额外装开机自启。

### 4.3 一次性配置（板子）
1. 板子进 AP（`lvm-gadget` / `lvmtest123`）→ `POST http://192.168.4.1/config`：
   `ssid=MyHotspot2G&pass=<热点密码>&fixip=http://<PC_WLAN_IP>:8000/fixip.sh?t=<fixip_token>`
2. PC 的 `fixip_token` 在 `<Tesla-USB-Root>\rootssh_runtime\fixip_token`；`id_tesla` 等在 `rootssh_runtime\keys\`。这些**必须保持稳定**（编排器不要每次重启都调 `service_start()` 轮换 `id_rev`；直接 `http_start`/`rev_start`，只在缺失时生成密钥）。

---

## 5. 电脑端编排器（`auto_chain.py`）

放置：`<Tesla-USB-Root>\auto_chain.py`（或并入 `gadget_channel.py`），保持常驻，Windows 任务计划「登录时启动」。

### 5.1 配置 `auto_chain.json`
```json
{
  "wlan_alias": "WLAN",
  "gadget_token": "<CONTROL_TOKEN>",
  "gadget_ip_hint": "192.168.1.39",
  "http_port": 8000, "rev_port": 2222, "tunnel_port": 2200,
  "plaidbox_install": "https://plaidbox.lolis.in/install.sh",
  "apps": ["sys.hud","tesla.toolbox","carplay.native","root.cockpit","tailscale.vpn","zerotier.one"],
  "reapply_camera_patch": false,
  "poll_sec": 3
}
```

### 5.2 步骤逻辑（幂等状态机）
```
S0 网络：
   取 WLAN IP（Get-NetIPAddress -InterfaceAlias WLAN）；若无法取 → 等待重试
   确保 fixip_token 存在；若 id_rev 缺失才生成
   若 HTTP 未绑当前 WLAN IP 或端口未听 → http_start(ips=[wlan_ip], mac=WLAN MAC, bind_host=wlan_ip)
   若反向 SSH 未听 → rev_start()
   生成 fixip.sh（render_fixip）
S1 发现板子：
   GET http://mDNS(lvm-gadget.local)/ 失败 → 对 192.168.1.0/24 快速扫描 80 端口匹配 {"img":"B_66030"}
   找到后记录 gadget_ip
S2 同步 fixip_url：
   GET / 看 fixip_set 是否为当前 http://<wlan_ip>:8000/fixip.sh?t=<token>
   不一致则 POST /config（带 token）更新
S3 等 root/SSH：
   每 poll_sec：若 tunnel_port_open()==false：
       可选：发 /cmd?x=echo+alive 探测 agent（心跳看 / 的 agent_alive / writes）
       等待（板子固件 F6 会周期性重触发）
   隧道通 → ssh 验证 `id -u` == 0
S4 车机初始化（每个新隧道/首次成功时执行，全部幂等）：
   a) current_version=`cat /opt/games/usr/appstore/current_version`
      - 空/无目录 → `curl -fsSL <plaidbox_install> | bash`（若 P 档会自动 reload UI）
      - 有版本且挂载在（/proc/mounts）且 daemon 在 → 跳过（或 `install.sh` 自检模式）
      - 有版本但未激活（重启后）→ 同一命令（3 秒重激活）
   b) apps：读 `installed.json`，缺失的逐个 `appstore-ctl.sh install <json文件>`（req 必须是文件路径！）
   c) 可选：`python mcu_mod.py --apply`（回放摄像头/哨兵补丁）
S5 监控：
   隧道断 → 回 S3；车机重启 → S0~S4 自动重来；IP 变化 → 回 S0（更新 fixip_url）
日志：auto_chain.log（时间戳/步骤/耗时/错误）；状态文件 auto_chain.state（上次成功时间、各步结果）
```

### 5.3 关键实现注意
- **IP 变化**：手机热点的 DHCP 会变化；S0 每轮重取 WLAN IP，变化时重启 HTTP（用新 IP 绑定）并更新 fixip_url；反向 SSH 0.0.0.0:2222 不受影响。
- **多网卡抢路由**：只使用 `WLAN` 的 IP/MAC；`以太网4` RNDIS 若在 .2 同网段可能干扰，建议不用时在设备管理器禁用/拔掉 USB 共享网络。
- **Windows 防火墙**：本机三档全关（已实测），无需加规则；若以后开启需放行 8000/2222（python）。
- **密钥稳定**：编排器只调 `http_start` / `rev_start`（不调 `service_start`/`rotate_rev_key`），否则每次轮换 id_rev 会让旧 fixip 失效、车机重连失败。
- **PlaidBox 安装依赖车机外网**：车机经热点出网；失败重试 3 次、退避 10/30/60s；可加“本机镜像”降级（把 install.sh/bundle 缓存到 PC HTTP 目录，用 `--url http://<PC>:8000/mirror`）。

---

## 6. 一次性前置（“提前连接手机热点”）

| 步骤 | 内容 | 注意 |
|---|---|---|
| 1 | 手机热点设置：**2.4GHz 频段**（ESP32-S3 只支持 2.4G）、SSID `MyHotspot2G`、固定密码、开启共享 | 之前 5GHz 时板子连不上；切 2.4G 后成功 |
| 2 | 板子 STA：AP 页面 `/config` 写热点 SSID/密码 + `fixip` URL | 写入 NVS 持久；建议固件 F1 保证掉线自愈；刷 F1~F7 新固件 |
| 3 | 车机 Wi-Fi：车机屏「Wi-Fi」选 `MyHotspot2G` 输入密码连一次（会保存，之后在该热点范围自动连）；同时确保 `wlan_eth`/以太网不受影响 | 车机 IP 由热点 DHCP 分配（当前 .40） |
| 4 | 电脑：连同一热点；把 `auto_chain.py` 设为登录自启；打开后浏览器无需操作 | 电脑睡眠会断编排；建议车在用期间不休眠 |
| 5 | 车机需可出外网（PlaidBox 安装下载 460KB 包 + 验签）：热点有 4G/5G 即可 | — |

---

## 7. 异常与恢复矩阵

| 现象 | 原因 | 自动处理 |
|---|---|---|
| 板子重启后 STA 掉线 | Arduino WiFi 未持续重连 | 固件 F1（8s 重试）+ 编排器发现板子不在 → 日志告警；人力可去 AP 重配 |
| 车机未触发 pvscan/agent 不跑 | 枚举事件未重放/设备节点改名 | 固件 F5（自找大小 128MiB 的 sdX）+ F6（mediaPresent 复位重触发，实车验证）；兜底：拔插板子 |
| 车机重启后补丁/挂载丢失 | tmpfs/bind-mount 易失 | agent 启动自动 `fixip_url` → 隧道恢复 → 编排器 S4 重跑 `install.sh`（PlaidBox 3s 重激活）；可选 mcu_mod 回放 |
| 隧道断了 | Wi-Fi 抖动 / 车机休眠 | revwatch 每 3s 重连（实测 9s 恢复）；编排器回 S3 等待；车机休眠唤醒后自动继续 |
| 热点换频段 5GHz | 板子无法连 | 日志显示 STA 未连接；必须 2.4GHz |
| 车机不在热点上 | 车机 Wi-Fi 未保存/被切换 | 需要屏上连一次；保存后自动 |
| 车机脱下热点 | 热点切换/断网 | SSH 断 → revwatch 重连到旧 IP 失败 → 重连热点后恢复；编排器等待 |
| 固定 IP 变了 | DHCP 重新分配 | 编排器 S0 重算 WLAN IP，重启 HTTP，更新 fixip_url（板子经热点可达）；车机端 revwatch 里 IP 列表是旧 fixip 生成时的（`__PC_IPS__`）→ 需要重发新 fixip：编排器更新 fixip 后通过 `/cmd` 发一条“自动 curl 新 fixip”的命令（见 F3 agent 命令通道） |
| carplay 等应用想用 | — | 手动；编排器可扩展“装完 PlaidBox 后顺带安装 app 列表” |

---

## 8. 安全设计

- 板子 `/cmd`：AP 子网信任 + STA 需 token（`?t=` 或 `X-Gadget-Token`）；token 存 NVS，编排器带 token 调用，不写进日志。
- fixip HTTP：只响应带 `?t=<随机 token>` 的请求；`rev` 用户只允许 id_rev 公钥 + 只读转发 2200/2201；`id_tesla` 私钥只在电脑 `rootssh_runtime/keys`（ACL：仅当前用户读）。
- 热点密码：Windows profile + 板子 NVS；不放入仓库。
- PlaidBox：官方 ECDSA P-256 签名校验（install.sh 内置公钥）。
- 建议：改默认 AP 密码；车机热点用 WPA2；不在公共网络使用。

---

## 9. 实施顺序与工作量

| 阶段 | 内容 | 预估 |
|---|---|---|
| 1 | 固件 F1/F2（Wi-Fi 自愈 + collectHeaders）→ 编译 → 板子插回电脑烧录（板子在车上时需拆下） | 0.5h |
| 2 | 固件 F3/F4/F5/F7（agent fixip_url 自动拉脚本 + /config + 设备节点自愈 + 遥测） | 1~2h（含测试） |
| 3 | 固件 F6（mediaPresent 重触发）实车验证 & 调参（30s 心跳阈值、重试次数） | 1h（需实车） |
| 4 | 电脑端 `auto_chain.py`（状态机 + 日志 + 任务计划自启），复用 `rootssh_kit/rootssh_ops` | 2~3h |
| 5 | 端到端验收（见 §10） | 1h |
| 6 | （可选）把 gadget 入口接入 Tesla-USB-Root Web UI 按钮（“通过 Gadget 一键 Root+SSH+PlaidBox”） | 1h |

---

## 10. 验收用例

1. **冷启动**：热点开机（2.4G）→ 电脑启动编排器 → 板子插车机 USB → 车机在 P 档/唤醒 → 60 秒内：`expect` 隧道 `2200` 通、`ssh id -u`=0、PlaidBox 当前版本存在且 daemon/statusbar 运行。
2. **车机重启**：`reboot` 后不碰任何东西 → 自动：agent 再次 root → fixip → 隧道 → PlaidBox 重激活（约 3 秒免下载）→ 验证 `appstore-ctl status-json` 正常。
3. **板子重启**：给板子断电重启 → STA 自动回连 →（若 agent 存活不需要重做）→ 编排器见隧道在 → 跳过。
4. **车机 Wi-Fi 重连/换 IP**：热点重启 DHCP 变化 → 自动恢复（S0 重算）。
5. **手动兜底**：在热点不可用/5GHz 场景，显示失败原因日志；板子 AP 仍可 `/ui` 手动操作。
6. **重启后补丁**：若启用 mcu_mod 回放 → 车机重启后摄像头/哨兵补丁自动恢复（可选用例）。

---

## 11. 当前待办（从今天状态出发）

- [ ] 把板子从车里拆下插回电脑，烧录**已编译含 F2 修复**的 `build\esp32-lvm-gadget.ino.merged.bin`，顺带合入 F1（Wi-Fi 自愈）
- [ ] 按 §4.3 给板子 `/config` 写入 `fixip` URL（当前 PC WLAN IP `192.168.1.38`、token 取自 `rootssh_runtime\fixip_token`）
- [ ] 车机侧：当前板子 `/cmd` agent 未轮询（`reads=96/writes=2`），**拔插板子**验证重新 root；或在固件 F6 完成后由板子自动重试
- [ ] 电脑端实现 `auto_chain.py` 并把 `gadget_channel.py` 的常驻逻辑并入
- [ ] 车机 Wi-Fi 已保存 `MyHotspot2G`、板子 STA 已保存（NVS），但板子重启后要验证是否需要重发 config（F1 解决）

---

*文档生成：2026-12-30；基于本次会话实测（ESP32-S3 改造固件 + Tesla 2026.26.300.12 INFOZ + Tesla-USB-Root + PlaidBox 2.9.9）。*
