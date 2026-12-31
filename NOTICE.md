# NOTICE / 声明与第三方归属

## 合规与免责声明

- 本项目**仅供个人对自己名下车辆进行安全研究与学习**，与 Tesla, Inc. 无任何关联，未获其认可或授权。
- 禁止用于他人车辆、商业牟利、代改收费、批量分发等用途；使用者需自行确认当地法律法规及车辆保修/条款影响。
- 本项目不包含任何 Tesla 专有源代码或固件镜像;LVM 载荷与 loader 思路来自公开上游仓库。
- 使用风险自担（可能影响质保、OTA 升级、车机功能，乃至触发厂商修复/封堵）。

## 第三方材料

| 内容 | 来源 | 说明 |
|---|---|---|
| `firmware/esp32-lvm-gadget/usb_blob_cmd.h`（B_66030 载荷 + sector-0 loader） | [rapRabbit/esp32-lvm-gadget](https://github.com/rapRabbit/esp32-lvm-gadget) | 上游仓库未声明明确开源许可证；本仓库仅作研究性引用，版权归原作者所有。如原作者有异议请联系删除 |
| `firmware/esp32-lvm-gadget/p4_net.h`、`src/p4_hosted_clock.c`、`tools/patch_c5_hosted.py` 等 P4 移植件 | 本仓库原创（MIT） | 参考 [p4can / P4-CAN-Universal 系列](https://github.com/ldchenzee/P4CAN-PureEdition) 的 ETH-M / ESP-Hosted C5/C6 板级做法自行实现（PHY 探测、SDIO 引脚、C5 补丁对象、20MHz 时钟 wrap） |
| `firmware/esp32-lvm-gadget/usb_blob_atom.h`（Atom / Intel MCU2 变体） | 由上方 `usb_blob_cmd.h` 派生 | 仅改 VG 元数据文本里的 `pe49`/`pe61` 两个十进制数并重算 LVM2 两处 CRC；调参值参考 [SZK01010101010101/tesla-rootssh](https://github.com/SZK01010101010101/tesla-rootssh)（issue #24）与 [Bruce-Ming/tesla-infoz-usb-lvm-root](https://github.com/Bruce-Ming/tesla-infoz-usb-lvm-root) 的社区实测值；版权同上游 |
| `esp32-lvm-gadget.ino` 基础结构 | 同上 | 本仓库在其上加入 F1–F13 等改造（MIT，见 LICENSE） |
| PC 侧 fixip / 反向 SSH 引导思路 | [Kaiser-DMr/Tesla-USB-Root](https://github.com/Kaiser-DMr/Tesla-USB-Root)、[SZK01010101010101/tesla-rootssh](https://github.com/SZK01010101010101/tesla-rootssh) | 本仓库**不包含**其代码；文档中仅作使用说明与致谢 |
| PlaidBox / PlaidBox-Apps | [jiahao2333/PlaidBox](https://github.com/jiahao2333/PlaidBox)、[PlaidBox-Apps](https://github.com/jiahao2333/PlaidBox-Apps) | AGPL-3.0；本仓库不包含其代码，仅说明安装流程 |
| esptool | Espressif（GPLv2） | 本仓库不打包其二进制；由用户自行安装/使用 |

## 安全提示

- 固件 HTTP 接口（`/cmd` 等）可让任何持有 token 或连上 AP 的设备以 root 执行命令 —— 仅用于可信局域网；建议修改默认 AP 密码（`AP_PASS`）。
- 若你在 `.ino` 的 `DEFAULT_*` 宏中填入真实热点密码/控制 token/fixip token，编译产物会包含明文，请勿公开分享该 bin。
- 仓库默认的 `DEFAULT_*` 均为空字符串；文档中的 `192.168.1.100` / `MyHotspot2G` / `<CONTROL_TOKEN>` 等皆为示例占位。
