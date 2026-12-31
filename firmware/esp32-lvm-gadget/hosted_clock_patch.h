#pragma once
// ══════════════════════════════════════════════════════════════════════
// hosted_clock_patch.h —— 可选的 ESP-Hosted SDIO 时钟覆盖
//
// 背景：原参考工程的 C5 版本用「C5 补丁对象」把 hosted SDIO 时钟从默认
// 40 MHz 降到 20 MHz（C5 板对板排针走线时序余量小）。本通用固件通过
// 链接器 --wrap=esp_hosted_sdio_set_config（见 build.ps1 / build_opt）在
// 同一份固件里实现同样的能力：
//
//   hostedSetSdioClock(khz)  → 记录覆盖值（0 = 恢复默认）；
//   下次 hostedInit 写 SDIO 配置时，把 clock_freq_khz 改成覆盖值再交给
//   esp_hosted_sdio_set_config()。
//
// C6 板不调用（保持 40 MHz 原行为）；只有 C5 板（或探测到 C5）才启用 20 MHz。
// ══════════════════════════════════════════════════════════════════════
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// 设置 SDIO 时钟覆盖（kHz）。0 = 取消覆盖（用默认值）。成功返回 true。
bool hostedSetSdioClock(uint32_t khz);
// 读取当前覆盖值（0 = 未覆盖）。
uint32_t hostedGetSdioClockOverride(void);

#ifdef __cplusplus
}
#endif
