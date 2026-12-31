// p4_hosted_clock.c —— 可选的 ESP-Hosted SDIO 时钟覆盖（见 hosted_clock_patch.h）
//
// 链接器用 --wrap=esp_hosted_sdio_set_config 把 core (esp32-hal-hosted.c)
// 对 esp_hosted_sdio_set_config() 的调用重定向到这里的 __wrap_*：
//   - hostedSetSdioClock(khz) 设置覆盖值；
//   - __wrap_esp_hosted_sdio_set_config() 在把配置交给库之前改 clock_freq_khz，
//     然后调用 __real_esp_hosted_sdio_set_config()。
// 未设置覆盖时（C6 / 默认）行为与不包 --wrap 完全一致。
#include "sdkconfig.h"   // defines CONFIG_IDF_TARGET_* (needed outside Arduino.h)
#if defined(CONFIG_IDF_TARGET_ESP32P4)
#include <stdint.h>
#include <stdbool.h>
#include "esp_err.h"
#include "esp_hosted_transport_config.h"

#ifdef __cplusplus
extern "C" {
#endif

extern esp_err_t __real_esp_hosted_sdio_set_config(struct esp_hosted_sdio_config *config);

static volatile uint32_t s_hosted_clock_override_khz = 0;

bool hostedSetSdioClock(uint32_t khz) {
  if (khz == 0u) {
    s_hosted_clock_override_khz = 0u;
    return true;
  }
  if (khz < 1000u || khz > 50000u) return false;
  s_hosted_clock_override_khz = khz;
  return true;
}

uint32_t hostedGetSdioClockOverride(void) {
  return s_hosted_clock_override_khz;
}

esp_err_t __wrap_esp_hosted_sdio_set_config(struct esp_hosted_sdio_config *config) {
  if (config && s_hosted_clock_override_khz) {
    config->clock_freq_khz = s_hosted_clock_override_khz;
  }
  return __real_esp_hosted_sdio_set_config(config);
}

#ifdef __cplusplus
}
#endif
#endif  /* CONFIG_IDF_TARGET_ESP32P4 */
