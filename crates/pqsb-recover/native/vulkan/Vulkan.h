#pragma once

#include "lqsb_gpu.h"

// The app owns a handle. Rust retains the engine independently until its last search returns.
struct Vulkan;
extern "C" {
// Blocks while the driver compiles and answers the known jobs: never call it on the UI thread.
// `state` is the crash marker's path, or null to keep none. The process keeps the first one given.
Vulkan* prepareVulkan(const char* state);
// Same as prepareVulkan, writing a NUL-terminated diagnostic into `err` on failure (when err && err_len > 0).
Vulkan* prepareVulkanWithError(const char* state, char* err, size_t err_len);
const char* deviceName(Vulkan* handle);
bool registerVulkan(Vulkan* handle);
void setActive(Vulkan* handle, bool active);
void setSigning(Vulkan* handle, bool signing);
void setThermal(Vulkan* handle, uint32_t state);
void stopVulkan(Vulkan* handle);
void destroyVulkan(Vulkan* handle);
// For the harness.
uint64_t completedTries(Vulkan* handle);
void setPatience(Vulkan* handle, uint64_t ns);
}
