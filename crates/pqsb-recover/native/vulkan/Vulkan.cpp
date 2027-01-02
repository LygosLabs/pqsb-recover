// Vulkan 1.1 Quantum Vault compute backend for Linux and Windows. The Rust library owns the
// search range and validates every candidate. Only this file sees the borrowed job and table.
// See lqsb_gpu.h.
#include "Vulkan.h"

#ifndef VK_NO_PROTOTYPES
#define VK_NO_PROTOTYPES
#endif

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>
#endif

#include <vulkan/vulkan.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <system_error>
#include <thread>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;
constexpr uint32_t version = 7;
constexpr uint32_t group = 64;
constexpr uint32_t dual52Stride = 32;
constexpr uint32_t defaultCandCap = 1u << 20; // 1,048,576 candidates -> 8 MiB + 4 B VRAM
constexpr uint32_t pass2WorkGroups = 256u;
constexpr uint32_t nvidiaVendorId = 0x10DEu;
constexpr uint64_t maxDispatchTries = 134'217'728ull;
constexpr size_t maxSpecPipelines = 64;
constexpr uint32_t modes = 6; // Mode 0 is the startup probe.
constexpr uint32_t shader[] =
#include "search.inc"
;
struct Dispatch {
    uint32_t low, high, count, capacity, one;
};
static_assert(sizeof(Dispatch) == 20, "PushConstants must be 20 bytes (5 uint32_t)");

uint32_t readU32(const uint8_t* p, size_t wordIdx) {
    uint32_t v = 0;
    std::memcpy(&v, p + wordIdx * 4, sizeof(v));
    return v;
}

void writeError(char* err, size_t err_len, const char* msg) {
    if (!err || err_len == 0) return;
    if (!msg) msg = "unknown Vulkan error";
    const size_t n = std::min(std::strlen(msg), err_len - 1);
    std::memcpy(err, msg, n);
    err[n] = '\0';
}

void secureWipe(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
#if defined(_WIN32)
    SecureZeroMemory(ptr, len);
#else
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    for (size_t i = 0; i < len; ++i) p[i] = 0;
    std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
}

// Dynamic Vulkan loader with zero link-time dependency on libvulkan.so / vulkan-1.lib.
// Intentionally kept loaded for process lifetime so NVIDIA/Mesa ICD teardown cannot fault
// during dlclose / FreeLibrary.
struct VkLoader {
    PFN_vkGetInstanceProcAddr getInstanceProcAddr{};
    PFN_vkCreateInstance createInstance{};
    bool loaded = false;

    static const VkLoader& get() {
        static VkLoader loader;
        static std::once_flag once;
        std::call_once(once, [] { loader.init(); });
        return loader;
    }

private:
    void init() {
#if defined(_WIN32)
        // Load exclusively from System32 so an attacker-planted vulkan-1.dll in
        // the working/executable directory (e.g. Downloads\) can never be sideloaded.
        HMODULE lib = LoadLibraryExA("vulkan-1.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!lib) return;
        FARPROC sym = GetProcAddress(lib, "vkGetInstanceProcAddr");
        if (!sym) return;
        getInstanceProcAddr = reinterpret_cast<PFN_vkGetInstanceProcAddr>(sym);
#else
        void* lib = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
        if (!lib) lib = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
        if (!lib) return;
        void* sym = dlsym(lib, "vkGetInstanceProcAddr");
        if (!sym) return;
        getInstanceProcAddr = reinterpret_cast<PFN_vkGetInstanceProcAddr>(sym);
#endif
        createInstance = reinterpret_cast<PFN_vkCreateInstance>(
            getInstanceProcAddr(nullptr, "vkCreateInstance"));
        loaded = createInstance != nullptr;
    }
};

struct InstanceFns {
    PFN_vkDestroyInstance destroyInstance{};
    PFN_vkEnumeratePhysicalDevices enumeratePhysicalDevices{};
    PFN_vkGetPhysicalDeviceProperties getPhysicalDeviceProperties{};
    PFN_vkGetPhysicalDeviceProperties2 getPhysicalDeviceProperties2{};
    PFN_vkGetPhysicalDeviceQueueFamilyProperties getPhysicalDeviceQueueFamilyProperties{};
    PFN_vkGetPhysicalDeviceMemoryProperties getPhysicalDeviceMemoryProperties{};
    PFN_vkCreateDevice createDevice{};
    PFN_vkGetDeviceProcAddr getDeviceProcAddr{};

    bool load(PFN_vkGetInstanceProcAddr gipa, VkInstance inst) {
#define LOAD_INST(field, sym) \
    if (!(field = reinterpret_cast<PFN_##sym>(gipa(inst, #sym)))) return false
        LOAD_INST(destroyInstance, vkDestroyInstance);
        LOAD_INST(enumeratePhysicalDevices, vkEnumeratePhysicalDevices);
        LOAD_INST(getPhysicalDeviceProperties, vkGetPhysicalDeviceProperties);
        LOAD_INST(getPhysicalDeviceQueueFamilyProperties, vkGetPhysicalDeviceQueueFamilyProperties);
        LOAD_INST(getPhysicalDeviceMemoryProperties, vkGetPhysicalDeviceMemoryProperties);
        LOAD_INST(createDevice, vkCreateDevice);
        LOAD_INST(getDeviceProcAddr, vkGetDeviceProcAddr);
#undef LOAD_INST
        getPhysicalDeviceProperties2 = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(
            gipa(inst, "vkGetPhysicalDeviceProperties2"));
        return true;
    }
};

struct DeviceFns {
    PFN_vkDestroyDevice destroyDevice{};
    PFN_vkGetDeviceQueue getDeviceQueue{};
    PFN_vkCreateCommandPool createCommandPool{};
    PFN_vkDestroyCommandPool destroyCommandPool{};
    PFN_vkResetCommandPool resetCommandPool{};
    PFN_vkAllocateCommandBuffers allocateCommandBuffers{};
    PFN_vkBeginCommandBuffer beginCommandBuffer{};
    PFN_vkEndCommandBuffer endCommandBuffer{};
    PFN_vkCreateFence createFence{};
    PFN_vkDestroyFence destroyFence{};
    PFN_vkResetFences resetFences{};
    PFN_vkWaitForFences waitForFences{};
    PFN_vkQueueSubmit queueSubmit{};
    PFN_vkCreateBuffer createBuffer{};
    PFN_vkDestroyBuffer destroyBuffer{};
    PFN_vkGetBufferMemoryRequirements getBufferMemoryRequirements{};
    PFN_vkAllocateMemory allocateMemory{};
    PFN_vkFreeMemory freeMemory{};
    PFN_vkBindBufferMemory bindBufferMemory{};
    PFN_vkMapMemory mapMemory{};
    PFN_vkUnmapMemory unmapMemory{};
    PFN_vkCreateDescriptorSetLayout createDescriptorSetLayout{};
    PFN_vkDestroyDescriptorSetLayout destroyDescriptorSetLayout{};
    PFN_vkCreateDescriptorPool createDescriptorPool{};
    PFN_vkDestroyDescriptorPool destroyDescriptorPool{};
    PFN_vkAllocateDescriptorSets allocateDescriptorSets{};
    PFN_vkUpdateDescriptorSets updateDescriptorSets{};
    PFN_vkCreatePipelineLayout createPipelineLayout{};
    PFN_vkDestroyPipelineLayout destroyPipelineLayout{};
    PFN_vkCreateShaderModule createShaderModule{};
    PFN_vkDestroyShaderModule destroyShaderModule{};
    PFN_vkCreateComputePipelines createComputePipelines{};
    PFN_vkDestroyPipeline destroyPipeline{};
    PFN_vkCmdBindPipeline cmdBindPipeline{};
    PFN_vkCmdBindDescriptorSets cmdBindDescriptorSets{};
    PFN_vkCmdPushConstants cmdPushConstants{};
    PFN_vkCmdDispatch cmdDispatch{};
    PFN_vkCmdPipelineBarrier cmdPipelineBarrier{};
    PFN_vkCmdFillBuffer cmdFillBuffer{};

    bool load(PFN_vkGetDeviceProcAddr gdpa, VkDevice dev) {
#define LOAD_DEV(field, sym) \
    if (!(field = reinterpret_cast<PFN_##sym>(gdpa(dev, #sym)))) return false
        LOAD_DEV(destroyDevice, vkDestroyDevice);
        LOAD_DEV(getDeviceQueue, vkGetDeviceQueue);
        LOAD_DEV(createCommandPool, vkCreateCommandPool);
        LOAD_DEV(destroyCommandPool, vkDestroyCommandPool);
        LOAD_DEV(resetCommandPool, vkResetCommandPool);
        LOAD_DEV(allocateCommandBuffers, vkAllocateCommandBuffers);
        LOAD_DEV(beginCommandBuffer, vkBeginCommandBuffer);
        LOAD_DEV(endCommandBuffer, vkEndCommandBuffer);
        LOAD_DEV(createFence, vkCreateFence);
        LOAD_DEV(destroyFence, vkDestroyFence);
        LOAD_DEV(resetFences, vkResetFences);
        LOAD_DEV(waitForFences, vkWaitForFences);
        LOAD_DEV(queueSubmit, vkQueueSubmit);
        LOAD_DEV(createBuffer, vkCreateBuffer);
        LOAD_DEV(destroyBuffer, vkDestroyBuffer);
        LOAD_DEV(getBufferMemoryRequirements, vkGetBufferMemoryRequirements);
        LOAD_DEV(allocateMemory, vkAllocateMemory);
        LOAD_DEV(freeMemory, vkFreeMemory);
        LOAD_DEV(bindBufferMemory, vkBindBufferMemory);
        LOAD_DEV(mapMemory, vkMapMemory);
        LOAD_DEV(unmapMemory, vkUnmapMemory);
        LOAD_DEV(createDescriptorSetLayout, vkCreateDescriptorSetLayout);
        LOAD_DEV(destroyDescriptorSetLayout, vkDestroyDescriptorSetLayout);
        LOAD_DEV(createDescriptorPool, vkCreateDescriptorPool);
        LOAD_DEV(destroyDescriptorPool, vkDestroyDescriptorPool);
        LOAD_DEV(allocateDescriptorSets, vkAllocateDescriptorSets);
        LOAD_DEV(updateDescriptorSets, vkUpdateDescriptorSets);
        LOAD_DEV(createPipelineLayout, vkCreatePipelineLayout);
        LOAD_DEV(destroyPipelineLayout, vkDestroyPipelineLayout);
        LOAD_DEV(createShaderModule, vkCreateShaderModule);
        LOAD_DEV(destroyShaderModule, vkDestroyShaderModule);
        LOAD_DEV(createComputePipelines, vkCreateComputePipelines);
        LOAD_DEV(destroyPipeline, vkDestroyPipeline);
        LOAD_DEV(cmdBindPipeline, vkCmdBindPipeline);
        LOAD_DEV(cmdBindDescriptorSets, vkCmdBindDescriptorSets);
        LOAD_DEV(cmdPushConstants, vkCmdPushConstants);
        LOAD_DEV(cmdDispatch, vkCmdDispatch);
        LOAD_DEV(cmdPipelineBarrier, vkCmdPipelineBarrier);
        LOAD_DEV(cmdFillBuffer, vkCmdFillBuffer);
#undef LOAD_DEV
        return true;
    }
};

// One allocation split into three storage ranges. Coherent memory plus the submission
// and fence dependencies avoids copying the job to a second, device-only allocation.
struct Buffers {
    VkDevice device;
    const DeviceFns& fn;
    VkBuffer buffer{};
    VkDeviceMemory memory{};
    uint8_t* mapped{};
    VkDescriptorBufferInfo ranges[3]{};
    size_t size{};

    Buffers(VkDevice owner, const DeviceFns& fns) : device(owner), fn(fns) {}
    Buffers(const Buffers&) = delete;
    Buffers& operator=(const Buffers&) = delete;

    ~Buffers() {
        if (mapped) {
            secureWipe(mapped, size);
            fn.unmapMemory(device, memory);
        }
        if (buffer) fn.destroyBuffer(device, buffer, nullptr);
        if (memory) fn.freeMemory(device, memory, nullptr);
    }

    bool create(const InstanceFns& inst, VkPhysicalDevice gpu, VkDescriptorSet set,
                size_t job, size_t table, size_t hits) {
        VkPhysicalDeviceProperties props{};
        inst.getPhysicalDeviceProperties(gpu, &props);
        const VkDeviceSize rawAlign = std::max<VkDeviceSize>(4, props.limits.minStorageBufferOffsetAlignment);
        if (rawAlign > std::numeric_limits<size_t>::max()) return false;
        const size_t alignment = static_cast<size_t>(rawAlign);
        const size_t lengths[] = {job, table, hits};
        for (size_t i = 0; i < 3; ++i) {
            // The shader reads uints, including the final (possibly partial) word of the job.
            if (lengths[i] > std::numeric_limits<size_t>::max() - 3) return false;
            const size_t len = (lengths[i] + 3) & ~size_t(3);
            if (!len || len > props.limits.maxStorageBufferRange) return false;
            if (alignment - 1 > std::numeric_limits<size_t>::max() - size) return false;
            size = (size + alignment - 1) & ~(alignment - 1);
            if (len > std::numeric_limits<size_t>::max() - size) return false;
            ranges[i] = {VK_NULL_HANDLE, static_cast<VkDeviceSize>(size), static_cast<VkDeviceSize>(len)};
            size += len;
        }
        VkBufferCreateInfo info{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
        info.size = static_cast<VkDeviceSize>(size);
        info.usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT;
        if (fn.createBuffer(device, &info, nullptr, &buffer) != VK_SUCCESS) return false;

        VkMemoryRequirements req{};
        fn.getBufferMemoryRequirements(device, buffer, &req);
        VkPhysicalDeviceMemoryProperties memoryTypes{};
        inst.getPhysicalDeviceMemoryProperties(gpu, &memoryTypes);
        constexpr VkMemoryPropertyFlags preferredFlags[] = {
            VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
        };
        const uint32_t memTypeCount = std::min<uint32_t>(memoryTypes.memoryTypeCount, VK_MAX_MEMORY_TYPES);
        for (VkMemoryPropertyFlags want : preferredFlags) {
            for (uint32_t i = 0; i < memTypeCount; ++i) {
                if (!(req.memoryTypeBits & (1u << i)) ||
                    (memoryTypes.memoryTypes[i].propertyFlags & want) != want)
                    continue;
                VkMemoryAllocateInfo alloc{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
                alloc.allocationSize = req.size;
                alloc.memoryTypeIndex = i;
                if (fn.allocateMemory(device, &alloc, nullptr, &memory) == VK_SUCCESS) break;
            }
            if (memory) break;
        }
        if (!memory || fn.bindBufferMemory(device, buffer, memory, 0) != VK_SUCCESS) return false;
        void* data = nullptr;
        if (fn.mapMemory(device, memory, 0, static_cast<VkDeviceSize>(size), 0, &data) != VK_SUCCESS) return false;
        mapped = static_cast<uint8_t*>(data);
        VkWriteDescriptorSet writes[3]{};
        for (uint32_t i = 0; i < 3; ++i) {
            ranges[i].buffer = buffer;
            auto& write = writes[i];
            write.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
            write.dstSet = set;
            write.dstBinding = i;
            write.descriptorCount = 1;
            write.descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            write.pBufferInfo = &ranges[i];
        }
        fn.updateDescriptorSets(device, 3, writes, 0, nullptr);
        return true;
    }

    uint8_t* at(int i) const { return mapped + static_cast<size_t>(ranges[i].offset); }
};

// Optional crash marker file on Unix (no-op on Windows and when desktop CLI passes state = nullptr).
class Marker {
#if !defined(_WIN32)
    int fd = -1;
    std::mutex lock;
    unsigned depth = 0;
    bool blocked = false;

    void write(int32_t value) {
        if (fd >= 0) {
            const auto n = pwrite(fd, &value, sizeof(value), 0);
            (void)n;
        }
    }
#endif

public:
    void open(const char* path) {
#if !defined(_WIN32)
        std::lock_guard<std::mutex> held(lock);
        if (path && fd < 0) fd = ::open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
#else
        (void)path;
#endif
    }
    void enter() {
#if !defined(_WIN32)
        std::lock_guard<std::mutex> held(lock);
        if (!depth++ && !blocked) write(static_cast<int32_t>(getpid()));
#endif
    }
    void leave() {
#if !defined(_WIN32)
        std::lock_guard<std::mutex> held(lock);
        if (!--depth && !blocked) write(0);
#endif
    }
    void block() {
#if !defined(_WIN32)
        std::lock_guard<std::mutex> held(lock);
        blocked = true;
        write(-1);
#endif
    }
};
Marker marker;

struct Working {
    Working() { marker.enter(); }
    ~Working() { marker.leave(); }
};

int devicePriority(VkPhysicalDeviceType type) {
    switch (type) {
        case VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU:
            return 0;
        case VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU:
            return 1;
        default:
            return 2;
    }
}

struct Engine : std::enable_shared_from_this<Engine> {
    struct PipelineKey {
        uint32_t mode;
        uint32_t spec;
        uint32_t o0;
        uint32_t o1;
        uint32_t topo;
        uint32_t dual52;
        uint32_t localX;
        uint32_t stride;
        uint32_t shmMode;
        uint32_t imadDualIssue;
        uint32_t passMode;
        uint32_t rollPass;
        uint32_t mobileL1I;
        uint32_t subgroupBallot;

        bool operator==(const PipelineKey& o) const {
            return mode == o.mode && spec == o.spec && o0 == o.o0 && o1 == o.o1 &&
                   topo == o.topo && dual52 == o.dual52 && localX == o.localX &&
                   stride == o.stride && shmMode == o.shmMode &&
                   imadDualIssue == o.imadDualIssue && passMode == o.passMode &&
                   rollPass == o.rollPass && mobileL1I == o.mobileL1I &&
                   subgroupBallot == o.subgroupBallot;
        }
    };
    struct CachedPipeline {
        PipelineKey key;
        VkPipeline pipeline;
    };
    struct Dual52Shape {
        uint32_t o0;
        uint32_t o1;
        uint32_t topo;
        bool narrowWindow;
    };

    InstanceFns inst{};
    DeviceFns dev{};
    VkInstance instance{};
    VkPhysicalDevice gpu{};
    VkDevice device{};
    VkQueue queue{};
    VkDescriptorSetLayout layout{};
    VkDescriptorPool descriptors{};
    VkDescriptorSet set{};
    VkPipelineLayout pipelineLayout{};
    VkShaderModule module{};
    VkPipeline pipelines[modes]{};
    std::vector<CachedPipeline> specPipelines;
    VkCommandPool commands{};
    VkCommandBuffer cmd{};
    VkFence fence{};
    VkBuffer candBuffer{};
    VkDeviceMemory candMemory{};
    VkDeviceSize candSize{0};
    uint32_t candCap{0};
    bool candDirty{false};
    bool isNvidia{false};
    bool hasSubgroupBallot{false};
    uint32_t maxWorkGroupCountX{65535u};
    uint32_t dual52LocalX{64u};
    uint32_t dual52PassLocalX{64u};
    uint32_t maxSharedMemory{0u};
    uint32_t maxStorageBufferRange{0u};
    char name[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE]{};

    // A pause increments the generation so even a rapid resume stops the old scan.
    std::atomic_uint generation{0};
    std::atomic_bool active{false}, signing{false}, lost{false};
    std::atomic_uint thermal{0};
    std::atomic_uint64_t completed{0};
    std::mutex busy;
    // A dispatch is budgeted at 50 ms at most. One this late is a hung driver.
    std::atomic_uint64_t patience{5'000'000'000};
    // Index `modes` tracks the Mode 5 Dual-52 compaction rate separately from generic Mode 5.
    double perMs[modes + 1]{};

    ~Engine() {
        if (device) {
            if (dev.destroyFence && fence) dev.destroyFence(device, fence, nullptr);
            if (dev.destroyCommandPool && commands) dev.destroyCommandPool(device, commands, nullptr);
            if (dev.destroyPipeline) {
                for (auto& entry : specPipelines) {
                    if (entry.pipeline) dev.destroyPipeline(device, entry.pipeline, nullptr);
                }
                for (auto pipeline : pipelines) {
                    if (pipeline) dev.destroyPipeline(device, pipeline, nullptr);
                }
            }
            if (dev.destroyShaderModule && module) dev.destroyShaderModule(device, module, nullptr);
            if (dev.destroyPipelineLayout && pipelineLayout) dev.destroyPipelineLayout(device, pipelineLayout, nullptr);
            if (dev.destroyDescriptorPool && descriptors) dev.destroyDescriptorPool(device, descriptors, nullptr);
            if (dev.destroyDescriptorSetLayout && layout) dev.destroyDescriptorSetLayout(device, layout, nullptr);
            if (dev.destroyBuffer && candBuffer) dev.destroyBuffer(device, candBuffer, nullptr);
            if (dev.freeMemory && candMemory) dev.freeMemory(device, candMemory, nullptr);
            if (dev.destroyDevice) dev.destroyDevice(device, nullptr);
        }
        if (instance && inst.destroyInstance) inst.destroyInstance(instance, nullptr);
    }

    bool select(char* err, size_t err_len) {
        const auto& loader = VkLoader::get();
        if (!loader.loaded) {
#if defined(_WIN32)
            writeError(err, err_len, "Vulkan driver not found (vulkan-1.dll)");
#else
            writeError(err, err_len, "Vulkan driver not found (libvulkan.so.1)");
#endif
            return false;
        }

        VkApplicationInfo app{VK_STRUCTURE_TYPE_APPLICATION_INFO};
        app.apiVersion = VK_API_VERSION_1_1;
        VkInstanceCreateInfo info{VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};
        info.pApplicationInfo = &app;
        if (loader.createInstance(&info, nullptr, &instance) != VK_SUCCESS) {
            writeError(err, err_len, "failed to create Vulkan 1.1 instance");
            return false;
        }
        if (!inst.load(loader.getInstanceProcAddr, instance)) {
            if (!inst.destroyInstance) {
                inst.destroyInstance = reinterpret_cast<PFN_vkDestroyInstance>(
                    loader.getInstanceProcAddr(instance, "vkDestroyInstance"));
            }
            writeError(err, err_len, "Vulkan instance missing required 1.1 entry points");
            return false;
        }

        uint32_t count = 0;
        if (inst.enumeratePhysicalDevices(instance, &count, nullptr) != VK_SUCCESS || !count) {
            writeError(err, err_len, "no hardware Vulkan 1.1+ compute GPU found");
            return false;
        }
        std::vector<VkPhysicalDevice> devices(count);
        if (inst.enumeratePhysicalDevices(instance, &count, devices.data()) != VK_SUCCESS) {
            writeError(err, err_len, "failed to enumerate Vulkan physical devices");
            return false;
        }

        struct Candidate {
            VkPhysicalDevice phys;
            VkPhysicalDeviceProperties props;
            std::vector<uint32_t> computeFamilies;
            int priority;
        };
        std::vector<Candidate> candidates;
        candidates.reserve(count);

        for (uint32_t i = 0; i < count; ++i) {
            VkPhysicalDeviceProperties props{};
            inst.getPhysicalDeviceProperties(devices[i], &props);
            // A software Vulkan driver (llvmpipe / SwiftShader) would take cores from the native CPU search.
            if (props.apiVersion < VK_API_VERSION_1_1 || props.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU)
                continue;

            uint32_t families = 0;
            inst.getPhysicalDeviceQueueFamilyProperties(devices[i], &families, nullptr);
            if (!families) continue;
            std::vector<VkQueueFamilyProperties> queues(families);
            inst.getPhysicalDeviceQueueFamilyProperties(devices[i], &families, queues.data());

            std::vector<uint32_t> computeFamilies;
            for (uint32_t j = 0; j < families; ++j) {
                if (queues[j].queueFlags & VK_QUEUE_COMPUTE_BIT) {
                    computeFamilies.push_back(j);
                }
            }
            if (computeFamilies.empty()) continue;

            candidates.push_back(Candidate{
                devices[i],
                props,
                std::move(computeFamilies),
                devicePriority(props.deviceType),
            });
        }

        if (candidates.empty()) {
            writeError(err, err_len, "no hardware Vulkan 1.1+ compute GPU found");
            return false;
        }

        // Prefer discrete GPUs (NVIDIA / AMD) over integrated GPUs, preserving driver order within tiers.
        std::stable_sort(candidates.begin(), candidates.end(),
                         [](const Candidate& a, const Candidate& b) { return a.priority < b.priority; });

        for (const auto& cand : candidates) {
            for (uint32_t family : cand.computeFamilies) {
                float priority = 0.5f;
                VkDeviceQueueCreateInfo q{VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO};
                q.queueFamilyIndex = family;
                q.queueCount = 1;
                q.pQueuePriorities = &priority;
                VkDeviceCreateInfo devInfo{VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO};
                devInfo.queueCreateInfoCount = 1;
                devInfo.pQueueCreateInfos = &q;

                VkDevice candidateDevice = VK_NULL_HANDLE;
                if (inst.createDevice(cand.phys, &devInfo, nullptr, &candidateDevice) != VK_SUCCESS)
                    continue;

                DeviceFns candidateFns{};
                if (!candidateFns.load(inst.getDeviceProcAddr, candidateDevice)) {
                    auto destroyFn = reinterpret_cast<PFN_vkDestroyDevice>(
                        inst.getDeviceProcAddr(candidateDevice, "vkDestroyDevice"));
                    if (!destroyFn) {
                        destroyFn = reinterpret_cast<PFN_vkDestroyDevice>(
                            loader.getInstanceProcAddr(instance, "vkDestroyDevice"));
                    }
                    if (destroyFn) destroyFn(candidateDevice, nullptr);
                    continue;
                }

                VkCommandPool candidatePool = VK_NULL_HANDLE;
                VkCommandPoolCreateInfo pool{VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO};
                pool.queueFamilyIndex = family;
                if (candidateFns.createCommandPool(candidateDevice, &pool, nullptr, &candidatePool) != VK_SUCCESS) {
                    candidateFns.destroyDevice(candidateDevice, nullptr);
                    continue;
                }

                gpu = cand.phys;
                device = candidateDevice;
                dev = candidateFns;
                commands = candidatePool;
                dev.getDeviceQueue(device, family, 0, &queue);
                std::memcpy(name, cand.props.deviceName, sizeof(name));
                name[sizeof(name) - 1] = '\0';
                isNvidia = (cand.props.vendorID == nvidiaVendorId);
                hasSubgroupBallot = false;
                if (inst.getPhysicalDeviceProperties2) {
                    VkPhysicalDeviceSubgroupProperties subgroupProps{
                        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES};
                    VkPhysicalDeviceProperties2 props2{
                        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2};
                    props2.pNext = &subgroupProps;
                    inst.getPhysicalDeviceProperties2(cand.phys, &props2);
                    constexpr VkSubgroupFeatureFlags wantSubgroupOps =
                        VK_SUBGROUP_FEATURE_BASIC_BIT | VK_SUBGROUP_FEATURE_BALLOT_BIT;
                    hasSubgroupBallot =
                        (subgroupProps.supportedStages & VK_SHADER_STAGE_COMPUTE_BIT) != 0 &&
                        (subgroupProps.supportedOperations & wantSubgroupOps) == wantSubgroupOps;
                }
                maxWorkGroupCountX = std::max<uint32_t>(1u, cand.props.limits.maxComputeWorkGroupCount[0]);
                const uint32_t maxLocalX = std::min(
                    cand.props.limits.maxComputeWorkGroupInvocations,
                    cand.props.limits.maxComputeWorkGroupSize[0]);
                dual52LocalX = (maxLocalX >= 128u) ? 128u : 64u;
                dual52PassLocalX = (maxLocalX >= 256u) ? 256u : ((maxLocalX >= 128u) ? 128u : 64u);
                maxSharedMemory = cand.props.limits.maxComputeSharedMemorySize;
                maxStorageBufferRange = cand.props.limits.maxStorageBufferRange;
                return true;
            }
        }

        writeError(err, err_len, "failed to initialize Vulkan compute device");
        return false;
    }

    bool createCandBuffer() {
        // Allocate persistent DEVICE_LOCAL CandBuf SSBO once (default 1,048,576 entries = 8 MiB + 4 B)
        // for 2-pass Dual-52 execution. Step down on VRAM pressure; bind a 16 B dummy SSBO (candCap = 0)
        // if needed so 1-pass modes remain validation-clean on every Vulkan 1.1 device.
        constexpr uint32_t candidateCaps[] = {defaultCandCap, 1u << 18, 1u << 16, 0u};
        const uint64_t maxRange = static_cast<uint64_t>(maxStorageBufferRange);
        if (maxRange < 16ull) return false;

        VkPhysicalDeviceMemoryProperties memoryTypes{};
        inst.getPhysicalDeviceMemoryProperties(gpu, &memoryTypes);
        const uint32_t memTypeCount = std::min<uint32_t>(memoryTypes.memoryTypeCount, VK_MAX_MEMORY_TYPES);

        for (uint32_t cap : candidateCaps) {
            const uint64_t bytesU64 = (cap == 0u) ? 16ull : (4ull + static_cast<uint64_t>(cap) * 8ull);
            if (bytesU64 > maxRange) continue;

            VkBuffer buf = VK_NULL_HANDLE;
            VkBufferCreateInfo info{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
            info.size = static_cast<VkDeviceSize>(bytesU64);
            info.usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT;
            if (dev.createBuffer(device, &info, nullptr, &buf) != VK_SUCCESS) continue;

            VkMemoryRequirements req{};
            dev.getBufferMemoryRequirements(device, buf, &req);

            VkDeviceMemory mem = VK_NULL_HANDLE;
            constexpr VkMemoryPropertyFlags preferredFlags[] = {
                VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,
                0,
            };
            for (VkMemoryPropertyFlags want : preferredFlags) {
                for (uint32_t i = 0; i < memTypeCount; ++i) {
                    if (!(req.memoryTypeBits & (1u << i)) ||
                        (memoryTypes.memoryTypes[i].propertyFlags & want) != want)
                        continue;
                    VkMemoryAllocateInfo alloc{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
                    alloc.allocationSize = req.size;
                    alloc.memoryTypeIndex = i;
                    if (dev.allocateMemory(device, &alloc, nullptr, &mem) == VK_SUCCESS) break;
                }
                if (mem) break;
            }

            if (!mem || dev.bindBufferMemory(device, buf, mem, 0) != VK_SUCCESS) {
                if (buf) dev.destroyBuffer(device, buf, nullptr);
                if (mem) dev.freeMemory(device, mem, nullptr);
                continue;
            }

            candBuffer = buf;
            candMemory = mem;
            candSize = static_cast<VkDeviceSize>(bytesU64);
            candCap = cap;

            VkDescriptorBufferInfo candInfo{candBuffer, 0, candSize};
            VkWriteDescriptorSet write{VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET};
            write.dstSet = set;
            write.dstBinding = 3;
            write.descriptorCount = 1;
            write.descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            write.pBufferInfo = &candInfo;
            dev.updateDescriptorSets(device, 1, &write, 0, nullptr);
            return true;
        }
        return false;
    }

    bool setup() {
        VkCommandBufferAllocateInfo alloc{VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO};
        alloc.commandPool = commands;
        alloc.commandBufferCount = 1;
        VkFenceCreateInfo sync{VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
        if (dev.allocateCommandBuffers(device, &alloc, &cmd) != VK_SUCCESS ||
            dev.createFence(device, &sync, nullptr, &fence) != VK_SUCCESS) return false;

        VkDescriptorSetLayoutBinding bindings[4]{};
        for (uint32_t i = 0; i < 4; ++i)
            bindings[i] = {i, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, nullptr};
        VkDescriptorSetLayoutCreateInfo desc{VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO};
        desc.bindingCount = 4;
        desc.pBindings = bindings;
        VkDescriptorPoolSize size{VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 4};
        VkDescriptorPoolCreateInfo pool{VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO};
        pool.maxSets = pool.poolSizeCount = 1;
        pool.pPoolSizes = &size;
        if (dev.createDescriptorSetLayout(device, &desc, nullptr, &layout) != VK_SUCCESS ||
            dev.createDescriptorPool(device, &pool, nullptr, &descriptors) != VK_SUCCESS) return false;
        VkDescriptorSetAllocateInfo sets{VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO};
        sets.descriptorPool = descriptors;
        sets.descriptorSetCount = 1;
        sets.pSetLayouts = &layout;
        if (dev.allocateDescriptorSets(device, &sets, &set) != VK_SUCCESS) return false;
        if (!createCandBuffer()) return false;

        VkPushConstantRange constants{VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(Dispatch)};
        VkPipelineLayoutCreateInfo config{VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO};
        config.setLayoutCount = config.pushConstantRangeCount = 1;
        config.pSetLayouts = &layout;
        config.pPushConstantRanges = &constants;
        if (dev.createPipelineLayout(device, &config, nullptr, &pipelineLayout) != VK_SUCCESS) return false;
        VkShaderModuleCreateInfo code{VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO};
        code.codeSize = sizeof(shader);
        code.pCode = shader;
        return dev.createShaderModule(device, &code, nullptr, &module) == VK_SUCCESS;
    }

    // The modes interpret the job and table differently. Specialize each one so the driver
    // can discard the other modes' loads, branches and SHA rounds. All of them are built
    // before registration: a compiler that stalls or crashes must not do it while signing.
    bool build(uint32_t mode) {
        struct BaseSpecData {
            uint32_t mode;
            uint32_t subgroupBallot;
        };
        const BaseSpecData data{mode, hasSubgroupBallot ? 1u : 0u};
        const VkSpecializationMapEntry entries[] = {
            {0u,  static_cast<uint32_t>(offsetof(BaseSpecData, mode)),           sizeof(uint32_t)},
            {21u, static_cast<uint32_t>(offsetof(BaseSpecData, subgroupBallot)), sizeof(uint32_t)},
        };
        const VkSpecializationInfo specialization{
            static_cast<uint32_t>(sizeof(entries) / sizeof(entries[0])),
            entries,
            sizeof(data),
            &data,
        };
        VkComputePipelineCreateInfo compute{VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO};
        compute.layout = pipelineLayout;
        compute.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        compute.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
        compute.stage.pName = "main";
        compute.stage.module = module;
        compute.stage.pSpecializationInfo = &specialization;
        return dev.createComputePipelines(device, VK_NULL_HANDLE, 1, &compute, nullptr, &pipelines[mode]) == VK_SUCCESS;
    }

    bool buildSpecialized(const PipelineKey& key, VkPipeline& outPipeline) {
        struct SpecData {
            uint32_t mode;
            uint32_t spec;
            uint32_t o0;
            uint32_t topo;
            uint32_t o1;
            uint32_t localX;
            uint32_t dual52;
            uint32_t stride;
            uint32_t shmMode;
            uint32_t imadDualIssue;
            uint32_t passMode;
            uint32_t rollPass;
            uint32_t mobileL1I;
            uint32_t subgroupBallot;
        };
        const SpecData data{
            key.mode, key.spec, key.o0, key.topo, key.o1,
            key.localX, key.dual52, key.stride, key.shmMode,
            key.imadDualIssue, key.passMode, key.rollPass,
            key.mobileL1I, key.subgroupBallot,
        };
        const VkSpecializationMapEntry entries[] = {
            {0u,  static_cast<uint32_t>(offsetof(SpecData, mode)),           sizeof(uint32_t)},
            {1u,  static_cast<uint32_t>(offsetof(SpecData, spec)),           sizeof(uint32_t)},
            {2u,  static_cast<uint32_t>(offsetof(SpecData, o0)),             sizeof(uint32_t)},
            {3u,  static_cast<uint32_t>(offsetof(SpecData, topo)),           sizeof(uint32_t)},
            {12u, static_cast<uint32_t>(offsetof(SpecData, o1)),             sizeof(uint32_t)},
            {13u, static_cast<uint32_t>(offsetof(SpecData, localX)),         sizeof(uint32_t)},
            {14u, static_cast<uint32_t>(offsetof(SpecData, dual52)),         sizeof(uint32_t)},
            {15u, static_cast<uint32_t>(offsetof(SpecData, stride)),         sizeof(uint32_t)},
            {16u, static_cast<uint32_t>(offsetof(SpecData, shmMode)),        sizeof(uint32_t)},
            {17u, static_cast<uint32_t>(offsetof(SpecData, imadDualIssue)),  sizeof(uint32_t)},
            {18u, static_cast<uint32_t>(offsetof(SpecData, passMode)),       sizeof(uint32_t)},
            {19u, static_cast<uint32_t>(offsetof(SpecData, rollPass)),       sizeof(uint32_t)},
            {20u, static_cast<uint32_t>(offsetof(SpecData, mobileL1I)),      sizeof(uint32_t)},
            {21u, static_cast<uint32_t>(offsetof(SpecData, subgroupBallot)), sizeof(uint32_t)},
        };
        const VkSpecializationInfo specialization{
            static_cast<uint32_t>(sizeof(entries) / sizeof(entries[0])),
            entries,
            sizeof(data),
            &data,
        };
        VkComputePipelineCreateInfo compute{VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO};
        compute.layout = pipelineLayout;
        compute.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        compute.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
        compute.stage.pName = "main";
        compute.stage.module = module;
        compute.stage.pSpecializationInfo = &specialization;
        return dev.createComputePipelines(device, VK_NULL_HANDLE, 1, &compute, nullptr, &outPipeline) == VK_SUCCESS;
    }

    // Must be called under `busy` lock with zero dispatches in flight.
    VkPipeline getSpecializedPipeline(const PipelineKey& key) {
        for (size_t i = 0; i < specPipelines.size(); ++i) {
            if (specPipelines[i].key == key) {
                if (i + 1 < specPipelines.size()) {
                    const CachedPipeline hit = specPipelines[i];
                    specPipelines.erase(specPipelines.begin() + static_cast<std::ptrdiff_t>(i));
                    specPipelines.push_back(hit);
                }
                return specPipelines.back().pipeline;
            }
        }
        VkPipeline compiled = VK_NULL_HANDLE;
        if (!buildSpecialized(key, compiled)) return VK_NULL_HANDLE;
        if (specPipelines.size() >= maxSpecPipelines) {
            if (specPipelines.front().pipeline) {
                dev.destroyPipeline(device, specPipelines.front().pipeline, nullptr);
            }
            specPipelines.erase(specPipelines.begin());
        }
        specPipelines.push_back(CachedPipeline{key, compiled});
        return compiled;
    }

    bool detectDual52(const LqsbScanRequest& r, Dual52Shape& outShape) const {
        constexpr size_t DESC_AT = 48;
        constexpr size_t DESC_LEN = 16;
        if (r.mode != 5u || maxSharedMemory < 2048u) return false;
        const size_t tableWords = r.table_len / 4;
        const size_t jobWords = r.job_len / 4;
        if (tableWords < DESC_AT || jobWords == 0) return false;
        const uint32_t topo = readU32(r.table, 13);
        const uint32_t h = readU32(r.table, 17);
        const uint32_t orderOff = readU32(r.table, 18);
        if (topo > 1u || h == 0u || (orderOff & 3u) != 0u) return false;
        const size_t orderW = static_cast<size_t>(orderOff >> 2);
        if (orderW >= jobWords) return false;
        const uint32_t o0 = readU32(r.job, orderW);
        if (o0 >= h) return false;
        uint32_t o1 = 0xffffffffu;
        if (h >= 2u && orderW + 1 < jobWords) {
            const uint32_t candO1 = readU32(r.job, orderW + 1);
            if (candO1 < h) o1 = candO1;
        }
        const uint64_t maxDescs = static_cast<uint64_t>((tableWords - DESC_AT) / DESC_LEN);
        const uint64_t d1Idx = 1ULL + static_cast<uint64_t>(o0);
        const uint64_t z0Desc = (topo == 1u) ? (1ULL + static_cast<uint64_t>(h))
                                             : (2ULL + static_cast<uint64_t>(o0));
        if (d1Idx >= maxDescs || z0Desc >= maxDescs) return false;
        const size_t d1 = DESC_AT + DESC_LEN * static_cast<size_t>(d1Idx);
        const size_t d2 = DESC_AT + DESC_LEN * static_cast<size_t>(z0Desc);
        auto isDual52Desc = [&](size_t d) -> bool {
            const uint32_t midW = readU32(r.table, d + 0);
            const uint32_t nb = readU32(r.table, d + 1);
            const uint32_t q = readU32(r.table, d + 2);
            const uint32_t rem = readU32(r.table, d + 3);
            const uint32_t spill = readU32(r.table, d + 4);
            const uint32_t wordsW = readU32(r.table, d + 5);
            return nb == 1u && q == 11u && rem == 0u && spill == 0u &&
                   static_cast<uint64_t>(midW) + 8ULL <= static_cast<uint64_t>(tableWords) &&
                   static_cast<uint64_t>(wordsW) + 16ULL <= static_cast<uint64_t>(tableWords);
        };
        if (!isDual52Desc(d1) || !isDual52Desc(d2)) return false;
        const uint32_t winOffBytes = readU32(r.table, 8);
        bool narrowWindow = false;
        if ((winOffBytes & 3u) == 0u) {
            const size_t boundHiIdx =
                static_cast<size_t>(winOffBytes >> 2) + 16u * static_cast<size_t>(o0) + 7u;
            if (boundHiIdx < jobWords) {
                narrowWindow = (readU32(r.job, boundHiIdx) <= 0x0001ffffu);
            }
        }
        outShape = Dual52Shape{o0, o1, topo, narrowWindow};
        return true;
    }

    // Only a worker ever waits for GPU work. At most one dispatch is in flight. The driver
    // owns the buffers until its fence signals, so an unfinished dispatch takes them along.
    bool dispatch(std::unique_ptr<Buffers>& buffers, VkPipeline pipeline, const Dispatch& args,
                  uint32_t triesPerGroup) {
        const uint64_t groupsU64 =
            (static_cast<uint64_t>(args.count) + static_cast<uint64_t>(triesPerGroup) - 1ull) /
            static_cast<uint64_t>(triesPerGroup);
        if (groupsU64 == 0ull || groupsU64 > static_cast<uint64_t>(maxWorkGroupCountX)) return false;
        const uint32_t groups = static_cast<uint32_t>(groupsU64);

        VkCommandBufferBeginInfo begin{VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
        begin.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        if (dev.resetCommandPool(device, commands, 0) != VK_SUCCESS ||
            dev.resetFences(device, 1, &fence) != VK_SUCCESS ||
            dev.beginCommandBuffer(cmd, &begin) != VK_SUCCESS) return false;
        dev.cmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline);
        dev.cmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipelineLayout, 0, 1, &set, 0, nullptr);
        dev.cmdPushConstants(cmd, pipelineLayout, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(args), &args);
        dev.cmdDispatch(cmd, groups, 1, 1);
        VkMemoryBarrier read{VK_STRUCTURE_TYPE_MEMORY_BARRIER};
        read.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
        read.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        dev.cmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
                               0, 1, &read, 0, nullptr, 0, nullptr);
        if (dev.endCommandBuffer(cmd) != VK_SUCCESS) return false;
        VkSubmitInfo submit{VK_STRUCTURE_TYPE_SUBMIT_INFO};
        submit.commandBufferCount = 1;
        submit.pCommandBuffers = &cmd;
        if (dev.queueSubmit(queue, 1, &submit, fence) != VK_SUCCESS) return false;
        const auto waited = dev.waitForFences(device, 1, &fence, VK_TRUE, patience.load());
        if (waited == VK_SUCCESS) return true;
        if (waited == VK_TIMEOUT) marker.block();
        abandon(buffers.release());
        return false;
    }

    // Single-command-buffer 2-pass Dual-52 dispatch:
    //   fill(HitsBuf.count, CandBuf.candCount) -> Pass 1 (Stage-1+2 -> CandBuf) ->
    //   barrier -> Pass 2 (Gate-1+cold verify -> HitsBuf) -> barrier -> host read.
    bool dispatchTwoPass(std::unique_ptr<Buffers>& buffers, VkPipeline pass1Pipeline, VkPipeline pass2Pipeline,
                         const Dispatch& pass1Args, const Dispatch& pass2Args, uint32_t triesPerGroup) {
        const uint64_t groupsU64 =
            (static_cast<uint64_t>(pass1Args.count) + static_cast<uint64_t>(triesPerGroup) - 1ull) /
            static_cast<uint64_t>(triesPerGroup);
        if (groupsU64 == 0ull || groupsU64 > static_cast<uint64_t>(maxWorkGroupCountX)) return false;
        const uint32_t pass1Groups = static_cast<uint32_t>(groupsU64);
        const uint32_t pass2Groups = std::min<uint32_t>(pass2WorkGroups, maxWorkGroupCountX);

        VkCommandBufferBeginInfo begin{VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
        begin.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        if (dev.resetCommandPool(device, commands, 0) != VK_SUCCESS ||
            dev.resetFences(device, 1, &fence) != VK_SUCCESS ||
            dev.beginCommandBuffer(cmd, &begin) != VK_SUCCESS) return false;

        dev.cmdFillBuffer(cmd, buffers->buffer, buffers->ranges[2].offset, 4, 0u);
        dev.cmdFillBuffer(cmd, candBuffer, 0, 4, 0u);

        VkMemoryBarrier fillToCompute{VK_STRUCTURE_TYPE_MEMORY_BARRIER};
        fillToCompute.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
        fillToCompute.dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT;
        dev.cmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                               0, 1, &fillToCompute, 0, nullptr, 0, nullptr);

        dev.cmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pass1Pipeline);
        dev.cmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipelineLayout, 0, 1, &set, 0, nullptr);
        dev.cmdPushConstants(cmd, pipelineLayout, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(pass1Args), &pass1Args);
        dev.cmdDispatch(cmd, pass1Groups, 1, 1);

        VkMemoryBarrier pass1ToPass2{VK_STRUCTURE_TYPE_MEMORY_BARRIER};
        pass1ToPass2.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
        pass1ToPass2.dstAccessMask = VK_ACCESS_SHADER_READ_BIT;
        dev.cmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                               0, 1, &pass1ToPass2, 0, nullptr, 0, nullptr);

        dev.cmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pass2Pipeline);
        dev.cmdPushConstants(cmd, pipelineLayout, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(pass2Args), &pass2Args);
        dev.cmdDispatch(cmd, pass2Groups, 1, 1);

        VkMemoryBarrier computeToHost{VK_STRUCTURE_TYPE_MEMORY_BARRIER};
        computeToHost.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT | VK_ACCESS_SHADER_WRITE_BIT;
        computeToHost.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        dev.cmdPipelineBarrier(cmd,
                               VK_PIPELINE_STAGE_TRANSFER_BIT | VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                               VK_PIPELINE_STAGE_HOST_BIT,
                               0, 1, &computeToHost, 0, nullptr, 0, nullptr);

        if (dev.endCommandBuffer(cmd) != VK_SUCCESS) return false;
        VkSubmitInfo submit{VK_STRUCTURE_TYPE_SUBMIT_INFO};
        submit.commandBufferCount = 1;
        submit.pCommandBuffers = &cmd;
        if (dev.queueSubmit(queue, 1, &submit, fence) != VK_SUCCESS) return false;
        candDirty = true;
        const auto waited = dev.waitForFences(device, 1, &fence, VK_TRUE, patience.load());
        if (waited == VK_SUCCESS) return true;
        if (waited == VK_TIMEOUT) marker.block();
        abandon(buffers.release());
        return false;
    }

    // Securely zero CandBuf in VRAM after a 2-pass scan completes (must be called under `busy`).
    void wipeCandBuffer() {
        if (!candDirty || lost || !device || !candBuffer || candSize == 0) return;
        VkCommandBufferBeginInfo begin{VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
        begin.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        if (dev.resetCommandPool(device, commands, 0) != VK_SUCCESS ||
            dev.resetFences(device, 1, &fence) != VK_SUCCESS ||
            dev.beginCommandBuffer(cmd, &begin) != VK_SUCCESS) {
            return;
        }
        dev.cmdFillBuffer(cmd, candBuffer, 0, candSize, 0u);
        if (dev.endCommandBuffer(cmd) != VK_SUCCESS) return;
        VkSubmitInfo submit{VK_STRUCTURE_TYPE_SUBMIT_INFO};
        submit.commandBufferCount = 1;
        submit.pCommandBuffers = &cmd;
        if (dev.queueSubmit(queue, 1, &submit, fence) != VK_SUCCESS) return;
        const auto waited = dev.waitForFences(device, 1, &fence, VK_TRUE, patience.load());
        if (waited == VK_SUCCESS) {
            candDirty = false;
            return;
        }
        if (waited == VK_TIMEOUT) marker.block();
        fail();
        abandon(nullptr);
    }

    // Search on without the GPU while a thread of its own waits for the driver, then wipes
    // the buffers and lets go of the device. If it never answers, both stay until we exit:
    // freeing memory the GPU may still write is not an option.
    void abandon(Buffers* buffers) {
        auto* self = new (std::nothrow) std::shared_ptr<Engine>(shared_from_this());
        if (!self) std::abort(); // Nothing else can keep the device alive for the driver.
        try {
            std::thread([self, buffers] {
                auto& e = **self;
                VkResult waited;
                while ((waited = e.dev.waitForFences(e.device, 1, &e.fence, VK_TRUE, UINT64_MAX)) != VK_SUCCESS &&
                       waited != VK_ERROR_DEVICE_LOST) {
                    std::this_thread::sleep_for(std::chrono::seconds(1));
                }
                delete buffers;
                delete self;
            }).detach();
        } catch (...) {
            // No thread to wait on (system_error / bad_alloc): leave both allocated so
            // memory the GPU may still touch is never freed early, and never unwind across FFI.
        }
    }

    bool probe() {
        std::unique_ptr<Buffers> b(new Buffers(device, dev));
        if (!b->create(inst, gpu, set, 32, 4, 4)) return false;
        std::memset(b->mapped, 0, b->size);
        // Mode zero runs a known-answer check and returns the shader's table version.
        return build(0) && dispatch(b, pipelines[0], {0u, 0u, 1u, 0u, 1u}, group) &&
            *reinterpret_cast<uint32_t*>(b->at(2)) == version;
    }

    void detach();

    uint32_t fail() {
        lost = true;
        detach();
        return LQSB_UNAVAILABLE;
    }

    uint32_t scan(const LqsbScanRequest& r, LqsbScanResult& out) {
        out = {LQSB_UNAVAILABLE, 0, 0, r.from, r.from};
        if (r.from >= r.to) {
            out.next = r.to;
            out.cpu_to = r.to;
            return out.status = LQSB_DONE;
        }
        if (!r.job || !r.table || !r.hits) return out.status;
        const unsigned epoch = generation.load();
        auto stop = [&] {
            return !active || thermal >= 3 || epoch != generation || (r.stop && r.stop(r.control));
        };
        if (stop()) return out.status = LQSB_STOPPED;
        // A second simultaneous search can use the CPU without queuing behind this slice.
        std::unique_lock<std::mutex> lock(busy, std::try_to_lock);
        if (!lock || lost || r.table_len < 48 * 4 || r.table_len % 4 || r.job_len < 24 || !r.hits_cap)
            return out.status;
        uint32_t header[11];
        std::memcpy(header, r.table, sizeof(header));
        if (std::memcmp(header, "LQSBGPU1", 8) || header[2] != version || header[3] != r.mode ||
            header[10] != r.per_thread || !r.mode || r.mode >= modes || !pipelines[r.mode] ||
            (r.mode == 3 && (header[9] < 3 || header[9] > 5))) return out.status;

        VkPipeline pipeline = pipelines[r.mode];
        VkPipeline pass1Pipeline = VK_NULL_HANDLE;
        VkPipeline pass2Pipeline = VK_NULL_HANDLE;
        uint32_t triesPerGroup = group;
        bool dual52 = false;
        bool twoPass = false;
        Dual52Shape shape{};
        if (detectDual52(r, shape)) {
            const uint32_t imad = isNvidia ? 1u : 0u;
            const uint32_t ballot = hasSubgroupBallot ? 1u : 0u;
            if (shape.narrowWindow && candCap > 0u && candBuffer != VK_NULL_HANDLE) {
                const PipelineKey p1Key{
                    5u, 1u, shape.o0, shape.o1, shape.topo, 1u, dual52PassLocalX, dual52Stride,
                    0u, imad, 1u, 1u, 0u, ballot};
                const PipelineKey p2Key{
                    5u, 1u, shape.o0, shape.o1, shape.topo, 1u, dual52PassLocalX, dual52Stride,
                    0u, 0u, 2u, 1u, 0u, ballot};
                VkPipeline p1 = getSpecializedPipeline(p1Key);
                VkPipeline p2 = p1 ? getSpecializedPipeline(p2Key) : VK_NULL_HANDLE;
                if (p1 && p2) {
                    pass1Pipeline = p1;
                    pass2Pipeline = p2;
                    triesPerGroup = p1Key.localX * p1Key.stride;
                    dual52 = true;
                    twoPass = true;
                }
            }
            if (!twoPass) {
                const PipelineKey singleKey{
                    5u, 1u, shape.o0, shape.o1, shape.topo, 1u, dual52LocalX, dual52Stride,
                    0u, imad, 0u, 1u, 0u, ballot};
                if (VkPipeline specialized = getSpecializedPipeline(singleKey)) {
                    pipeline = specialized;
                    triesPerGroup = singleKey.localX * singleKey.stride;
                    dual52 = true;
                }
            }
        }

        // Rust's capacity spans many dispatches. Only one batch of hits lives on the GPU.
        const size_t slots = std::min<size_t>(r.hits_cap, 4096);
        std::unique_ptr<Buffers> b(new (std::nothrow) Buffers(device, dev));
        if (!b) return out.status;
        Working working;
        struct CandWiper {
            Engine& engine;
            bool enabled;
            ~CandWiper() {
                if (enabled) engine.wipeCandBuffer();
            }
        } candWiper{*this, twoPass};
        if (!b->create(inst, gpu, set, r.job_len, r.table_len, 4 + slots * LQSB_HIT_LEN)) return out.status;
        std::memcpy(b->at(0), r.job, r.job_len);
        std::memset(b->at(0) + r.job_len, 0, static_cast<size_t>(b->ranges[0].range) - r.job_len);
        std::memcpy(b->at(1), r.table, r.table_len);
        auto* found = reinterpret_cast<uint32_t*>(b->at(2));
        auto& rate = perMs[dual52 ? modes : r.mode];
        const uint64_t hwCap = static_cast<uint64_t>(maxWorkGroupCountX) * static_cast<uint64_t>(triesPerGroup);
        uint64_t maxTriesU64 = std::min<uint64_t>(maxDispatchTries, hwCap);
        if (twoPass && candCap < defaultCandCap) {
            maxTriesU64 = std::min<uint64_t>(maxTriesU64, static_cast<uint64_t>(candCap) * 128ull);
        }
        const uint64_t alignedMaxTries = std::max<uint64_t>(
            static_cast<uint64_t>(triesPerGroup), (maxTriesU64 / triesPerGroup) * triesPerGroup);
        const uint64_t initialTries = std::min<uint64_t>(
            dual52 ? (twoPass ? (1ull << 20) : (1ull << 18)) : 4096ull, alignedMaxTries);
        while (out.next < r.to) {
            if (stop()) return out.status = LQSB_STOPPED;
            const bool hot = thermal >= 2;
            const double ms = (signing ? 50.0 : 20.0) / (hot ? 4 : 1);
            // The first dispatch measures the GPU, then size subsequent dispatches to the time
            // budget up to maxDispatchTries (bounded by maxComputeWorkGroupCount[0] * local_x * stride).
            uint64_t targetU64 = initialTries;
            if (rate > 0.0) {
                const double raw = std::clamp(
                    rate * ms, static_cast<double>(triesPerGroup), static_cast<double>(alignedMaxTries));
                targetU64 = static_cast<uint64_t>(raw);
                targetU64 = ((targetU64 + triesPerGroup - 1u) / triesPerGroup) * triesPerGroup;
                if (targetU64 > alignedMaxTries) targetU64 = alignedMaxTries;
            }
            const auto n = static_cast<uint32_t>(std::min<uint64_t>(r.to - out.next, targetU64));
            const auto capacity = static_cast<uint32_t>(std::min<size_t>(slots, r.hits_cap - static_cast<size_t>(out.n_hits)));
            const auto start = Clock::now();
            if (twoPass) {
                const Dispatch pass1Args{
                    static_cast<uint32_t>(out.next),
                    static_cast<uint32_t>(out.next >> 32),
                    n,
                    candCap,
                    1u,
                };
                const Dispatch pass2Args{
                    static_cast<uint32_t>(out.next),
                    static_cast<uint32_t>(out.next >> 32),
                    candCap,
                    capacity,
                    1u,
                };
                if (!dispatchTwoPass(b, pass1Pipeline, pass2Pipeline, pass1Args, pass2Args, triesPerGroup)) {
                    return fail();
                }
            } else {
                *found = 0;
                const Dispatch args{
                    static_cast<uint32_t>(out.next),
                    static_cast<uint32_t>(out.next >> 32),
                    n,
                    capacity,
                    1u,
                };
                if (!dispatch(b, pipeline, args, triesPerGroup)) return fail();
            }
            const auto elapsed = Clock::now() - start;
            // A short tail measures submission overhead. Learn only from full dispatches,
            // and limit how much a single slow or fast sample can change the next budget.
            if (static_cast<uint64_t>(n) == targetU64) {
                const auto took = std::chrono::duration<double, std::milli>(elapsed).count();
                const double measured = static_cast<double>(n) / std::max(0.05, took);
                rate = rate > 0.0 ? std::clamp(measured, rate * 0.5, rate * 2.0) : measured;
            }
            const uint32_t hitCount = *found;
            if (hitCount > capacity) {
                out.cpu_to = out.next + n;
                return out.status = LQSB_OVERFLOW;
            }
            if (hitCount > 0u) {
                std::memcpy(
                    r.hits + static_cast<size_t>(out.n_hits) * LQSB_HIT_LEN,
                    found + 1,
                    static_cast<size_t>(hitCount) * LQSB_HIT_LEN);
            }
            out.n_hits += hitCount;
            out.next += n;
            completed += n;
            if (r.progress) r.progress(r.control, n, hitCount);
            if (hot && out.next < r.to && !stop()) std::this_thread::sleep_for(elapsed);
        }
        return out.status = LQSB_DONE;
    }
};
} // namespace

struct Vulkan {
    std::shared_ptr<Engine> engine;
};

static std::mutex registry;
static Vulkan* owner = nullptr;

using Ref = std::shared_ptr<Engine>;

// The backend as Rust calls it. `held` is released with the registration.
static LqsbGpuBackend backendOf(Ref* held) {
    return {
        held, version, LQSB_HOST_ABI_VERSION,
        [](void* ctx, const LqsbScanRequest* r, LqsbScanResult* out) noexcept -> uint32_t {
            if (!ctx || !r || !out) {
                if (out) out->status = LQSB_UNAVAILABLE;
                return LQSB_UNAVAILABLE;
            }
            try {
                return (*static_cast<Ref*>(ctx))->scan(*r, *out);
            } catch (...) {
                out->status = LQSB_UNAVAILABLE;
                return LQSB_UNAVAILABLE;
            }
        },
        [](void* ctx) noexcept { delete static_cast<Ref*>(ctx); }};
}

Vulkan* prepareVulkanWithError(const char* state, char* err, size_t err_len) {
    if (err && err_len > 0) err[0] = '\0';
    if (lqsb_gpu_table_version() != version) {
        writeError(err, err_len, "Vulkan shader table version mismatch");
        return nullptr;
    }
    try {
        marker.open(state);
        Working working;
        auto engine = std::make_shared<Engine>();
        if (!engine->select(err, err_len)) return nullptr;
        if (!engine->setup()) {
            writeError(err, err_len, "failed to initialize Vulkan compute pipeline resources");
            return nullptr;
        }
        if (!engine->probe()) {
            writeError(err, err_len, "Vulkan startup shader probe failed");
            return nullptr;
        }
        for (uint32_t mode : {1u, 2u, 3u, 5u}) {
            if (!engine->build(mode)) {
                writeError(err, err_len, "failed to compile Vulkan compute pipelines");
                return nullptr;
            }
        }
        // Nobody else has the engine yet, so the caller's state cannot be overwritten here.
        const auto backend = backendOf(&engine);
        engine->active = true;
        const bool right = lqsb_gpu_check(&backend) == 0;
        engine->active = false;
        if (!right) {
            writeError(err, err_len, "GPU parity check failed");
            return nullptr;
        }
        return new Vulkan{engine};
    } catch (const std::bad_alloc&) {
        writeError(err, err_len, "out of memory initializing Vulkan backend");
        return nullptr;
    } catch (const std::exception&) {
        writeError(err, err_len, "internal error initializing Vulkan backend");
        return nullptr;
    } catch (...) {
        writeError(err, err_len, "unknown error initializing Vulkan backend");
        return nullptr;
    }
}

Vulkan* prepareVulkan(const char* state) {
    return prepareVulkanWithError(state, nullptr, 0);
}

const char* deviceName(Vulkan* handle) {
    if (!handle) return nullptr;
    return handle->engine->lost ? nullptr : handle->engine->name;
}

bool registerVulkan(Vulkan* handle) {
    if (!handle) return false;
    std::lock_guard<std::mutex> lock(registry);
    if (owner == handle) return true;
    auto* held = new (std::nothrow) Ref(handle->engine);
    if (!held) return false;
    const auto backend = backendOf(held);
    if (lqsb_gpu_register(&backend) != 0) {
        delete held;
        return false;
    }
    if (owner) setActive(owner, false);
    owner = handle;
    lqsb_gpu_set_thermal(handle->engine->thermal);
    return true;
}

void setActive(Vulkan* handle, bool active) {
    if (!handle) return;
    auto& e = *handle->engine;
    e.active = active;
    if (!active) ++e.generation;
}

void setSigning(Vulkan* handle, bool signing) {
    if (!handle) return;
    handle->engine->signing = signing;
}

void setThermal(Vulkan* handle, uint32_t state) {
    if (!handle) return;
    handle->engine->thermal = state;
    if (state >= 3) ++handle->engine->generation;
    std::lock_guard<std::mutex> lock(registry);
    if (handle == owner) lqsb_gpu_set_thermal(state);
}

void Engine::detach() {
    std::lock_guard<std::mutex> lock(registry);
    if (owner && owner->engine.get() == this) {
        // The caller still holds its own reference. Dropping the registry's reference
        // cannot destroy the device here, even if Rust has already finished scanning.
        owner = nullptr;
        lqsb_gpu_unregister();
    }
}

void stopVulkan(Vulkan* handle) {
    if (!handle) return;
    setActive(handle, false);
    handle->engine->detach();
    // Wait for any in-flight scan dispatch to finish and wipe its Buffers before returning.
    // `busy` is never acquired while holding `registry`, so lock ordering stays acyclic.
    std::lock_guard<std::mutex> drained(handle->engine->busy);
}

void destroyVulkan(Vulkan* handle) {
    if (!handle) return;
    stopVulkan(handle);
    delete handle;
}

void setPatience(Vulkan* handle, uint64_t ns) {
    if (!handle) return;
    handle->engine->patience = ns;
}

uint64_t completedTries(Vulkan* handle) {
    if (!handle) return 0;
    return handle->engine->completed;
}
