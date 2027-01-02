/* LQSBMetal.m: the Metal backend of the Quantum Vault search. See LQSBMetal.h and lqsb_gpu.h.
 *
 * Its host side follows Espresso's metal_runtime.mm (pqai-btc-everything/implementation-app/solver, upstream 944bc93):
 * buffers in shared storage, one pipeline a kernel, the next dispatch started before the last is waited for. What is
 * new is what a phone needs: dispatches sized to a GPU-time budget of tens of milliseconds, a pause that drains the
 * dispatches in flight, the thermal state, and zeroing every buffer that held a secret.
 *
 * The rules every path below keeps:
 *   - a scan never reports a range scanned unless a command buffer that covered it completed without error and its
 *     counter was read: a dispatch that cannot be set up ends the scan with LQSB_UNAVAILABLE at the last dispatch that
 *     did complete, and Rust scans the rest on the CPU;
 *   - the stop test (pause, critical heat, Rust's cancel) runs right before every submission;
 *   - a scan waits for every command buffer it committed before it returns, and wipes every buffer it allocated;
 *   - lqsb_metal_drain counts running scans, so it returns only when none of them has GPU work in flight. */
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <errno.h>
#include <os/lock.h>
#include <stdatomic.h>
#include <string.h>
#include <time.h>

#include "LQSBMetal.h"

/* Fault injection, in the macOS harness's builds only (LQSB_METAL_TESTING); never true in the app. */
#ifdef LQSB_METAL_TESTING
#define FAULT(point, nth) [self fault:(point) at:(nth)]
#else
#define FAULT(point, nth) NO
#endif

#define SLOTS 2
#define MIN_TRIES (1u << 12)
#define MAX_TRIES (1u << 26)
/* Kernel + host dispatch ABI version (table layout, dual device/constant bindings, function constants 0..15,
 * Args.stride nonces per thread, and progress(control, tries, hits)). Checked at probe, registration, and scan.
 * 5: modes 4 and 5; 6: tightened mode 5 descriptors; 7: 18-bit filter, 512-bucket index, star topology,
 * Dual-52 outermost-scope threadgroup compaction kernel (`lqsb_pins_epoch_dual52`). */
#define LQSB_KERNEL_ABI_VERSION 7u
#define DUAL52_STRIDE 32u
#define DUAL52_CAND_CAP (1u << 19)
#define MAX_CACHED_PIPES 64u

static uint32_t engine_probe_scan(void *ctx, const LqsbScanRequest *req, LqsbScanResult *out);

struct LqsbMetal {
    void *engine; /* the LQSBMetalEngine, retained */
};

static double now_s(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec * 1e-9;
}

/* memset that the compiler keeps */
static void wipe(void *p, size_t n) {
    if (p && n) memset_s(p, n, 0, n);
}

static void wipe_buffer(id<MTLBuffer> b) {
    if (b) wipe(b.contents, b.length);
}

static uint32_t table_word(const LqsbScanRequest *req, size_t i) {
    if (req->table_len < 4 * (i + 1)) return 0;
    uint32_t v;
    memcpy(&v, req->table + 4 * i, 4);
    return v;
}

static uint32_t job_word(const LqsbScanRequest *req, size_t i) {
    if (req->job_len < 4 * (i + 1)) return 0;
    uint32_t v;
    memcpy(&v, req->job + 4 * i, 4);
    return v;
}

static BOOL is_dual52_mode5(const LqsbScanRequest *req, BOOL *out_narrow) {
    const size_t DESC_AT = 48, DESC_LEN = 16;
    const size_t table_words = req->table_len / 4;
    if (out_narrow) *out_narrow = NO;
    if (table_words < DESC_AT || req->job_len < 4) return NO;
    uint32_t topo = table_word(req, 13);
    uint32_t h = table_word(req, 17);
    size_t order_off = (size_t)table_word(req, 18);
    if (topo > 1u || h == 0u || (order_off & 3u) != 0u || order_off > req->job_len - 4) return NO;
    uint32_t o0 = job_word(req, order_off >> 2);
    if (o0 >= h) return NO;
    size_t max_descs = (table_words - DESC_AT) / DESC_LEN;
    size_t z0_desc = (topo == 1u) ? (1u + (size_t)h) : (2u + (size_t)o0);
    if (1u + (size_t)o0 >= max_descs || z0_desc >= max_descs) return NO;
    size_t d1 = DESC_AT + DESC_LEN * (1u + (size_t)o0);
    size_t d2 = DESC_AT + DESC_LEN * z0_desc;
    uint32_t mid1 = table_word(req, d1 + 0), nb1 = table_word(req, d1 + 1),
             q1 = table_word(req, d1 + 2), r1 = table_word(req, d1 + 3),
             s1 = table_word(req, d1 + 4), w1 = table_word(req, d1 + 5);
    uint32_t mid2 = table_word(req, d2 + 0), nb2 = table_word(req, d2 + 1),
             q2 = table_word(req, d2 + 2), r2 = table_word(req, d2 + 3),
             s2 = table_word(req, d2 + 4), w2 = table_word(req, d2 + 5);
    BOOL ok = q1 == 11u && r1 == 0u && s1 == 0u && nb1 == 1u &&
              (size_t)mid1 + 8u <= table_words && (size_t)w1 + 16u <= table_words &&
              q2 == 11u && r2 == 0u && s2 == 0u && nb2 == 1u &&
              (size_t)mid2 + 8u <= table_words && (size_t)w2 + 16u <= table_words;
    if (ok && out_narrow) {
        uint32_t win_off = table_word(req, 8);
        if ((win_off & 3u) == 0u) {
            size_t bound_hi_w = (size_t)(win_off >> 2) + 16u * (size_t)o0 + 7u;
            if (4u * (bound_hi_w + 1u) <= req->job_len) {
                *out_narrow = (job_word(req, bound_hi_w) <= 0x0001ffffu);
            }
        }
    }
    return ok;
}

static void say(char *err, size_t err_len, NSString *why) {
    if (err && err_len) strlcpy(err, why.UTF8String ?: "?", err_len);
}

typedef struct {
    uint64_t base;
    uint32_t count, run, cap, stride;
} Args;

/* One dispatch's buffers, allocated once a scan, and the command buffer in flight on them. */
@interface LQSBSlot : NSObject
@property(nonatomic, strong) id<MTLCommandBuffer> cb;
@property(nonatomic, strong) id<MTLBuffer> cnt;
@property(nonatomic, strong) id<MTLBuffer> hits;
@property(nonatomic, strong) id<MTLBuffer> cand_cnt;
@property(nonatomic, strong) id<MTLBuffer> cands;
@property(nonatomic, strong) id<MTLBuffer> indirect;
@property(nonatomic) uint64_t base;
@property(nonatomic) uint32_t count;
/* The count the budget asked for (count is less only at the end of the range). */
@property(nonatomic) uint32_t want;
/* The engine's resume count when it was committed. */
@property(nonatomic) uint32_t epoch;
/* Its index among the scan's dispatches (fault injection in tests). */
@property(nonatomic) uint64_t nth;
@end
@implementation LQSBSlot
@end

@interface LQSBMetalEngine : NSObject {
  @public
    id<MTLDevice> _dev;
    id<MTLCommandQueue> _queue;
    id<MTLLibrary> _lib;
    NSMutableDictionary<NSString *, id<MTLComputePipelineState>> *_pipes;
    /* Guards _scans, and pause and resume with _epoch. */
    NSCondition *_idle;
    uint32_t _scans;
    atomic_int _paused;
    atomic_uint _epoch;
    atomic_int _thermal;
    atomic_int _probed;
    /* Guards the settings, the stats and the learned rates. */
    os_unfair_lock _cfg;
    double _budget_ms;
    uint32_t _group;
    uint32_t _dispatch_cap;
    uint32_t _nonce_stride;
    LqsbMetalStats _stats;
    /* Tries per GPU second, per kernel. */
    NSMutableDictionary<NSString *, NSNumber *> *_rates;
    atomic_uint _fault;
    atomic_uint _fault_after;
    atomic_uint _test_dispatch;
    atomic_uint_fast64_t _test_hits;
    char _name[128];
}
@end

@implementation LQSBMetalEngine

- (instancetype)initWithMetallib:(const char *)path source:(const char *)overrideSource error:(NSString **)error {
    if (!(self = [super init])) return nil;
    _dev = MTLCreateSystemDefaultDevice();
    if (!_dev) {
        *error = @"no Metal device";
        return nil;
    }
    _queue = [_dev newCommandQueue];
    if (!_queue) {
        *error = @"no Metal command queue";
        return nil;
    }
    _pipes = [NSMutableDictionary dictionary];
    _rates = [NSMutableDictionary dictionary];
    _idle = [NSCondition new];
    _cfg = OS_UNFAIR_LOCK_INIT;
    _budget_ms = 20.0;
    _group = 256;
    _dispatch_cap = 4096;
    uint32_t stride = 16u;
    const char *stride_env = getenv("LQSB_NONCE_RUN");
    if (stride_env && stride_env[0] >= '0' && stride_env[0] <= '9') {
        errno = 0;
        char *end = NULL;
        unsigned long v = strtoul(stride_env, &end, 10);
        if (errno == 0 && end != stride_env && *end == '\0' && v >= 1UL && v <= 256UL) {
            stride = (uint32_t)v;
        }
    }
    _nonce_stride = stride;
    strlcpy(_name, _dev.name.UTF8String ?: "GPU", sizeof _name);
    double t0 = now_s();
    NSError *err = nil;
    if (overrideSource) {
        NSString *s = [NSString stringWithUTF8String:overrideSource];
        MTLCompileOptions *opts = [MTLCompileOptions new];
        _lib = s ? [_dev newLibraryWithSource:s options:opts error:&err] : nil;
    } else if (path && [[NSFileManager defaultManager] fileExistsAtPath:@(path)]) {
        _lib = [_dev newLibraryWithURL:[NSURL fileURLWithPath:@(path)] error:&err];
    } else {
        size_t len = 0;
        const uint8_t *src = lqsb_metal_source(&len);
        NSString *s = [[NSString alloc] initWithBytes:src length:len encoding:NSUTF8StringEncoding];
        MTLCompileOptions *opts = [MTLCompileOptions new];
        _lib = s ? [_dev newLibraryWithSource:s options:opts error:&err] : nil;
    }
    if (!_lib) {
        *error = [NSString stringWithFormat:@"the kernel did not build: %@", err.localizedDescription ?: @"?"];
        return nil;
    }
    _stats.compile_seconds = now_s() - t0;
    return self;
}

- (instancetype)initWithMetallib:(const char *)path error:(NSString **)error {
    return [self initWithMetallib:path source:NULL error:error];
}

- (id<MTLComputePipelineState>)pipe:(NSString *)name {
    @synchronized(_pipes) {
        id<MTLComputePipelineState> ps = _pipes[name];
        if (ps) return ps;
        id<MTLFunction> fn = [_lib newFunctionWithName:name];
        if (!fn) return nil;
        NSError *err = nil;
        ps = [_dev newComputePipelineStateWithFunction:fn error:&err];
        if (ps) _pipes[name] = ps;
        return ps;
    }
}

/* Build or fetch a function-constant-specialized pipeline for this job's template layout. */
- (id<MTLComputePipelineState>)pipeForRequest:(const LqsbScanRequest *)req mode:(uint32_t)mode name:(NSString *)name {
    bool spec = false;
    uint32_t o0 = 0, o1 = 0xffffffffu, q0 = 0, r0 = 0, s0 = 0, nb0 = 0;
    uint32_t q1 = 0, r1 = 0, s1 = 0, nb1 = 0;
    uint32_t q2 = 0, r2 = 0, s2 = 0, nb2 = 0;
    uint32_t npost = 0;
    NSString *key = name;

    const size_t DESC_AT = 48, DESC_LEN = 16;
    /* Modes 4 and 5 lay out their descriptors as mode 1 does; topology 1 (star) pairs against hub 1 + h. */
    if (mode == 1 || mode == 4 || mode == 5) {
        if (req->table_len >= 4 * 19) {
            uint32_t topo = table_word(req, 13);
            uint32_t h = table_word(req, 17);
            size_t order_off = (size_t)table_word(req, 18);
            if (topo <= 1u && h > 0 && (order_off & 3u) == 0 && req->job_len >= 4 && order_off <= req->job_len - 4) {
                o0 = job_word(req, order_off >> 2);
                if (o0 < h) {
                    if (h >= 2u && req->job_len >= 8 && order_off <= req->job_len - 8) {
                        uint32_t cand_o1 = job_word(req, (order_off >> 2) + 1);
                        if (cand_o1 < h) o1 = cand_o1;
                    }
                    size_t z0_desc = (topo == 1u) ? (1u + (size_t)h) : (2u + (size_t)o0);
                    size_t d0 = DESC_AT;
                    size_t d1 = DESC_AT + DESC_LEN * (1 + (size_t)o0);
                    size_t d2 = DESC_AT + DESC_LEN * z0_desc;
                    size_t dmax = d2 > d1 ? d2 : d1;
                    if (dmax + DESC_LEN <= req->table_len / 4) {
                        nb0 = table_word(req, d0 + 1); q0 = table_word(req, d0 + 2);
                        r0  = table_word(req, d0 + 3); s0 = table_word(req, d0 + 4);
                        nb1 = table_word(req, d1 + 1); q1 = table_word(req, d1 + 2);
                        r1  = table_word(req, d1 + 3); s1 = table_word(req, d1 + 4);
                        nb2 = table_word(req, d2 + 1); q2 = table_word(req, d2 + 2);
                        r2  = table_word(req, d2 + 3); s2 = table_word(req, d2 + 4);
                        if (q0 < 16 && r0 < 4 && s0 <= 1 && nb0 >= 1 + s0 && nb0 <= 16 &&
                            q1 < 16 && r1 < 4 && s1 <= 1 && nb1 >= 1 + s1 && nb1 <= 16 &&
                            q2 < 16 && r2 < 4 && s2 <= 1 && nb2 >= 1 + s2 && nb2 <= 16) {
                            spec = true;
                            key = [NSString stringWithFormat:@"%@:%u:%u:%u:%u,%u,%u,%u:%u,%u,%u,%u:%u,%u,%u,%u",
                                                             name, topo, o0, o1, nb0, q0, r0, s0, nb1, q1, r1, s1, nb2, q2, r2, s2];
                        }
                    }
                }
            }
        }
    } else if (mode == 2) {
        size_t d0 = DESC_AT, d1 = DESC_AT + DESC_LEN;
        if (d1 + DESC_LEN <= req->table_len / 4) {
            nb0 = table_word(req, d0 + 1); q0 = table_word(req, d0 + 2);
            r0  = table_word(req, d0 + 3); s0 = table_word(req, d0 + 4);
            nb1 = table_word(req, d1 + 1); q1 = table_word(req, d1 + 2);
            r1  = table_word(req, d1 + 3); s1 = table_word(req, d1 + 4);
            if (q0 < 16 && r0 < 4 && s0 <= 1 && nb0 >= 1 + s0 && nb0 <= 16 &&
                q1 < 16 && r1 < 4 && s1 <= 1 && nb1 >= 1 + s1 && nb1 <= 16) {
                spec = true;
                key = [NSString stringWithFormat:@"%@:%u,%u,%u,%u:%u,%u,%u,%u",
                                                 name, nb0, q0, r0, s0, nb1, q1, r1, s1];
            }
        }
    } else if (mode == 3) {
        if (req->table_len >= 4 * 26) {
            npost = table_word(req, 25);
            if (npost <= 32) {
                spec = true;
                key = [NSString stringWithFormat:@"%@:p%u", name, npost];
            }
        }
    }

    @synchronized(_pipes) {
        id<MTLComputePipelineState> ps = _pipes[key];
        if (ps) return ps;
        MTLFunctionConstantValues *fc = [MTLFunctionConstantValues new];
        [fc setConstantValue:&spec  type:MTLDataTypeBool atIndex:0];
        [fc setConstantValue:&o0    type:MTLDataTypeUInt atIndex:1];
        [fc setConstantValue:&q0    type:MTLDataTypeUInt atIndex:2];
        [fc setConstantValue:&r0    type:MTLDataTypeUInt atIndex:3];
        [fc setConstantValue:&s0    type:MTLDataTypeUInt atIndex:4];
        [fc setConstantValue:&nb0   type:MTLDataTypeUInt atIndex:5];
        [fc setConstantValue:&q1    type:MTLDataTypeUInt atIndex:6];
        [fc setConstantValue:&r1    type:MTLDataTypeUInt atIndex:7];
        [fc setConstantValue:&s1    type:MTLDataTypeUInt atIndex:8];
        [fc setConstantValue:&nb1   type:MTLDataTypeUInt atIndex:9];
        [fc setConstantValue:&q2    type:MTLDataTypeUInt atIndex:10];
        [fc setConstantValue:&r2    type:MTLDataTypeUInt atIndex:11];
        [fc setConstantValue:&s2    type:MTLDataTypeUInt atIndex:12];
        [fc setConstantValue:&nb2   type:MTLDataTypeUInt atIndex:13];
        [fc setConstantValue:&npost type:MTLDataTypeUInt atIndex:14];
        [fc setConstantValue:&o1    type:MTLDataTypeUInt atIndex:15];
        NSError *err = nil;
        id<MTLFunction> fn = [_lib newFunctionWithName:name constantValues:fc error:&err];
        if (!fn) return nil;
        ps = [_dev newComputePipelineStateWithFunction:fn error:&err];
        if (ps) {
            if (_pipes.count >= MAX_CACHED_PIPES) [_pipes removeAllObjects];
            _pipes[key] = ps;
        }
        return ps;
    }
}

/* 0 the kernel reads Rust's table, 1 not now, -1 it does not or the GPU failed. */
- (int32_t)probe:(char *)err length:(size_t)err_len {
    if (atomic_load(&_paused)) return 1;
    id<MTLComputePipelineState> ps = [self pipe:@"lqsb_table_version"];
    id<MTLBuffer> out = [_dev newBufferWithLength:4 options:MTLResourceStorageModeShared];
    if (!ps || !out) {
        say(err, err_len, @"no table version kernel");
        return -1;
    }
    id<MTLCommandBuffer> cb = [_queue commandBuffer];
    id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
    if (!cb || !enc) {
        say(err, err_len, @"no command buffer for the table version");
        return -1;
    }
    [enc setComputePipelineState:ps];
    [enc setBuffer:out offset:0 atIndex:0];
    [enc dispatchThreads:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
    [enc endEncoding];
    if (atomic_load(&_paused)) return 1;
    [cb commit];
    [cb waitUntilCompleted];
    if (cb.status != MTLCommandBufferStatusCompleted) {
        if ([self refused:cb.error]) return 1;
        say(err, err_len, [NSString stringWithFormat:@"the table version kernel failed: %@",
                                                     cb.error.localizedDescription ?: @"?"]);
        return -1;
    }
    uint32_t v = *(const uint32_t *)out.contents;
    uint32_t rust_v = lqsb_gpu_table_version();
    if (v != rust_v || v != LQSB_KERNEL_ABI_VERSION) {
        say(err, err_len,
            [NSString stringWithFormat:@"kernel ABI version %u does not match host %u and Rust %u", v,
                                       LQSB_KERNEL_ABI_VERSION, rust_v]);
        return -1;
    }
    LqsbGpuBackend check_backend = {
        .ctx = (__bridge void *)self,
        .table_version = LQSB_KERNEL_ABI_VERSION,
        .abi_version = LQSB_HOST_ABI_VERSION,
        .scan = engine_probe_scan,
        .release = NULL,
    };
    int32_t chk = lqsb_gpu_check(&check_backend);
    if (chk != 0) {
        if (atomic_load(&_paused) || atomic_load(&_thermal) >= 3) return 1;
        say(err, err_len,
            [NSString stringWithFormat:@"Metal GPU parity check failed (code %d)", chk]);
        return -1;
    }
    atomic_store(&_probed, 1);
    return 0;
}

- (BOOL)refused:(NSError *)e {
    return [e.domain isEqualToString:MTLCommandBufferErrorDomain] && e.code == MTLCommandBufferErrorNotPermitted;
}

- (BOOL)shouldStop:(const LqsbScanRequest *)req {
    if (atomic_load(&_paused) || atomic_load(&_thermal) >= 3) return YES;
    return req->stop && req->stop(req->control) != 0;
}

- (BOOL)fault:(uint32_t)point at:(uint64_t)nth {
    return atomic_load(&_fault) == point && nth >= atomic_load(&_fault_after);
}

- (double)budgetSeconds {
    os_unfair_lock_lock(&_cfg);
    double ms = _budget_ms;
    os_unfair_lock_unlock(&_cfg);
    return (atomic_load(&_thermal) >= 2 ? ms / 4 : ms) / 1000.0;
}

/* Encode and commit one dispatch of `count` tries from `base` into `s`. NO when it could not be set up: nothing was
 * committed then. */
- (BOOL)start:(LQSBSlot *)s
         pipe:(id<MTLComputePipelineState>)ps
          job:(id<MTLBuffer>)job
        table:(id<MTLBuffer>)table
         base:(uint64_t)base
        count:(uint32_t)count
          run:(uint32_t)run
       stride:(uint32_t)stride
          cap:(uint32_t)cap
        group:(NSUInteger)group
uniformGroups:(BOOL)uniformGroups {
    *(uint32_t *)s.cnt.contents = 0;
    Args a = {base, count, run, cap, stride};
    uint32_t eff = stride > 0 ? stride : run;
    NSUInteger threads = (NSUInteger)(((uint64_t)count + eff - 1) / eff);
    s.base = base;
    s.count = count;
    s.cb = FAULT(LQSB_FAULT_COMMAND, s.nth) ? nil : [_queue commandBufferWithUnretainedReferences];
    id<MTLComputeCommandEncoder> e = FAULT(LQSB_FAULT_ENCODER, s.nth) ? nil : [s.cb computeCommandEncoder];
    if (!s.cb || !e) {
        /* An encoder still open must be ended before its command buffer goes. */
        [e endEncoding];
        s.cb = nil;
        return NO;
    }
    [e setComputePipelineState:ps];
    [e setBuffer:job offset:0 atIndex:0];
    [e setBuffer:table offset:0 atIndex:1];
    [e setBytes:&a length:sizeof a atIndex:2];
    [e setBuffer:s.cnt offset:0 atIndex:3];
    [e setBuffer:s.hits offset:0 atIndex:4];
    [e setBuffer:job offset:0 atIndex:5];
    [e setBuffer:table offset:0 atIndex:6];
    if (uniformGroups) {
        /* Full uniform threadgroups guarantee safe threadgroup_barrier convergence across all Metal GPUs. */
        NSUInteger groups = (threads + group - 1) / group;
        if (groups == 0) groups = 1;
        [e dispatchThreadgroups:MTLSizeMake(groups, 1, 1) threadsPerThreadgroup:MTLSizeMake(group, 1, 1)];
    } else {
        [e dispatchThreads:MTLSizeMake(threads, 1, 1) threadsPerThreadgroup:MTLSizeMake(group, 1, 1)];
    }
    [e endEncoding];
    s.epoch = atomic_load(&_epoch);
    [s.cb commit];
    return YES;
}

/* Single-command-buffer 2-pass Dual-52 dispatch with indirect Pass 2 (zero CPU round-trip). */
- (BOOL)startTwoPass:(LQSBSlot *)s
               pass1:(id<MTLComputePipelineState>)ps1
                prep:(id<MTLComputePipelineState>)psPrep
               pass2:(id<MTLComputePipelineState>)ps2
                 job:(id<MTLBuffer>)job
               table:(id<MTLBuffer>)table
                base:(uint64_t)base
               count:(uint32_t)count
                 run:(uint32_t)run
              stride:(uint32_t)stride
             candCap:(uint32_t)candCap
                 cap:(uint32_t)cap
               group:(NSUInteger)group {
    *(uint32_t *)s.cnt.contents = 0;
    *(uint32_t *)s.cand_cnt.contents = 0;
    Args a1 = {base, count, run, candCap, stride};
    Args a2 = {base, candCap, run, cap, stride};
    uint32_t eff = stride > 0 ? stride : run;
    NSUInteger threads = (NSUInteger)(((uint64_t)count + eff - 1) / eff);
    NSUInteger groups = (threads + group - 1) / group;
    if (groups == 0) groups = 1;
    NSUInteger pass2Group = MIN((NSUInteger)64, ps2.maxTotalThreadsPerThreadgroup);
    if (pass2Group == 0) pass2Group = 1;
    s.base = base;
    s.count = count;
    s.cb = FAULT(LQSB_FAULT_COMMAND, s.nth) ? nil : [_queue commandBufferWithUnretainedReferences];
    id<MTLComputeCommandEncoder> e = FAULT(LQSB_FAULT_ENCODER, s.nth) ? nil : [s.cb computeCommandEncoder];
    if (!s.cb || !e) {
        [e endEncoding];
        s.cb = nil;
        return NO;
    }

    [e setComputePipelineState:ps1];
    [e setBuffer:job offset:0 atIndex:0];
    [e setBuffer:table offset:0 atIndex:1];
    [e setBytes:&a1 length:sizeof a1 atIndex:2];
    [e setBuffer:s.cand_cnt offset:0 atIndex:3];
    [e setBuffer:s.cands offset:0 atIndex:4];
    [e setBuffer:job offset:0 atIndex:5];
    [e setBuffer:table offset:0 atIndex:6];
    [e dispatchThreadgroups:MTLSizeMake(groups, 1, 1) threadsPerThreadgroup:MTLSizeMake(group, 1, 1)];
    [e memoryBarrierWithScope:MTLBarrierScopeBuffers];

    [e setComputePipelineState:psPrep];
    [e setBuffer:s.cand_cnt offset:0 atIndex:0];
    [e setBytes:&candCap length:sizeof candCap atIndex:1];
    [e setBuffer:s.indirect offset:0 atIndex:2];
    [e dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
    [e memoryBarrierWithScope:MTLBarrierScopeBuffers];

    [e setComputePipelineState:ps2];
    [e setBuffer:job offset:0 atIndex:0];
    [e setBuffer:table offset:0 atIndex:1];
    [e setBytes:&a2 length:sizeof a2 atIndex:2];
    [e setBuffer:s.cnt offset:0 atIndex:3];
    [e setBuffer:s.hits offset:0 atIndex:4];
    [e setBuffer:job offset:0 atIndex:5];
    [e setBuffer:table offset:0 atIndex:6];
    [e setBuffer:s.cand_cnt offset:0 atIndex:7];
    [e setBuffer:s.cands offset:0 atIndex:8];
    [e dispatchThreadgroupsWithIndirectBuffer:s.indirect
                         indirectBufferOffset:0
                        threadsPerThreadgroup:MTLSizeMake(pass2Group, 1, 1)];

    [e endEncoding];
    s.epoch = atomic_load(&_epoch);
    [s.cb commit];
    return YES;
}

/* iOS refused a command buffer: the app is leaving the foreground. Pause, unless a resume came after it was
 * committed (then it belongs to the last time in the background, and pausing now would never be undone). */
- (void)refusedAt:(uint32_t)epoch {
    [_idle lock];
    if (atomic_load(&_epoch) == epoch) atomic_store(&_paused, 1);
    [_idle unlock];
}

- (uint32_t)scan:(const LqsbScanRequest *)req result:(LqsbScanResult *)out probing:(BOOL)probing {
    /* Counted before the pause is read (in run:), so a drain either sees this scan or this scan sees the pause. */
    [_idle lock];
    _scans++;
    [_idle unlock];
    uint32_t status = [self run:req result:out probing:probing];
    [_idle lock];
    _scans--;
    [_idle broadcast];
    [_idle unlock];
    return status;
}

- (uint32_t)scan:(const LqsbScanRequest *)req result:(LqsbScanResult *)out {
    return [self scan:req result:out probing:NO];
}

- (uint32_t)run:(const LqsbScanRequest *)req result:(LqsbScanResult *)out probing:(BOOL)probing {
    memset(out, 0, sizeof *out);
    out->next = req->from;
    out->status = LQSB_UNAVAILABLE;
    if (req->from >= req->to) {
        out->status = LQSB_DONE;
        out->next = req->to;
        return LQSB_DONE;
    }
    if (!probing && !atomic_load(&_probed)) return LQSB_UNAVAILABLE;
    if (table_word(req, 2) != LQSB_KERNEL_ABI_VERSION) return LQSB_UNAVAILABLE;
    if ([self shouldStop:req]) {
        out->status = LQSB_STOPPED;
        return LQSB_STOPPED;
    }
    uint32_t mode = table_word(req, 3), picks = table_word(req, 9), run = table_word(req, 10);
    if (mode != req->mode || run == 0 || run != req->per_thread) return LQSB_UNAVAILABLE;
    BOOL narrow = NO;
    BOOL dual52 = (mode == 5u) && is_dual52_mode5(req, &narrow);
    BOOL twoPass = NO;
    id<MTLComputePipelineState> ps = nil;
    id<MTLComputePipelineState> psPrep = nil;
    id<MTLComputePipelineState> ps2 = nil;
    NSString *name = nil;

    if (dual52 && narrow) {
        id<MTLComputePipelineState> p1 =
            [self pipeForRequest:req mode:mode name:@"lqsb_pins_epoch_dual52_pass1"];
        id<MTLComputePipelineState> prep = p1 ? [self pipe:@"lqsb_dual52_prep_indirect"] : nil;
        id<MTLComputePipelineState> p2 =
            prep ? [self pipeForRequest:req mode:mode name:@"lqsb_pins_epoch_dual52_pass2"] : nil;
        if (p1 && prep && p2) {
            ps = p1;
            psPrep = prep;
            ps2 = p2;
            name = @"lqsb_pins_epoch_dual52_pass1";
            twoPass = YES;
        }
    }
    if (!ps) {
        name = mode == 1   ? @"lqsb_pins"
               : mode == 2 ? @"lqsb_legacy_nonce"
               : mode == 4 ? @"lqsb_pins_aligned"
               : mode == 5 ? (dual52 ? @"lqsb_pins_epoch_dual52" : @"lqsb_pins_epoch")
               : mode == 3 ? [NSString stringWithFormat:@"lqsb_subset_%u", picks]
                           : nil;
        if (!name) return LQSB_UNAVAILABLE;
        ps = [self pipeForRequest:req mode:mode name:name];
        if (!ps && dual52) {
            dual52 = NO;
            name = @"lqsb_pins_epoch";
            ps = [self pipeForRequest:req mode:mode name:name];
        }
    }
    if (!ps) return LQSB_UNAVAILABLE;

    /* This scan's settings, fixed for its whole length. Nonce kernels prefer 256 threads/group;
     * subset kernels run 64 ranks/thread so fewer threads are launched and 64 threads/group avoids tail waves. */
    os_unfair_lock_lock(&_cfg);
    uint32_t cap = _dispatch_cap;
    NSUInteger group = MIN((NSUInteger)_group, ps.maxTotalThreadsPerThreadgroup);
    if (mode == 3 && group > 64) group = 64;
    double rate = _rates[name].doubleValue;
    os_unfair_lock_unlock(&_cfg);

    @autoreleasepool {
        id<MTLBuffer> job = [_dev newBufferWithBytes:req->job length:req->job_len options:MTLResourceStorageModeShared];
        id<MTLBuffer> table = [_dev newBufferWithBytes:req->table
                                                length:req->table_len
                                               options:MTLResourceStorageModeShared];
        NSMutableArray<LQSBSlot *> *slots = [NSMutableArray array];
        BOOL ready = job && table;
        for (int i = 0; i < SLOTS; i++) {
            LQSBSlot *s = [LQSBSlot new];
            s.cnt = FAULT(LQSB_FAULT_COUNTER, 0)
                        ? nil
                        : [_dev newBufferWithLength:4 options:MTLResourceStorageModeShared];
            s.hits = FAULT(LQSB_FAULT_HITS, 0)
                         ? nil
                         : [_dev newBufferWithLength:(NSUInteger)cap * LQSB_HIT_LEN
                                             options:MTLResourceStorageModeShared];
            if (twoPass) {
                s.cand_cnt = [_dev newBufferWithLength:4 options:MTLResourceStorageModeShared];
                s.cands = [_dev newBufferWithLength:(NSUInteger)DUAL52_CAND_CAP * 8u
                                            options:MTLResourceStorageModeShared];
                s.indirect = [_dev newBufferWithLength:3u * sizeof(uint32_t)
                                               options:MTLResourceStorageModeShared];
                ready = ready && s.cand_cnt && s.cands && s.indirect;
            }
            ready = ready && s.cnt && s.hits;
            [slots addObject:s];
        }
        uint32_t status = LQSB_UNAVAILABLE;
        if (ready) {
            status = [self dispatch:req pipe:ps prep:psPrep pass2:ps2 name:name job:job table:table slots:slots run:run
                                cap:cap group:group rate:rate dual52:dual52 twoPass:twoPass probing:probing result:out];
        } else if (!probing) {
            os_unfair_lock_lock(&_cfg);
            _stats.failures++;
            os_unfair_lock_unlock(&_cfg);
        }
        /* Every command buffer this scan committed has completed (dispatch: returns only then). */
        for (LQSBSlot *s in slots) {
            wipe_buffer(s.cands);
            wipe_buffer(s.cand_cnt);
            wipe_buffer(s.indirect);
            wipe_buffer(s.hits);
            wipe_buffer(s.cnt);
        }
        wipe_buffer(job);
        wipe_buffer(table);
        out->status = status;
        return status;
    }
}

/* The dispatch loop of one scan. Returns with nothing in flight. */
- (uint32_t)dispatch:(const LqsbScanRequest *)req
                pipe:(id<MTLComputePipelineState>)ps
                prep:(id<MTLComputePipelineState>)psPrep
               pass2:(id<MTLComputePipelineState>)ps2
                name:(NSString *)name
                 job:(id<MTLBuffer>)job
               table:(id<MTLBuffer>)table
               slots:(NSArray<LQSBSlot *> *)slots
                 run:(uint32_t)run
                 cap:(uint32_t)cap
               group:(NSUInteger)group
                rate:(double)rate
              dual52:(BOOL)dual52
             twoPass:(BOOL)twoPass
             probing:(BOOL)probing
              result:(LqsbScanResult *)out {
    const uint32_t mode = req->mode;
    const uint32_t stride = dual52 ? DUAL52_STRIDE
                                   : ((mode == 1 || mode == 2 || mode == 4 || mode == 5) ? _nonce_stride : 0u);
    const uint64_t quantum = (uint64_t)(stride > 0 ? stride : run) * group;
    uint64_t at = req->from, done_to = req->from, n = 0, cpu_to = 0, nth = 0;
    NSMutableArray<LQSBSlot *> *flight = [NSMutableArray array];
    NSMutableArray<LQSBSlot *> *idle = [slots mutableCopy];
    BOOL stopping = NO;
    uint32_t status = LQSB_DONE;

    /* After a dispatch that ends the scan: wait for the rest (they lie past it), drop their results, wipe their hits. */
    void (^drop_flight)(void) = ^{
        for (LQSBSlot *f in flight) {
            [f.cb waitUntilCompleted];
            wipe_buffer(f.hits);
            f.cb = nil;
        }
        [flight removeAllObjects];
    };

    while (YES) {
        const int thermal = atomic_load(&_thermal);
        /* Serious: one dispatch at a time, so the idle time below is real idle time. */
        const NSUInteger depth = thermal >= 2 ? 1 : SLOTS;
        while (!stopping && flight.count < depth && at < req->to) {
            /* Right before every submission: a pause, critical heat or a cancel since the last one. */
            if ([self shouldStop:req]) {
                stopping = YES;
                break;
            }
            uint64_t want = mode == 3 ? (1u << 16) : (1u << 18);
            if (rate > 0) {
                double w = rate * [self budgetSeconds];
                want = w < MIN_TRIES ? MIN_TRIES : w > MAX_TRIES ? MAX_TRIES : (uint64_t)w;
                want = (want + quantum - 1) / quantum * quantum;
            }
#ifdef LQSB_METAL_TESTING
            uint32_t fixed = atomic_load(&_test_dispatch);
            if (fixed) want = (fixed + quantum - 1) / quantum * quantum;
#endif
            LQSBSlot *s = idle.firstObject;
            [idle removeObjectAtIndex:0];
            s.want = (uint32_t)MIN(want, (uint64_t)MAX_TRIES);
            s.nth = nth++;
            uint32_t count = (uint32_t)MIN((uint64_t)s.want, req->to - at);
            BOOL started = twoPass
                               ? [self startTwoPass:s pass1:ps prep:psPrep pass2:ps2 job:job table:table base:at
                                              count:count run:run stride:stride candCap:DUAL52_CAND_CAP cap:cap
                                              group:group]
                               : [self start:s pipe:ps job:job table:table base:at count:count run:run stride:stride
                                         cap:cap group:group uniformGroups:dual52];
            if (!started) {
                /* Nothing committed for [at, ...): what is in flight below it still counts, then the rest goes to the
                 * CPU. */
                os_unfair_lock_lock(&_cfg);
                _stats.failures++;
                os_unfair_lock_unlock(&_cfg);
                [idle addObject:s];
                status = LQSB_UNAVAILABLE;
                stopping = YES;
                break;
            }
            [flight addObject:s];
            at += count;
        }
        if (flight.count == 0) break;
        LQSBSlot *s = flight.firstObject;
        [flight removeObjectAtIndex:0];
        [s.cb waitUntilCompleted];
        BOOL failed = s.cb.status != MTLCommandBufferStatusCompleted;
        BOOL refused = failed && [self refused:s.cb.error];
        uint32_t epoch = s.epoch;
        if (FAULT(LQSB_FAULT_GPU, s.nth)) failed = YES;
        if (FAULT(LQSB_FAULT_REFUSED, s.nth)) failed = refused = YES;
        if (FAULT(LQSB_FAULT_REFUSED_STALE, s.nth)) {
            /* A resume came after this one was committed. */
            [_idle lock];
            atomic_fetch_add(&_epoch, 1);
            atomic_store(&_paused, 0);
            [_idle unlock];
            failed = refused = YES;
        }
        if (failed) {
            if (refused) [self refusedAt:epoch];
            os_unfair_lock_lock(&_cfg);
            _stats.refusals++;
            os_unfair_lock_unlock(&_cfg);
            /* Refused by iOS: a stop at the cursor, resumed later. Any other error: the rest to the CPU. */
            status = refused ? LQSB_STOPPED : LQSB_UNAVAILABLE;
            stopping = YES;
            wipe_buffer(s.hits);
            s.cb = nil;
            [idle addObject:s];
            drop_flight();
            break;
        }
        double gpu = s.cb.GPUEndTime - s.cb.GPUStartTime;
        s.cb = nil;
        uint32_t c = *(const uint32_t *)s.cnt.contents;
        if (c > cap || n + c > req->hits_cap) {
            /* Too many candidates to hold: this dispatch goes to the CPU; what came after it is dropped. */
            os_unfair_lock_lock(&_cfg);
            _stats.overflows++;
            os_unfair_lock_unlock(&_cfg);
            status = LQSB_OVERFLOW;
            cpu_to = s.base + s.count;
            wipe_buffer(s.hits);
            [idle addObject:s];
            drop_flight();
            break;
        }
        memcpy(req->hits + n * LQSB_HIT_LEN, s.hits.contents, (size_t)c * LQSB_HIT_LEN);
        wipe(s.hits.contents, (size_t)c * LQSB_HIT_LEN);
        n += c;
        done_to = s.base + s.count;
        if (!probing) {
            os_unfair_lock_lock(&_cfg);
            _stats.gpu_seconds += gpu > 0 ? gpu : 0;
            _stats.dispatches++;
            _stats.tries += s.count;
            /* The rate this kernel runs at, from whole dispatches, moving at most twofold each time. */
            if (gpu > 0 && s.count == s.want) {
                double r = (double)s.count / gpu;
                rate = rate <= 0 ? r : r > 2 * rate ? 2 * rate : r < rate / 2 ? rate / 2 : r;
                _rates[name] = @(rate);
            }
            os_unfair_lock_unlock(&_cfg);
        }
        [idle addObject:s];
#ifdef LQSB_METAL_TESTING
        atomic_fetch_add(&_test_hits, c);
#endif
        if (req->progress) req->progress(req->control, s.count, c);
        if (!stopping && [self shouldStop:req]) stopping = YES;
        /* Serious: idle as long as the GPU worked. The stop test runs again before the next submission. */
        if (thermal >= 2 && gpu > 0 && !stopping && flight.count == 0) [NSThread sleepForTimeInterval:gpu];
    }

    out->n_hits = n;
    out->next = done_to;
    if (status == LQSB_OVERFLOW) {
        out->cpu_to = cpu_to;
    } else if (status == LQSB_DONE && done_to < req->to) {
        status = LQSB_STOPPED;
    }
    return status;
}

@end

static uint32_t engine_probe_scan(void *ctx, const LqsbScanRequest *req, LqsbScanResult *out) {
    LQSBMetalEngine *e = (__bridge LQSBMetalEngine *)ctx;
    return [e scan:req result:out probing:YES];
}

static uint32_t engine_scan(void *ctx, const LqsbScanRequest *req, LqsbScanResult *out) {
    LQSBMetalEngine *e = (__bridge LQSBMetalEngine *)ctx;
    return [e scan:req result:out];
}

static void engine_release(void *ctx) {
    (void)(__bridge_transfer LQSBMetalEngine *)ctx;
}

static LQSBMetalEngine *engine_of(LqsbMetal *m) {
    return m ? (__bridge LQSBMetalEngine *)m->engine : nil;
}

LqsbMetal *lqsb_metal_create(const char *metallib, char *err, size_t err_len) {
    @autoreleasepool {
        NSString *why = nil;
        LQSBMetalEngine *e = [[LQSBMetalEngine alloc] initWithMetallib:metallib error:&why];
        if (!e) {
            say(err, err_len, why ?: @"Metal unavailable");
            return NULL;
        }
        LqsbMetal *m = calloc(1, sizeof *m);
        if (!m) {
            say(err, err_len, @"out of memory");
            return NULL;
        }
        m->engine = (__bridge_retained void *)e;
        return m;
    }
}

int32_t lqsb_metal_probe(LqsbMetal *m, char *err, size_t err_len) {
    LQSBMetalEngine *e = engine_of(m);
    if (!e) return -1;
    @autoreleasepool {
        return [e probe:err length:err_len];
    }
}

int32_t lqsb_metal_register(LqsbMetal *m) {
    LQSBMetalEngine *e = engine_of(m);
    if (!e) return -1;
    if (!atomic_load(&e->_probed)) return -3;
    LqsbGpuBackend b = {
        .ctx = (__bridge_retained void *)e,
        .table_version = LQSB_KERNEL_ABI_VERSION,
        .abi_version = LQSB_HOST_ABI_VERSION,
        .scan = engine_scan,
        .release = engine_release,
    };
    int32_t r = lqsb_gpu_register(&b);
    if (r != 0) engine_release(b.ctx);
    return r;
}

int32_t lqsb_metal_pause(LqsbMetal *m, int paused) {
    LQSBMetalEngine *e = engine_of(m);
    if (!e) return 0;
    [e->_idle lock];
    int was = atomic_exchange(&e->_paused, paused ? 1 : 0);
    /* A resume starts a new epoch: refusals of command buffers committed before it no longer pause. */
    if (!paused) atomic_fetch_add(&e->_epoch, 1);
    [e->_idle unlock];
    return was;
}

int32_t lqsb_metal_paused(LqsbMetal *m) {
    LQSBMetalEngine *e = engine_of(m);
    return e ? atomic_load(&e->_paused) : 0;
}

int32_t lqsb_metal_drain(LqsbMetal *m, double timeout) {
    LQSBMetalEngine *e = engine_of(m);
    if (!e) return -1;
    [e->_idle lock];
    atomic_store(&e->_paused, 1);
    NSDate *until = [NSDate dateWithTimeIntervalSinceNow:timeout];
    while (e->_scans > 0 && [e->_idle waitUntilDate:until]) {
    }
    int32_t r = e->_scans > 0 ? LQSB_DRAIN_TIMEOUT : LQSB_DRAINED;
    [e->_idle unlock];
    return r;
}

void lqsb_metal_set_thermal(LqsbMetal *m, int state) {
    LQSBMetalEngine *e = engine_of(m);
    if (e) atomic_store(&e->_thermal, state);
}

void lqsb_metal_set_budget_ms(LqsbMetal *m, double ms) {
    LQSBMetalEngine *e = engine_of(m);
    if (!e || !(ms > 0)) return;
    os_unfair_lock_lock(&e->_cfg);
    e->_budget_ms = ms;
    os_unfair_lock_unlock(&e->_cfg);
}

void lqsb_metal_set_group(LqsbMetal *m, uint32_t threads) {
    LQSBMetalEngine *e = engine_of(m);
    if (!e || threads == 0) return;
    os_unfair_lock_lock(&e->_cfg);
    e->_group = threads;
    os_unfair_lock_unlock(&e->_cfg);
}

void lqsb_metal_set_dispatch_cap(LqsbMetal *m, uint32_t records) {
    LQSBMetalEngine *e = engine_of(m);
    if (!e || records == 0) return;
    os_unfair_lock_lock(&e->_cfg);
    e->_dispatch_cap = records;
    os_unfair_lock_unlock(&e->_cfg);
}

const char *lqsb_metal_device_name(LqsbMetal *m) {
    LQSBMetalEngine *e = engine_of(m);
    return e ? e->_name : "";
}

void lqsb_metal_stats(LqsbMetal *m, LqsbMetalStats *out) {
    LQSBMetalEngine *e = engine_of(m);
    if (!e || !out) return;
    os_unfair_lock_lock(&e->_cfg);
    *out = e->_stats;
    os_unfair_lock_unlock(&e->_cfg);
}

void lqsb_metal_release(LqsbMetal *m) {
    if (!m) return;
    void *engine = m->engine;
    m->engine = NULL;
    free(m);
    (void)(__bridge_transfer LQSBMetalEngine *)engine;
}

#ifdef LQSB_METAL_TESTING
void lqsb_metal_test_fault(LqsbMetal *m, uint32_t point, uint32_t after) {
    LQSBMetalEngine *e = engine_of(m);
    if (!e) return;
    atomic_store(&e->_fault_after, after);
    atomic_store(&e->_fault, point);
}

void lqsb_metal_test_dispatch(LqsbMetal *m, uint32_t tries) {
    LQSBMetalEngine *e = engine_of(m);
    if (e) atomic_store(&e->_test_dispatch, tries);
}

LqsbMetal *lqsb_metal_test_create_source(const char *source, char *err, size_t err_len) {
    @autoreleasepool {
        NSString *why = nil;
        LQSBMetalEngine *e = [[LQSBMetalEngine alloc] initWithMetallib:NULL source:source error:&why];
        if (!e) {
            say(err, err_len, why ?: @"Metal unavailable");
            return NULL;
        }
        LqsbMetal *m = calloc(1, sizeof *m);
        if (!m) {
            say(err, err_len, @"out of memory");
            return NULL;
        }
        m->engine = (__bridge_retained void *)e;
        return m;
    }
}

uint64_t lqsb_metal_test_hits(LqsbMetal *m) {
    LQSBMetalEngine *e = engine_of(m);
    return e ? (uint64_t)atomic_load(&e->_test_hits) : 0;
}
#endif
