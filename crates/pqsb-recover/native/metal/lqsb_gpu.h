/* lqsb_gpu.h: the C ABI between lygos-qsb (Rust, inside the app's wallet library) and a GPU backend linked beside it.
 * Mirrors crates/lygos-qsb/src/gpu/ffi.rs field for field; docs/business-logic/quantum-vault-gpu.md has the design.
 *
 * The backend registers once from native code (lqsb_gpu_register). Rust's search then calls `scan` on its own
 * thread with the job bytes, the GPU table and a buffer for hit records: Rust's memory, valid for the call only.
 * Neither buffer ever reaches JavaScript. The backend must zero every copy it makes once its command buffers
 * complete, and must not keep the pointers after `scan` returns.
 *
 * Contract for `scan`:
 *   - scan [from, to) of the job; write each candidate as a 24-byte record (index: u64, kid: u32, mode: u32, tag: u64,
 *     little-endian; the tag is the job's, its bytes 16 .. 24) into hits, at most hits_cap of them; set n_hits;
 *   - call stop(control) between dispatches and stop submitting when it returns non-zero; call progress(control, tries,
 *     hits) after each completed dispatch with the tries it made and the candidates it produced (then poll stop again
 *     before submitting more, so first-hit scans stop immediately once a completed dispatch finds candidates);
 *   - return LQSB_DONE with next = to; LQSB_STOPPED with next = the first index not scanned (a cancel, or the app
 *     leaving the foreground); LQSB_OVERFLOW when a dispatch found more candidates than it could hold, with next = that
 *     dispatch's first index and cpu_to = its end (Rust scans that range on the CPU and calls again from cpu_to);
 *     LQSB_UNAVAILABLE when the GPU cannot run, with next = the first index not scanned;
 *   - every record must be a candidate in [from, next); Rust checks each one again and drops any that is not;
 *   - an answer that does not add up (an unknown status, next outside [from, to], DONE with next != to, OVERFLOW
 *     without from <= next < cpu_to <= to, more records than hits_cap) is thrown away whole: its records are dropped
 *     and Rust scans all of [from, to) on the CPU;
 *   - `reserved` must be zero. */
#ifndef LQSB_GPU_H
#define LQSB_GPU_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LQSB_DONE 0u
#define LQSB_STOPPED 1u
#define LQSB_OVERFLOW 2u
#define LQSB_UNAVAILABLE 3u
#define LQSB_HIT_LEN 24u
/* Non-zero host C ABI tag required in LqsbGpuBackend.abi_version (covers the 3-argument progress callback).
 * Pre-v4 hosts set this 4-byte field (`reserved`) to 0 and are refused by v4 Rust at registration. */
#define LQSB_HOST_ABI_VERSION 4u

typedef struct {
    const uint8_t *job;
    size_t job_len;
    const uint8_t *table;
    size_t table_len;
    uint32_t mode;
    uint32_t per_thread;
    uint64_t from;
    uint64_t to;
    uint8_t *hits;
    size_t hits_cap;
    const void *control;
    uint8_t (*stop)(const void *control);
    void (*progress)(const void *control, uint64_t tries, uint64_t hits);
} LqsbScanRequest;

typedef struct {
    uint32_t status;
    uint32_t reserved;
    uint64_t n_hits;
    uint64_t next;
    uint64_t cpu_to;
} LqsbScanResult;

typedef struct {
    void *ctx;
    uint32_t table_version;
    uint32_t abi_version; /* must be LQSB_HOST_ABI_VERSION (non-zero; v3 hosts sent 0 and are refused) */
    uint32_t (*scan)(void *ctx, const LqsbScanRequest *request, LqsbScanResult *result);
    void (*release)(void *ctx);
} LqsbGpuBackend;

/* Exported by the Rust library. */
int32_t lqsb_gpu_register(const LqsbGpuBackend *backend);
/* Run a backend on a fixed job of modes 1, 2, 3 and 5 (4 is retired) and compare with the CPU, before registering it:
 * 0 when every answer agrees. Blocks for the dispatches and never calls release. */
int32_t lqsb_gpu_check(const LqsbGpuBackend *backend);
void lqsb_gpu_unregister(void);
/* NSProcessInfoThermalState (0 nominal .. 3 critical), for the CPU side of the search: serious halves its duty,
 * critical stops it as a pause does. */
void lqsb_gpu_set_thermal(uint32_t state);
uint32_t lqsb_gpu_table_version(void);
const uint8_t *lqsb_metal_source(size_t *len);

#ifdef __cplusplus
}
#endif

#endif
