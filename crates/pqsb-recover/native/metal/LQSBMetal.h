/* LQSBMetal.h: the Metal backend of the Quantum Vault search (docs/business-logic/quantum-vault-gpu.md).
 *
 * The engine compiles the kernel (crates/lygos-qsb/metal/search.metal, from a metallib or from the source the Rust
 * library carries), checks that it reads the table layout Rust writes, and registers itself with Rust through
 * lqsb_gpu.h. From then on Rust's search calls it with job bytes; the engine never hands them to anyone else.
 *
 * The app's Swift module drives the rest: lqsb_metal_probe and lqsb_metal_register once the app is in front,
 * lqsb_metal_drain when it is about to leave the foreground (iOS refuses GPU work from the background),
 * lqsb_metal_pause(e, 0) when it is back, lqsb_metal_set_thermal on every thermal state change. The macOS harness
 * (tools/lygos-qsb-metal) calls the same functions.
 *
 * Every function is safe to call from any thread while the engine lives; scans may overlap. */
#ifndef LQSB_METAL_H
#define LQSB_METAL_H

#include <stddef.h>
#include <stdint.h>

#include "lqsb_gpu.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct LqsbMetal LqsbMetal;

typedef struct {
    uint64_t tries;          /* tries the GPU completed */
    uint64_t dispatches;     /* command buffers completed */
    uint64_t overflows;      /* dispatches whose candidates overflowed */
    uint64_t refusals;       /* command buffers that failed */
    double gpu_seconds;      /* GPU time of those command buffers */
    double compile_seconds;  /* time to load or compile the kernel */
    uint64_t failures;       /* dispatches that could not be set up (buffers, command buffer, encoder) */
} LqsbMetalStats;

/* A new engine, or NULL (no Metal device or queue, or the kernel failed to build); then `err` says why and the search
 * stays on the CPU. `metallib` may be NULL: the source is compiled then. Creating submits no GPU work: the kernel's
 * table version is checked by lqsb_metal_probe, while the app is in front. The engine starts unpaused. */
LqsbMetal *lqsb_metal_create(const char *metallib, char *err, size_t err_len);

/* Run the table version kernel and compare it with Rust's. 0: it matches, the engine may be registered; 1: not now (the
 * engine is paused, or iOS refused GPU work), try again once the app is in front; -1: it does not match or the GPU
 * failed (`err` says why), the search stays on the CPU. */
int32_t lqsb_metal_probe(LqsbMetal *e, char *err, size_t err_len);

/* Hand the engine to Rust (lqsb_gpu_register). Rust holds a reference until it lets go. 0 on success; -3 before a
 * successful probe. */
int32_t lqsb_metal_register(LqsbMetal *e);

/* Pause (1) or resume (0); returns whether the engine was paused before. Paused, a running scan submits nothing more,
 * waits for its dispatches in flight and returns LQSB_STOPPED with its cursor; a new scan returns at once. Resuming
 * also clears a pause the engine took itself when iOS refused a command buffer (see lqsb_metal_paused). */
int32_t lqsb_metal_pause(LqsbMetal *e, int paused);

/* Whether the engine is paused: by lqsb_metal_pause or lqsb_metal_drain, or by itself when iOS refused a command
 * buffer submitted since the last resume (the app is leaving the foreground). The one source of truth. */
int32_t lqsb_metal_paused(LqsbMetal *e);

#define LQSB_DRAINED 0
#define LQSB_DRAIN_TIMEOUT 1

/* Pause, then wait up to `timeout` seconds until no scan of this engine is running (every scan has waited for its own
 * command buffers). LQSB_DRAINED when none is, LQSB_DRAIN_TIMEOUT when one still is: GPU work may still be in flight,
 * and the pause stays set. -1 without an engine. Each scan returns its own cursor to Rust. */
int32_t lqsb_metal_drain(LqsbMetal *e, double timeout);

/* NSProcessInfoThermalState: 0 nominal, 1 fair, 2 serious (one dispatch in flight, each a quarter of the budget, and
 * the GPU idles as long as it worked: half duty), 3 critical (the search stops, as on pause, until the state falls). */
void lqsb_metal_set_thermal(LqsbMetal *e, int state);

/* The GPU time one dispatch aims for, in milliseconds (default 20). Read at every dispatch. */
void lqsb_metal_set_budget_ms(LqsbMetal *e, double ms);

/* Threads a threadgroup (default 256 for nonces, capped at 64 for subsets; the pipeline's maximum caps it). Read when
 * a scan starts. */
void lqsb_metal_set_group(LqsbMetal *e, uint32_t threads);

/* Candidate records one dispatch may hold (default 4096); tests set it small. Read when a scan starts. */
void lqsb_metal_set_dispatch_cap(LqsbMetal *e, uint32_t records);

/* The device's name (static for the engine's life). */
const char *lqsb_metal_device_name(LqsbMetal *e);

void lqsb_metal_stats(LqsbMetal *e, LqsbMetalStats *out);

/* Drop the caller's reference (Rust may still hold one while registered). */
void lqsb_metal_release(LqsbMetal *e);

#ifdef LQSB_METAL_TESTING
/* Test builds only (the macOS harness): make the engine fail at `point` from its `after`-th dispatch on, counted per
 * scan; 0 clears it. */
#define LQSB_FAULT_COUNTER 1      /* a scan's counter buffers cannot be allocated */
#define LQSB_FAULT_HITS 2         /* a scan's hit buffers cannot be allocated */
#define LQSB_FAULT_COMMAND 3      /* no command buffer */
#define LQSB_FAULT_ENCODER 4      /* no compute encoder */
#define LQSB_FAULT_GPU 5          /* the command buffer completes with an error */
#define LQSB_FAULT_REFUSED 6      /* iOS refuses the command buffer (NotPermitted) */
#define LQSB_FAULT_REFUSED_STALE 7 /* refused, but submitted before a resume that came meanwhile */
void lqsb_metal_test_fault(LqsbMetal *e, uint32_t point, uint32_t after);
/* Test builds only: every dispatch `tries` long (rounded to whole threadgroups) whatever the budget; 0 clears it. */
void lqsb_metal_test_dispatch(LqsbMetal *e, uint32_t tries);
/* Test builds only: create an engine from custom Metal source (e.g. a stale pre-stride v3 kernel) without touching
 * Rust's embedded source. */
LqsbMetal *lqsb_metal_test_create_source(const char *source, char *err, size_t err_len);
/* Test builds only: total candidate records produced by completed GPU dispatches. */
uint64_t lqsb_metal_test_hits(LqsbMetal *e);
#endif

#ifdef __cplusplus
}
#endif

#endif
