/*
 * Test/simulation extensions to hal.h.
 *
 * The mock backend is single-threaded and process-global: one fake clock, one
 * RNG stream, a small in-memory UDP network and two in-memory audio devices.
 * Call hal_sim_reset() before each test; it invalidates all previously opened
 * HAL handles. These functions are test-only and must never be part of the
 * Symbian backend.
 */

#ifndef TGVOIP_HAL_SIM_H
#define TGVOIP_HAL_SIM_H

#include "hal.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Reset clock, RNG, UDP endpoints, audio devices and arena-independent state. */
void hal_sim_reset(void);

/* Fake monotonic clock. */
void hal_sim_set_now_ms(hal_u32 now_ms);
void hal_sim_advance_ms(hal_u32 delta_ms);

/*
 * RNG modes. Fill mode returns the same byte for every byte (used to match
 * gotd's fixed byteReader DH vectors). Seed mode is a deterministic xorshift32
 * stream intended for DTLS/handshake loopback tests only.
 */
void hal_sim_random_fill(hal_u8 value);
void hal_sim_random_seed(hal_u32 seed);

/* Test-side helpers for the fake UDP network. */
int hal_sim_udp_addr(const hal_udp *sock, hal_addr *out);

/*
 * Audio device simulation. Device capture goes through push_mic; the engine
 * drains it with hal_audio_mic_read(). The engine fills playback with
 * hal_audio_spk_write(); the test drains it with pop_spk().
 */
int hal_sim_audio_push_mic(hal_audio *audio, const hal_s16 *frame);
int hal_sim_audio_pop_spk(hal_audio *audio, hal_s16 *frame);

/* Number of SIM frames of 20 ms currently queued, for assertions/diagnostics. */
hal_u32 hal_sim_audio_mic_frames(const hal_audio *audio);
hal_u32 hal_sim_audio_spk_frames(const hal_audio *audio);

#ifdef __cplusplus
}
#endif

#endif /* TGVOIP_HAL_SIM_H */
