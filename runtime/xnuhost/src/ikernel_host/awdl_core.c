// SPDX-License-Identifier: BSD-2-Clause-Patent
// Native adapter for the shared AWDL and Apple80211 cores.
#include "awdl_internal.h"
#include "awdl_apple80211.h"

#include <errno.h>
#include <stdlib.h>

struct native_awdl {
    struct awdl_core core;
    struct a80211_awdl control;
    struct awdl_tsf_clock clock;
    struct oneios_awdl_tsf_map tsf;
    void *ctx;
    uint8_t mac[6], air[6];
    uint64_t now;
};

extern int native_awdl_radio_start(void *, uint8_t [6]);
extern void native_awdl_radio_stop(void *);
extern void native_awdl_tune(void *, uint16_t);
extern int native_awdl_transmit(void *, const uint8_t *, size_t, uint16_t, uint64_t, int);
extern void native_awdl_deliver(void *, const uint8_t *, size_t);
extern void native_awdl_log(void *, const char *);

static int start(void *opaque)
{
    struct native_awdl *a = opaque;
    int error = native_awdl_radio_start(a->ctx, a->air);
    if (error)
        return error;
    oneios_awdl_tsf_map_reset(&a->tsf);
    awdl_core_set_addr(&a->core, a->air);
    switch_awdl_core_radio_ready(&a->core, 1);
    return 0;
}

static void stop(void *opaque)
{
    struct native_awdl *a = opaque;
    switch_awdl_core_radio_ready(&a->core, 0);
    native_awdl_radio_stop(a->ctx);
}

static int tx(void *opaque, const uint8_t *frame, size_t len, uint16_t freq, uint64_t stay, int no_ack)
{
    struct native_awdl *a = opaque;
    return native_awdl_transmit(a->ctx, frame, len, freq, stay > a->now ? stay - a->now : 0, no_ack);
}

static void deliver(void *opaque, const uint8_t *frame, size_t len)
{
    struct native_awdl *a = opaque;
    uint8_t eth[AWDL_MAX_FRAME];
    if (len > sizeof eth)
        return;
    memcpy(eth, frame, len);
    oneios_awdl_nat_rx(eth, len, a->mac, a->air);
    native_awdl_deliver(a->ctx, eth, len);
}

static void log_line(void *opaque, const char *line)
{
    struct native_awdl *a = opaque;
    native_awdl_log(a->ctx, line);
}

struct native_awdl *oneios_native_awdl_new(void *ctx, const uint8_t mac[6], uint16_t channels, uint16_t infra,
                                         const char country[2], uint64_t now)
{
    struct native_awdl *a = calloc(1, sizeof *a);
    if (!a)
        return NULL;
    a->ctx = ctx;
    a->now = now;
    memcpy(a->mac, mac, 6);
    struct awdl_config config;
    awdl_config_default(&config, mac);
    const struct awdl_host host = {
        .ctx = a, .tx = tx, .deliver = deliver, .log = log_line,
    };
    if (awdl_core_init(&a->core, &host, &config)) {
        free(a);
        return NULL;
    }
    const struct a80211_awdl_ops ops = {
        .ctx = a, .start = start, .stop = stop, .log = log_line,
    };
    const uint8_t caps[12] = {[4] = 1};
    a80211_awdl_init(&a->control, &a->core, &ops, "awdl0", "en0", caps);
    awdl_tsf_clock_anchor(&a->clock, now, now * 1000);
    awdl_core_set_country(&a->core, country);
    switch_awdl_core_set_channels(&a->core, channels, now);
    awdl_core_set_infra(&a->core, infra, now);
    return a;
}

void oneios_native_awdl_free(struct native_awdl *a)
{
    awdl_core_stop(&a->core);
    stop(a);
    free(a);
}

int oneios_native_awdl_request(struct native_awdl *a, int parent, int set, int32_t type, int32_t *val,
                              uint8_t *data, uint32_t *len, uint32_t capacity, uint64_t now)
{
    a->now = now;
    if (parent && type == A80211_IOC_VIRTUAL_IF_STATE && set)
        return switch_a80211_awdl_parent_state(&a->control, data, *len);
    return a80211_awdl_request(&a->control, set, type, val, data, len, capacity, now);
}

void oneios_native_awdl_infra(struct native_awdl *a, uint16_t freq, uint64_t now)
{
    a->now = now;
    awdl_core_set_infra(&a->core, freq, now);
}

uint64_t oneios_native_awdl_timer(struct native_awdl *a, uint64_t now)
{
    a->now = now;
    if (switch_awdl_core_ready(&a->core))
        native_awdl_tune(a->ctx, awdl_chan_freq(awdl_core_channel_at(&a->core, now)));
    return awdl_core_timer(&a->core, now);
}

void oneios_native_awdl_output(struct native_awdl *a, uint8_t *eth, size_t len, uint64_t now)
{
    a->now = now;
    oneios_awdl_nat_tx(eth, len, a->mac, a->air);
    awdl_core_output(&a->core, eth, len, now);
}

void oneios_native_awdl_rx(struct native_awdl *a, const uint8_t *frame, size_t len, uint64_t tsf, uint16_t freq,
                          int8_t rssi, uint64_t now)
{
    a->now = now;
    uint64_t local = tsf ? oneios_awdl_tsf_map_sample(&a->tsf, &a->clock, tsf, now * 1000) : now;
    const struct awdl_rx_meta meta = {.tsf = local, .freq_mhz = freq, .rssi = rssi};
    awdl_core_rx(&a->core, frame, len, &meta);
}

void oneios_native_awdl_done(struct native_awdl *a, uint16_t token, int outcome, uint64_t now)
{
    a->now = now;
    switch_awdl_core_tx_done(&a->core, token, (enum switch_awdl_tx_outcome)outcome, now, now);
}
