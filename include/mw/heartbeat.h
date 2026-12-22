#ifndef MW_HEARTBEAT_H
#define MW_HEARTBEAT_H

#include <stdint.h>

/* Process-wide progress heartbeat singleton for the daemon watchdog. Main
 * loop passes and blocking network helpers tick it; the watchdog keepalive
 * thread sends WATCHDOG=1 only while the heartbeat is fresh, so a true hang
 * still stops keepalives. Thread-safe; callers in other processes (CLI/UI)
 * may call it harmlessly. */
void mw_hb_tick(void);

/* Milliseconds since the last tick on CLOCK_MONOTONIC, or -1 when never
 * ticked / clock failed. */
int64_t mw_hb_age_ms(void);

#endif /* MW_HEARTBEAT_H */
