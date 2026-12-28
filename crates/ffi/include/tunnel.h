/* C interface of the tunnel core.
 *
 * One process holds at most one tunnel. All functions may be called from any thread, but not
 * from inside a callback. Strings are UTF-8. Returned strings are freed with tunnel_free().
 */
#ifndef TUNNEL_H
#define TUNNEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Kinds of event passed to on_event. */
#define TUNNEL_EVENT_STATUS 0  /* json is what tunnel_status() returns */
#define TUNNEL_EVENT_PROFILE 1 /* json is a new profile; store it encrypted */

/* Network types for tunnel_set_network. */
#define TUNNEL_NETWORK_OTHER 0
#define TUNNEL_NETWORK_WIFI 1
#define TUNNEL_NETWORK_CELLULAR 2

/* Result codes. */
#define TUNNEL_OK 0
#define TUNNEL_NOT_SIGNED_IN 1 /* missing or unusable profile */
#define TUNNEL_UNREACHABLE 2
#define TUNNEL_INTERNAL 3

/* Callbacks run on the core's threads, must not block, and must stay valid until tunnel_stop()
 * returns. Any of them may be NULL. */
typedef struct {
    void *context;
    /* An IP packet for the applications. NULL if tunnel_attach_fd() is used. */
    void (*write_packet)(void *context, const uint8_t *packet, size_t length);
    void (*on_event)(void *context, int32_t kind, const char *json);
    /* Called before an outer socket connects, to keep it out of the tunnel. */
    bool (*protect)(void *context, int32_t fd);
} TunnelCallbacks;

/* config: {"profile": <from tunnel_login>, "app_version": "1.0.0",
 *          "mtu": 8500, "low_memory": false}
 * Replaces a running tunnel. */
int32_t tunnel_start(const char *config, const TunnelCallbacks *callbacks);
void tunnel_stop(void);

/* Android: hands over the TUN descriptor, including its ownership. */
int32_t tunnel_attach_fd(int32_t fd);

/* Apple platforms: one IP packet from the applications. */
void tunnel_input(const uint8_t *packet, size_t length);

/* Closes all outer connections; without a network, all attempts and timers pause. */
void tunnel_set_network(bool available, int32_t type);

/* Screen on or off. While off, small writes are batched. */
void tunnel_set_interactive(bool on);

/* {"state": "signedOut|disconnected|connecting|connected|waitingNetwork|failed",
 *  "errorCode": null, "username": "…", "connectedAtMs": 0, "rxBytes": 0, "txBytes": 0}
 * NULL while no tunnel is running. */
char *tunnel_status(void);

/* Generates a device key and signs in. Blocks. device: {"name": "…", "platform": "ios",
 * "replace": "<device id>"}, where replace is optional. Only callbacks->protect is used.
 * Returns {"profile": {…}} or {"error": {"code": "…", "devices": […], "retryAfter": 30}}. */
char *tunnel_login(const char *bootstrap, const char *username, const char *password,
                   const char *device, const TunnelCallbacks *callbacks);

/* Removes the device of config, which is as in tunnel_start, on its server. Stops the tunnel if it
 * belongs to that device; a tunnel to another server keeps running. Blocks for up to ten seconds.
 * The caller deletes the stored profile whatever the result. */
int32_t tunnel_logout(const char *config, const TunnelCallbacks *callbacks);

/* Measures how long idle connections survive and reports it to the server. Blocks for up to
 * max_seconds plus 10. Returns [{"idleSeconds": 30, "alive": true}] or {"error": {…}}. */
char *tunnel_probe(uint16_t max_seconds);

/* Checks a bootstrap link and returns its JSON form, or NULL if it is malformed. */
char *tunnel_parse_bootstrap(const char *text);

/* Recent log lines, free of keys, passwords, domains and target addresses. */
char *tunnel_log(void);

void tunnel_free(char *text);

#ifdef __cplusplus
}
#endif

#endif
