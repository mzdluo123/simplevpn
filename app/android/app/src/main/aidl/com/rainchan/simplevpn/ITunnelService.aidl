package com.rainchan.simplevpn;

import com.rainchan.simplevpn.ITunnelCallback;

/**
 * Calls from the interface into the tunnel process. Results are the core's JSON. Calls other
 * than status() and the settings block and must not run on the main thread.
 */
interface ITunnelService {
    void register(ITunnelCallback callback);
    void unregister(ITunnelCallback callback);
    String status();
    /** Returns null on success, else the core's error object. */
    String login(String username, String password, String deviceName, String replaceDevice);
    void logout();
    /** {"selected": "<id>", "servers": [{"id": "…", "name": "…", "address": "…", "username": "…"}]} */
    String servers();
    /** Returns the ID, or null if the link is malformed. */
    String addServer(String bootstrap);
    /** Without a name if it is null. */
    void renameServer(String id, String name);
    void selectServer(String id);
    void removeServer(String id);
    String probe(int maxSeconds);
    String logs();
    boolean startOnBoot();
    boolean powerSaving();
    void updateSettings(boolean startOnBoot, boolean powerSaving);
}
