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
    boolean hasBootstrap();
    boolean importBootstrap(String text);
    String probe(int maxSeconds);
    String logs();
    boolean startOnBoot();
    boolean powerSaving();
    void updateSettings(boolean startOnBoot, boolean powerSaving);
}
