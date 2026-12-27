# The Rust core finds these by name.
-keep class com.rainchan.simplevpn.TunnelCore { native <methods>; }
-keep interface com.rainchan.simplevpn.TunnelCore$Callbacks { *; }
-keepclassmembers class * implements com.rainchan.simplevpn.TunnelCore$Callbacks {
    void onStatus(java.lang.String);
    void onProfile(java.lang.String);
    boolean protect(int);
}
