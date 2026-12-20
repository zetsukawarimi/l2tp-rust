package com.l2tpv3.android

/** JNI bridge to the Rust core (libl2tpv3_android.so). */
object NativeBridge {
    init {
        System.loadLibrary("l2tpv3_android")
    }

    /**
     * Hand the VPN TUN fd over to the Rust engine and initiate the tunnel.
     *
     * @param fd the TUN file descriptor returned by VpnService.Builder.establish()
     * @param serverHost server hostname/IP
     * @param serverPort server UDP port (default 1701)
     * @param localIp    this side's IPv4 address inside the tunnel (e.g. "10.0.0.2")
     * @param localMac   this side's MAC (e.g. "02:00:00:00:00:02")
     * @return true if the tunnel was started
     */
    @JvmStatic
    external fun startTunnel(
        fd: Int,
        serverHost: String,
        serverPort: Int,
        localIp: String,
        localMac: String
    ): Boolean

    @JvmStatic
    external fun stopTunnel()

    @JvmStatic
    external fun isRunning(): Boolean
}
