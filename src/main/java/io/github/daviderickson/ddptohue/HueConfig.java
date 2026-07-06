package io.github.daviderickson.ddptohue;

import java.io.FileInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Configuration loaded from a .properties file.
 *
 * Required keys:
 *   bridge.ip          — LAN IP of the Hue bridge
 *   bridge.username    — Hue application key (the "username" from API registration)
 *   bridge.clientkey   — Client key hex string (returned alongside username on creation)
 *   entertainment.group.id — Entertainment group ID (numeric, from CLIP v1 /groups)
 *
 * Optional keys:
 *   dtls.implementation — "java" (default) or "bouncycastle"
 *   ddp.ip   — local IP address to listen on (default: 0.0.0.0, all interfaces)
 *   ddp.port — UDP port to listen on (default: 4048)
 *
 * Channel mapping (at least one required):
 *   channel.<N>=<ddpPixelIndex>
 *   e.g. channel.0=0  maps Hue channel 0 to DDP pixel 0 (bytes 0-2 in the stream)
 *        channel.1=3  maps Hue channel 1 to DDP pixel 3 (bytes 9-11)
 */
public class HueConfig {

    public enum DtlsImplementation { SCANDIUM, BOUNCYCASTLE }

    public record ChannelMapping(int hueChannel, int ddpPixelIndex) {}

    private static final int DEFAULT_DDP_PORT = 4048;
    private static final String DEFAULT_DDP_IP = "0.0.0.0";

    private final String bridgeIp;
    private final String username;
    private final byte[] clientKey;
    private final String entertainmentGroupId;
    private final List<ChannelMapping> channelMappings;
    private final DtlsImplementation dtlsImplementation;
    private final InetAddress ddpAddress;
    private final int ddpPort;

    private HueConfig(String bridgeIp, String username, byte[] clientKey,
                      String entertainmentGroupId, List<ChannelMapping> channelMappings,
                      DtlsImplementation dtlsImplementation, InetAddress ddpAddress, int ddpPort) {
        this.bridgeIp             = bridgeIp;
        this.username             = username;
        this.clientKey            = clientKey;
        this.entertainmentGroupId = entertainmentGroupId;
        this.channelMappings      = channelMappings;
        this.dtlsImplementation   = dtlsImplementation;
        this.ddpAddress           = ddpAddress;
        this.ddpPort              = ddpPort;
    }

    public static HueConfig load(String path) throws IOException {
        Properties p = new Properties();
        try (FileInputStream fis = new FileInputStream(path)) {
            p.load(fis);
        }

        String bridgeIp     = require(p, "bridge.ip");
        String username     = require(p, "bridge.username");
        String clientKeyHex = require(p, "bridge.clientkey");
        String groupId      = require(p, "entertainment.group.id");

        byte[] clientKey = hexToBytes(clientKeyHex);

        String dtlsImpl = p.getProperty("dtls.implementation", "scandium").trim().toLowerCase();
        DtlsImplementation dtlsImplementation = switch (dtlsImpl) {
            case "bouncycastle", "bc" -> DtlsImplementation.BOUNCYCASTLE;
            case "scandium"           -> DtlsImplementation.SCANDIUM;
            default -> throw new IllegalArgumentException(
                    "Unknown dtls.implementation value: '" + dtlsImpl + "' (expected 'scandium' or 'bouncycastle')");
        };

        String ddpIpStr = p.getProperty("ddp.ip", DEFAULT_DDP_IP).trim();
        InetAddress ddpAddress;
        try {
            ddpAddress = InetAddress.getByName(ddpIpStr);
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("Invalid ddp.ip address: '" + ddpIpStr + "'");
        }

        int ddpPort = DEFAULT_DDP_PORT;
        String ddpPortStr = p.getProperty("ddp.port");
        if (ddpPortStr != null && !ddpPortStr.isBlank()) {
            try {
                ddpPort = Integer.parseInt(ddpPortStr.trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid ddp.port value: '" + ddpPortStr.trim() + "'");
            }
            if (ddpPort < 1 || ddpPort > 65535) {
                throw new IllegalArgumentException("ddp.port must be between 1 and 65535");
            }
        }

        List<ChannelMapping> mappings = new ArrayList<>();
        for (String key : p.stringPropertyNames()) {
            if (key.startsWith("channel.")) {
                int hueChannel = Integer.parseInt(key.substring("channel.".length()));
                int ddpPixel   = Integer.parseInt(p.getProperty(key).trim());
                mappings.add(new ChannelMapping(hueChannel, ddpPixel));
            }
        }
        if (mappings.isEmpty()) {
            throw new IllegalArgumentException("No channel mappings defined in config (channel.<N>=<ddpPixelIndex>)");
        }

        return new HueConfig(bridgeIp, username, clientKey, groupId, mappings, dtlsImplementation, ddpAddress, ddpPort);
    }

    private static String require(Properties p, String key) {
        String v = p.getProperty(key);
        if (v == null || v.isBlank()) throw new IllegalArgumentException("Missing required config key: " + key);
        return v.trim();
    }

    private static byte[] hexToBytes(String hex) {
        hex = hex.trim().replaceAll("\\s", "");
        if (hex.length() % 2 != 0) throw new IllegalArgumentException("Invalid hex string for clientkey");
        byte[] result = new byte[hex.length() / 2];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return result;
    }

    public String getBridgeIp()             { return bridgeIp; }
    public String getUsername()             { return username; }
    public byte[] getClientKey()            { return clientKey; }
    public String getEntertainmentGroupId() { return entertainmentGroupId; }
    public List<ChannelMapping> getChannelMappings() { return channelMappings; }
    public DtlsImplementation getDtlsImplementation() { return dtlsImplementation; }
    public InetAddress getDdpAddress()      { return ddpAddress; }
    public int getDdpPort()                 { return ddpPort; }
}
