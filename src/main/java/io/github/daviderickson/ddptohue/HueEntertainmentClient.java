package io.github.daviderickson.ddptohue;

import org.bouncycastle.tls.*;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.List;

/**
 * Manages the Hue Entertainment API streaming session.
 *
 * Flow:
 *  1. enableStreaming()  — PUT to CLIP v1 REST API to activate the entertainment group
 *  2. connect()         — open DTLS/PSK socket to bridge:2100
 *  3. sendLightData()   — called per DDP packet; builds and sends the Hue stream packet
 *  4. close()           — disables streaming and closes the DTLS socket
 *
 * Hue Entertainment stream packet format (RGB color space):
 *   [0-8]   "HueStream" ASCII
 *   [9]     0x02  major version (v2 Entertainment API)
 *   [10]    0x00  minor version
 *   [11]    sequence number (0-255 wrapping)
 *   [12-13] 0x00 0x00  reserved
 *   [14]    0x00  color space = RGB
 *   [15]    0x00  reserved
 *   [16-51] entertainment configuration UUID as ASCII (36 bytes)
 *   then for each channel (7 bytes each):
 *     [0]   channel ID
 *     [1-2] R (16-bit big-endian, 0-65535)
 *     [3-4] G
 *     [5-6] B
 */
public class HueEntertainmentClient implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(HueEntertainmentClient.class);

    private static final int HUE_STREAM_PORT   = 2100;
    private static final byte[] STREAM_HEADER  = "HueStream".getBytes();
    private static final int FIXED_HEADER_LEN  = 16;
    private static final int CONFIG_UUID_LEN   = 36; // UUID as ASCII (36 chars)
    private static final int BASE_HEADER_LEN   = FIXED_HEADER_LEN + CONFIG_UUID_LEN; // 52
    private static final int BYTES_PER_CHANNEL = 7;

    // HttpsURLConnection lets us set a HostnameVerifier directly, which reliably
    // bypasses SAN/hostname checking for the Hue bridge's self-signed cert.
    @SuppressWarnings("java:S4830")
    private static final SSLSocketFactory TRUST_ALL_FACTORY;
    private static final HostnameVerifier TRUST_ALL_VERIFIER = (host, session) -> true;

    static {
        try {
            TrustManager[] trustAll = new TrustManager[]{
                new X509TrustManager() {
                    public X509Certificate[] getAcceptedIssuers()                            { return new X509Certificate[0]; }
                    public void checkClientTrusted(X509Certificate[] c, String a)            {}
                    public void checkServerTrusted(X509Certificate[] c, String a)            {}
                }
            };
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, trustAll, new SecureRandom());
            TRUST_ALL_FACTORY = sc.getSocketFactory();
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private final HueConfig config;
    private final byte[] configUuidBytes;
    private DatagramSocket socket;
    private DTLSTransport dtlsTransport;
    private byte sequenceNumber = 0;

    public HueEntertainmentClient(HueConfig config) {
        this.config          = config;
        this.configUuidBytes = config.getEntertainmentGroupId()
                .getBytes(StandardCharsets.US_ASCII);
        if (configUuidBytes.length != CONFIG_UUID_LEN) {
            throw new IllegalArgumentException(
                    "entertainment.group.id must be a 36-character UUID, got: " + config.getEntertainmentGroupId());
        }
    }

    /** Calls the Hue CLIP v2 API to activate streaming on the entertainment configuration. */
    public void enableStreaming() throws Exception {
        String url = "https://" + config.getBridgeIp()
                + "/clip/v2/resource/entertainment_configuration/"
                + config.getEntertainmentGroupId();
        HttpsURLConnection conn = openHttps(url);
        conn.setRequestMethod("PUT");
        conn.setRequestProperty("Content-Type", "application/json");
        conn.setRequestProperty("hue-application-key", config.getUsername());
        conn.setDoOutput(true);
        try (OutputStream os = conn.getOutputStream()) {
            os.write("{\"action\":\"start\"}".getBytes(StandardCharsets.UTF_8));
        }
        int status = conn.getResponseCode();
        if (status != 200) {
            try (InputStream es = conn.getErrorStream()) {
                String body = es != null ? new String(es.readAllBytes(), StandardCharsets.UTF_8) : "";
                throw new IOException("Failed to enable Hue streaming: HTTP " + status + " — " + body);
            }
        }
        log.info("Hue streaming enabled on entertainment configuration {}", config.getEntertainmentGroupId());
    }

    /** Establishes the DTLS/PSK connection to the bridge on port 2100. */
    public void connect() throws IOException {
        socket = new DatagramSocket();
        socket.connect(InetAddress.getByName(config.getBridgeIp()), HUE_STREAM_PORT);

        TlsPSKIdentity pskIdentity = new BasicTlsPSKIdentity(
                config.getUsername().getBytes(),
                config.getClientKey());

        HueDTLSClient dtlsClient = new HueDTLSClient(pskIdentity);
        DTLSClientProtocol protocol = new DTLSClientProtocol();
        UDPTransport transport = new UDPTransport(socket, 1400);
        dtlsTransport = protocol.connect(dtlsClient, transport);
        log.info("DTLS connection established to {}:{}", config.getBridgeIp(), HUE_STREAM_PORT);
    }

    /**
     * Extracts RGB values for each mapped Hue channel from the DDP packet and
     * sends a single Hue Entertainment stream packet.
     *
     * DDP pixel data is packed as sequential R,G,B bytes, so pixel N starts at
     * byte offset N*3 within the data payload (adjusted by the DDP offset field).
     */
    public void sendLightData(DDPPacket ddp, List<HueConfig.ChannelMapping> mappings) throws IOException {
        if (dtlsTransport == null) throw new IllegalStateException("Not connected");

        byte[] ddpData   = ddp.getData();
        long   ddpOffset = ddp.getOffset();

        int packetLen  = BASE_HEADER_LEN + mappings.size() * BYTES_PER_CHANNEL;
        byte[] packet  = new byte[packetLen];

        System.arraycopy(STREAM_HEADER, 0, packet, 0, STREAM_HEADER.length);
        packet[9]  = 0x02;
        packet[10] = 0x00;
        packet[11] = sequenceNumber++;
        packet[12] = 0x00;
        packet[13] = 0x00;
        packet[14] = 0x00; // color space: RGB
        packet[15] = 0x00;
        System.arraycopy(configUuidBytes, 0, packet, FIXED_HEADER_LEN, CONFIG_UUID_LEN);

        int pos = BASE_HEADER_LEN;
        for (HueConfig.ChannelMapping mapping : mappings) {
            int byteIndex = mapping.ddpPixelIndex() * 3 - (int) ddpOffset;
            int r = 0, g = 0, b = 0;
            if (byteIndex >= 0 && byteIndex + 2 < ddpData.length) {
                r = ddpData[byteIndex]     & 0xFF;
                g = ddpData[byteIndex + 1] & 0xFF;
                b = ddpData[byteIndex + 2] & 0xFF;
            }
            // Scale 8-bit (0-255) → 16-bit (0-65535) by repeating the byte in both halves
            int r16 = (r << 8) | r;
            int g16 = (g << 8) | g;
            int b16 = (b << 8) | b;

            packet[pos]     = (byte) mapping.hueChannel();
            packet[pos + 1] = (byte)(r16 >> 8);
            packet[pos + 2] = (byte)(r16 & 0xFF);
            packet[pos + 3] = (byte)(g16 >> 8);
            packet[pos + 4] = (byte)(g16 & 0xFF);
            packet[pos + 5] = (byte)(b16 >> 8);
            packet[pos + 6] = (byte)(b16 & 0xFF);
            pos += BYTES_PER_CHANNEL;
        }

        dtlsTransport.send(packet, 0, packet.length);
    }

    @Override
    public void close() {
        try { disableStreaming(); } catch (Exception ignored) {}
        if (dtlsTransport != null) {
            try { dtlsTransport.close(); } catch (IOException ignored) {}
        }
        if (socket != null && !socket.isClosed()) {
            socket.close();
        }
    }

    private void disableStreaming() throws Exception {
        String url = "https://" + config.getBridgeIp()
                + "/clip/v2/resource/entertainment_configuration/"
                + config.getEntertainmentGroupId();
        HttpsURLConnection conn = openHttps(url);
        conn.setRequestMethod("PUT");
        conn.setRequestProperty("Content-Type", "application/json");
        conn.setRequestProperty("hue-application-key", config.getUsername());
        conn.setDoOutput(true);
        try (OutputStream os = conn.getOutputStream()) {
            os.write("{\"action\":\"stop\"}".getBytes(StandardCharsets.UTF_8));
        }
        conn.getResponseCode(); // consume response
    }

    private static HttpsURLConnection openHttps(String url) throws Exception {
        HttpsURLConnection conn = (HttpsURLConnection) new URL(url).openConnection();
        conn.setSSLSocketFactory(TRUST_ALL_FACTORY);
        conn.setHostnameVerifier(TRUST_ALL_VERIFIER);
        return conn;
    }

    // --- Bouncy Castle DTLS/PSK inner classes ---

    private static class HueDTLSClient extends PSKTlsClient {

        HueDTLSClient(TlsPSKIdentity pskIdentity) {
            super(new BcTlsCrypto(new SecureRandom()), pskIdentity);
        }

        @Override
        public int[] getSupportedCipherSuites() {
            return new int[]{ CipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256 };
        }

        @Override
        public TlsAuthentication getAuthentication() {
            return new TlsAuthentication() {
                @Override
                public TlsCredentials getClientCredentials(CertificateRequest req) { return null; }
                @Override
                public void notifyServerCertificate(TlsServerCertificate cert)     {}
            };
        }

        @Override
        public ProtocolVersion[] getSupportedVersions() {
            return ProtocolVersion.DTLSv12.downTo(ProtocolVersion.DTLSv12);
        }
    }

    private static class BasicTlsPSKIdentity implements TlsPSKIdentity {
        private final byte[] identity;
        private final byte[] psk;

        BasicTlsPSKIdentity(byte[] identity, byte[] psk) {
            this.identity = identity;
            this.psk      = psk;
        }

        @Override public void skipIdentityHint()               {}
        @Override public byte[] getPSKIdentity()               { return identity; }
        @Override public void notifyIdentityHint(byte[] hint)  {}
        @Override public byte[] getPSK()                       { return psk; }
    }
}
