package io.github.daviderickson.ddptohue;

import org.bouncycastle.tls.*;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;

import javax.net.ssl.*;
import java.io.IOException;
import java.net.*;
import java.net.http.*;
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
 *   [9]     0x01  major version
 *   [10]    0x00  minor version
 *   [11]    sequence number (0-255 wrapping)
 *   [12-13] 0x00 0x00  reserved
 *   [14]    0x00  color space = RGB
 *   [15]    0x00  reserved
 *   then for each channel (7 bytes each):
 *     [0]   channel ID
 *     [1-2] R (16-bit big-endian, 0-65535)
 *     [3-4] G
 *     [5-6] B
 */
public class HueEntertainmentClient implements AutoCloseable {

    private static final int HUE_STREAM_PORT = 2100;
    private static final byte[] STREAM_HEADER = "HueStream".getBytes();
    private static final int BASE_HEADER_LEN = 16;
    private static final int BYTES_PER_CHANNEL = 7;

    private final HueConfig config;
    private DatagramSocket socket;
    private DTLSTransport dtlsTransport;
    private byte sequenceNumber = 0;
    private final HttpClient httpClient;

    public HueEntertainmentClient(HueConfig config) throws Exception {
        this.config = config;
        this.httpClient = HttpClient.newBuilder()
                .sslContext(trustAllSslContext())
                .build();
    }

    /** Calls the Hue CLIP v1 API to activate streaming on the entertainment group. */
    public void enableStreaming() throws Exception {
        String url = "https://" + config.getBridgeIp()
                + "/api/" + config.getUsername()
                + "/groups/" + config.getEntertainmentGroupId();
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString("{\"stream\":{\"active\":true}}"))
                .build();
        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() != 200) {
            throw new IOException("Failed to enable Hue streaming: HTTP " + resp.statusCode() + " — " + resp.body());
        }
        System.out.println("Hue streaming enabled on group " + config.getEntertainmentGroupId());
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
        System.out.println("DTLS connection established to " + config.getBridgeIp() + ":" + HUE_STREAM_PORT);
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

        byte[] ddpData    = ddp.getData();
        long   ddpOffset  = ddp.getOffset(); // byte offset of first byte in ddpData within the full pixel buffer

        int packetLen = BASE_HEADER_LEN + mappings.size() * BYTES_PER_CHANNEL;
        byte[] packet = new byte[packetLen];

        // Header
        System.arraycopy(STREAM_HEADER, 0, packet, 0, STREAM_HEADER.length);
        packet[9]  = 0x01; // version major
        packet[10] = 0x00; // version minor
        packet[11] = sequenceNumber++;
        packet[12] = 0x00; // reserved
        packet[13] = 0x00; // reserved
        packet[14] = 0x00; // color space: RGB
        packet[15] = 0x00; // reserved

        // Per-channel light data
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
                + "/api/" + config.getUsername()
                + "/groups/" + config.getEntertainmentGroupId();
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString("{\"stream\":{\"active\":false}}"))
                .build();
        httpClient.send(req, HttpResponse.BodyHandlers.discarding());
    }

    // Bouncy Castle DTLS client using PSK cipher suite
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
                public void notifyServerCertificate(TlsServerCertificate cert) {}
            };
        }

        @Override
        public ProtocolVersion[] getSupportedVersions() {
            return ProtocolVersion.DTLSv12.downTo(ProtocolVersion.DTLSv12);
        }
    }

    // Simple PSK identity container
    private static class BasicTlsPSKIdentity implements TlsPSKIdentity {
        private final byte[] identity;
        private final byte[] psk;

        BasicTlsPSKIdentity(byte[] identity, byte[] psk) {
            this.identity = identity;
            this.psk      = psk;
        }

        @Override public void skipIdentityHint()        {}
        @Override public byte[] getPSKIdentity()      { return identity; }
        @Override public void notifyIdentityHint(byte[] hint) {}
        @Override public byte[] getPSK()              { return psk; }
    }

    // The Hue bridge uses a self-signed cert; trust it unconditionally on the LAN.
    @SuppressWarnings("java:S4830")
    private static SSLContext trustAllSslContext() throws Exception {
        TrustManager[] trustAll = new TrustManager[]{
            new X509TrustManager() {
                public X509Certificate[] getAcceptedIssuers()                            { return new X509Certificate[0]; }
                public void checkClientTrusted(X509Certificate[] c, String a)            {}
                public void checkServerTrusted(X509Certificate[] c, String a)            {}
            }
        };
        SSLContext sc = SSLContext.getInstance("TLS");
        sc.init(null, trustAll, new SecureRandom());
        return sc;
    }
}
