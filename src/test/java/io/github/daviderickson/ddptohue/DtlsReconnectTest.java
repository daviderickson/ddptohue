package io.github.daviderickson.ddptohue;

import org.bouncycastle.tls.*;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.*;
import java.net.*;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests the bundling hypothesis for the Hue bridge DTLS reconnect failure:
 *
 *   The bridge has a state-machine bug triggered when the client's final
 *   handshake flight (CKE + CCS + Finished) arrives as SEPARATE UDP datagrams.
 *   Delivering those three records in a SINGLE datagram avoids the bug.
 *
 * Evidence:
 *   - Scandium bundles CKE+CCS+Finished into one datagram (184 bytes for the flight)
 *   - BC sends them as three separate datagrams (same 142 bytes of DTLS, 3x overhead)
 *   - BundlingUDPTransport was added to BC to coalesce the flight into one datagram
 *
 * BundleAwareBrokenServer mimics the bridge:
 *   - Session 1 always succeeds; it observes whether the client's flight was bundled
 *   - If the flight was SEPARATE → triggerBadMac=true → session 2 returns bad_record_mac
 *   - If the flight was BUNDLED  → triggerBadMac=false → session 2 succeeds
 */
class DtlsReconnectTest {

    static final byte[] PSK_IDENTITY = "testclient".getBytes();
    static final byte[] PSK          = new byte[16];
    static final byte[] TEST_PAYLOAD = "hello world".getBytes();
    static final String LOCALHOST    = "127.0.0.1";

    // =========================================================================
    // Correct PSK DTLS server
    // =========================================================================

    static final class TestServer implements AutoCloseable {

        final DatagramSocket socket;

        TestServer() throws SocketException {
            socket = new DatagramSocket(0, InetAddress.getLoopbackAddress());
            socket.setSoTimeout(200);
        }

        int getPort() { return socket.getLocalPort(); }

        void acceptOneSession(FlightTracker tracker) throws Exception {
            byte[] buf = new byte[4096];
            DatagramPacket pkt = new DatagramPacket(buf, buf.length);
            while (true) {
                try { socket.receive(pkt); break; }
                catch (SocketTimeoutException ignored) {}
            }
            byte[] first = Arrays.copyOf(pkt.getData(), pkt.getLength());
            socket.connect(pkt.getAddress(), pkt.getPort());

            BcTlsCrypto crypto = new BcTlsCrypto(new SecureRandom());
            DatagramTransport raw = new PreloadedUDPTransport(socket, first);
            DatagramTransport transport = tracker != null ? tracker.wrap(raw) : raw;

            DTLSTransport dtls = new DTLSServerProtocol().accept(makePskServer(crypto), transport);
            byte[] drain = new byte[4096];
            try { while (dtls.receive(drain, 0, drain.length, 2000) >= 0) {} }
            catch (IOException ignored) {}
            try { dtls.close(); } catch (IOException ignored) {}
            socket.disconnect();
        }

        @Override public void close() { socket.close(); }

        static PSKTlsServer makePskServer(BcTlsCrypto crypto) {
            TlsPSKIdentityManager mgr = new TlsPSKIdentityManager() {
                @Override public byte[] getHint() { return null; }
                @Override public byte[] getPSK(byte[] id) {
                    return Arrays.equals(id, PSK_IDENTITY) ? PSK : null;
                }
            };
            return new PSKTlsServer(crypto, mgr) {
                @Override public ProtocolVersion[] getSupportedVersions() {
                    return ProtocolVersion.DTLSv12.downTo(ProtocolVersion.DTLSv12);
                }
                @Override public int[] getSupportedCipherSuites() {
                    return new int[]{
                        CipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256,
                        CipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384,
                    };
                }
            };
        }
    }

    // =========================================================================
    // BundleAwareBrokenServer — simulates the Hue bridge bug
    // =========================================================================

    static final class BundleAwareBrokenServer implements AutoCloseable {

        private final TestServer delegate;
        boolean triggerBadMac = false;

        BundleAwareBrokenServer() throws SocketException { delegate = new TestServer(); }

        int getPort() { return delegate.getPort(); }

        @Override public void close() { delegate.close(); }

        void acceptOneSession() throws Exception {
            if (triggerBadMac) {
                runBrokenSession();
            } else {
                FlightTracker tracker = new FlightTracker();
                delegate.acceptOneSession(tracker);
                triggerBadMac = !tracker.sawBundledFlight;
            }
        }

        private void runBrokenSession() throws Exception {
            DatagramSocket sock = delegate.socket;
            byte[] buf = new byte[4096];
            DatagramPacket pkt = new DatagramPacket(buf, buf.length);
            while (true) {
                try { sock.receive(pkt); break; }
                catch (SocketTimeoutException ignored) {}
            }
            sock.connect(pkt.getAddress(), pkt.getPort());
            try {
                runManualHandshakeThenBadMac(sock, Arrays.copyOf(pkt.getData(), pkt.getLength()));
            } finally {
                sock.disconnect();
                triggerBadMac = false;
            }
        }

        private void runManualHandshakeThenBadMac(DatagramSocket sock, byte[] firstPacket)
                throws Exception {
            byte[] cookie = new byte[16];
            new SecureRandom().nextBytes(cookie);
            byte[] serverRandom = new byte[32];
            new SecureRandom().nextBytes(serverRandom);

            sendRaw(sock, buildHVR(cookie));
            readUntilHsType(sock, (byte) 1, 0);
            sendRaw(sock, buildServerHello(serverRandom, 1));
            sendRaw(sock, buildServerHelloDone(2));
            readUntilHsType(sock, (byte) 16, 0);
            readUntilRecType(sock, (byte) 20, 0);
            readUntilRecType(sock, null, 1);
            sendRaw(sock, buildAlert((byte) 2, (byte) 20, 3));
            Thread.sleep(50);
        }

        private static byte[] buildRecord(byte type, int epoch, int seq, byte[] body) {
            byte[] r = new byte[13 + body.length];
            r[0] = type;
            r[1] = (byte)0xFE; r[2] = (byte)0xFD;
            r[3] = (byte)(epoch >> 8); r[4] = (byte)epoch;
            r[5] = r[6] = r[7] = 0;
            r[8] = (byte)(seq >> 16); r[9] = (byte)(seq >> 8); r[10] = (byte)seq;
            r[11] = (byte)(body.length >> 8); r[12] = (byte)body.length;
            System.arraycopy(body, 0, r, 13, body.length);
            return r;
        }

        private static byte[] buildHsRecord(byte hsType, int msgSeq, byte[] body, int recSeq) {
            byte[] hs = new byte[12 + body.length];
            hs[0] = hsType;
            hs[1] = (byte)(body.length >> 16); hs[2] = (byte)(body.length >> 8); hs[3] = (byte)body.length;
            hs[4] = (byte)(msgSeq >> 8); hs[5] = (byte)msgSeq;
            hs[6] = hs[7] = hs[8] = 0;
            hs[9] = hs[1]; hs[10] = hs[2]; hs[11] = hs[3];
            System.arraycopy(body, 0, hs, 12, body.length);
            return buildRecord((byte)22, 0, recSeq, hs);
        }

        private static byte[] buildHVR(byte[] cookie) throws IOException {
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            b.write(new byte[]{(byte)0xFE, (byte)0xFD});
            b.write(cookie.length); b.write(cookie);
            return buildHsRecord((byte)3, 0, b.toByteArray(), 0);
        }

        private static byte[] buildServerHello(byte[] serverRandom, int msgSeq) throws IOException {
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            b.write(new byte[]{(byte)0xFE, (byte)0xFD});
            b.write(serverRandom);
            b.write(0);
            b.write(new byte[]{0x00, (byte)0xA8});
            b.write(0);
            byte[] exts = {0x00,0x17,0x00,0x00, (byte)0xFF,0x01,0x00,0x01,0x00};
            b.write(0); b.write(exts.length); b.write(exts);
            return buildHsRecord((byte)2, msgSeq, b.toByteArray(), 1);
        }

        private static byte[] buildServerHelloDone(int msgSeq) {
            return buildHsRecord((byte)14, msgSeq, new byte[0], 2);
        }

        private static byte[] buildAlert(byte level, byte desc, int seq) {
            return buildRecord((byte)21, 0, seq, new byte[]{level, desc});
        }

        private static void readUntilRecType(DatagramSocket sock, Byte want, int wantEpoch)
                throws IOException {
            byte[] buf = new byte[4096];
            for (int i = 0; i < 50; i++) {
                sock.setSoTimeout(5000);
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                sock.receive(p);
                int pos = 0;
                while (pos + 13 <= p.getLength()) {
                    int type  = buf[pos] & 0xFF;
                    int epoch = ((buf[pos+3] & 0xFF) << 8) | (buf[pos+4] & 0xFF);
                    int rlen  = ((buf[pos+11] & 0xFF) << 8) | (buf[pos+12] & 0xFF);
                    if (epoch == wantEpoch && (want == null || type == (want & 0xFF))) return;
                    if (13 + rlen <= 0) break;
                    pos += 13 + rlen;
                }
            }
            throw new IOException("Timed out waiting for type=" + want + " epoch=" + wantEpoch);
        }

        private static void readUntilHsType(DatagramSocket sock, byte wantHs, int wantEpoch)
                throws IOException {
            byte[] buf = new byte[4096];
            for (int i = 0; i < 50; i++) {
                sock.setSoTimeout(5000);
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                sock.receive(p);
                int pos = 0;
                while (pos + 13 <= p.getLength()) {
                    int type  = buf[pos] & 0xFF;
                    int epoch = ((buf[pos+3] & 0xFF) << 8) | (buf[pos+4] & 0xFF);
                    int rlen  = ((buf[pos+11] & 0xFF) << 8) | (buf[pos+12] & 0xFF);
                    if (type == 22 && epoch == wantEpoch && pos + 13 < p.getLength()
                            && buf[pos+13] == wantHs) return;
                    if (13 + rlen <= 0) break;
                    pos += 13 + rlen;
                }
            }
            throw new IOException("Timed out waiting for hs_type=" + wantHs);
        }

        private static void sendRaw(DatagramSocket sock, byte[] data) throws IOException {
            sock.send(new DatagramPacket(data, data.length));
        }
    }

    // =========================================================================
    // FlightTracker — detects bundled CCS+Finished in a single datagram
    // =========================================================================

    static final class FlightTracker {

        volatile boolean sawBundledFlight = false;

        DatagramTransport wrap(DatagramTransport delegate) {
            FlightTracker self = this;
            return new DatagramTransport() {
                @Override
                public int receive(byte[] buf, int off, int len, int waitMillis) throws IOException {
                    int n = delegate.receive(buf, off, len, waitMillis);
                    if (n > 13) {
                        boolean hasCCS = false, hasFinished = false;
                        int pos = 0;
                        while (pos + 13 <= n) {
                            int type  = buf[off + pos] & 0xFF;
                            int epoch = ((buf[off+pos+3] & 0xFF) << 8) | (buf[off+pos+4] & 0xFF);
                            int rlen  = ((buf[off+pos+11] & 0xFF) << 8) | (buf[off+pos+12] & 0xFF);
                            if (type == 20) hasCCS = true;
                            if (type == 22 && epoch == 1) hasFinished = true;
                            if (rlen < 0 || 13 + rlen <= 0) break;
                            pos += 13 + rlen;
                        }
                        if (hasCCS && hasFinished) self.sawBundledFlight = true;
                    }
                    return n;
                }
                @Override public void send(byte[] b, int o, int l) throws IOException { delegate.send(b,o,l); }
                @Override public void close() throws IOException { delegate.close(); }
                @Override public int getReceiveLimit() throws IOException { return delegate.getReceiveLimit(); }
                @Override public int getSendLimit()    throws IOException { return delegate.getSendLimit(); }
            };
        }
    }

    // =========================================================================
    // PreloadedUDPTransport
    // =========================================================================

    static final class PreloadedUDPTransport implements DatagramTransport {
        private final DatagramSocket socket;
        private byte[] preloaded;

        PreloadedUDPTransport(DatagramSocket socket, byte[] first) {
            this.socket = socket; this.preloaded = first;
        }

        @Override
        public int receive(byte[] buf, int off, int len, int waitMillis) throws IOException {
            if (preloaded != null) {
                int n = Math.min(len, preloaded.length);
                System.arraycopy(preloaded, 0, buf, off, n);
                preloaded = null;
                return n;
            }
            socket.setSoTimeout(Math.max(1, waitMillis));
            try {
                DatagramPacket p = new DatagramPacket(buf, off, len);
                socket.receive(p);
                return p.getLength();
            } catch (SocketTimeoutException e) { return -1; }
        }

        @Override public void send(byte[] b, int o, int l) throws IOException {
            socket.send(new DatagramPacket(b, o, l));
        }
        @Override public void close() {}
        @Override public int getReceiveLimit() { return 4096; }
        @Override public int getSendLimit()    { return 4096; }
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private Future<Void> startServer(TestServer server) {
        return startServer(server, null);
    }

    private Future<Void> startServer(TestServer server, FlightTracker tracker) {
        return oneThread("dtls-server", () -> { server.acceptOneSession(tracker); return null; });
    }

    private Future<Void> startBroken(BundleAwareBrokenServer server) {
        return oneThread("dtls-broken", () -> { server.acceptOneSession(); return null; });
    }

    private static Future<Void> oneThread(String name, Callable<Void> task) {
        ExecutorService ex = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, name); t.setDaemon(true); return t;
        });
        return ex.submit(task);
    }

    private void runSession(DtlsPskTransport client, int port) throws IOException {
        client.connect(LOCALHOST, port, PSK_IDENTITY, PSK);
        client.send(TEST_PAYLOAD, 0, TEST_PAYLOAD.length);
    }

    // =========================================================================
    // Tests — correct server
    // =========================================================================

    @Test @Timeout(30)
    void bcReconnects_correctServer() throws Exception {
        try (TestServer server = new TestServer()) {
            int port = server.getPort();
            BouncyCastleDtlsPskTransport client = new BouncyCastleDtlsPskTransport();

            Future<Void> s1 = startServer(server);
            runSession(client, port);
            client.close();
            try { s1.get(10, TimeUnit.SECONDS); }
            catch (ExecutionException e) { fail("Session 1 failed: " + e.getCause()); }

            Future<Void> s2 = startServer(server);
            assertDoesNotThrow(() -> runSession(client, port), "BC session 2 failed");
            client.close();
            try { s2.get(10, TimeUnit.SECONDS); }
            catch (ExecutionException e) { fail("Session 2 failed: " + e.getCause()); }
        }
    }

    @Test @Timeout(30)
    void scandiumReconnects_correctServer() throws Exception {
        try (TestServer server = new TestServer()) {
            int port = server.getPort();
            ScandiumDtlsPskTransport client = new ScandiumDtlsPskTransport();

            Future<Void> s1 = startServer(server);
            runSession(client, port);
            client.close();
            try { s1.get(10, TimeUnit.SECONDS); }
            catch (ExecutionException e) { fail("Session 1 failed: " + e.getCause()); }

            Future<Void> s2 = startServer(server);
            assertDoesNotThrow(() -> runSession(client, port), "Scandium session 2 failed");
            client.close();
            try { s2.get(10, TimeUnit.SECONDS); }
            catch (ExecutionException ignored) {}
        }
    }

    // =========================================================================
    // Tests — BundleAwareBrokenServer (bridge simulation)
    //
    // The broken server sets triggerBadMac=true when session 1's flight was
    // delivered as separate datagrams (CCS and Finished in different packets).
    // =========================================================================

    /**
     * BC (with BundlingUDPTransport) coalesces CKE+CCS+Finished → single datagram
     * → server detects bundled flight → triggerBadMac stays false → session 2 succeeds.
     */
    @Test @Timeout(30)
    void bcBundled_reconnects_brokenServer() throws Exception {
        try (BundleAwareBrokenServer server = new BundleAwareBrokenServer()) {
            int port = server.getPort();
            BouncyCastleDtlsPskTransport client = new BouncyCastleDtlsPskTransport();

            Future<Void> s1 = startBroken(server);
            runSession(client, port);
            client.close();
            try { s1.get(10, TimeUnit.SECONDS); }
            catch (ExecutionException e) { fail("Session 1 failed: " + e.getCause()); }

            assertFalse(server.triggerBadMac,
                    "BC with BundlingUDPTransport should send a bundled flight; " +
                    "triggerBadMac must be false");

            Future<Void> s2 = startBroken(server);
            assertDoesNotThrow(() -> runSession(client, port),
                    "BC with bundling must reconnect successfully against the broken server");
            client.close();
            try { s2.get(10, TimeUnit.SECONDS); }
            catch (ExecutionException e) { fail("Session 2 failed: " + e.getCause()); }
        }
    }

    /**
     * Scandium naturally bundles its flight → server detects bundled → session 2 succeeds.
     * Explains why Scandium always worked with the bridge while BC did not.
     */
    @Test @Timeout(30)
    void scandiumBundled_reconnects_brokenServer() throws Exception {
        try (BundleAwareBrokenServer server = new BundleAwareBrokenServer()) {
            int port = server.getPort();
            ScandiumDtlsPskTransport client = new ScandiumDtlsPskTransport();

            Future<Void> s1 = startBroken(server);
            runSession(client, port);
            client.close();
            try { s1.get(10, TimeUnit.SECONDS); }
            catch (ExecutionException e) { fail("Session 1 failed: " + e.getCause()); }

            assertFalse(server.triggerBadMac,
                    "Scandium bundles its flight; triggerBadMac must be false");

            Future<Void> s2 = startBroken(server);
            assertDoesNotThrow(() -> runSession(client, port),
                    "Scandium must reconnect successfully");
            client.close();
            try { s2.get(10, TimeUnit.SECONDS); }
            catch (ExecutionException ignored) {}
        }
    }
}
