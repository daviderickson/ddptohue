package io.github.daviderickson.ddptohue;

import org.bouncycastle.tls.*;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.security.SecureRandom;

/**
 * DTLS/PSK transport using Bouncy Castle's DTLSClientProtocol directly.
 */
public class BouncyCastleDtlsPskTransport implements DtlsPskTransport {

    private DatagramSocket socket;
    private DTLSTransport dtlsTransport;

    @Override
    public void connect(String host, int port, byte[] pskIdentity, byte[] psk) throws IOException {
        socket = new DatagramSocket();
        socket.connect(InetAddress.getByName(host), port);
        TlsPSKIdentity identity = new BasicTlsPSKIdentity(pskIdentity, psk);
        DTLSClientProtocol protocol = new DTLSClientProtocol();
        DatagramTransport transport = new LoggingUDPTransport(
                new BundlingUDPTransport(new UDPTransport(socket, 1400)));
        try {
            dtlsTransport = protocol.connect(new HueDTLSClient(identity), transport);
        } catch (IOException e) {
            socket.close();
            socket = null;
            throw e;
        }
    }

    @Override
    public void send(byte[] data, int offset, int length) throws IOException {
        dtlsTransport.send(data, offset, length);
    }

    @Override
    public boolean isConnected() {
        return dtlsTransport != null;
    }

    @Override
    public void disconnect() {
        dtlsTransport = null;
        closeSocket();
    }

    @Override
    public void close() throws IOException {
        if (dtlsTransport != null) {
            try { dtlsTransport.close(); } catch (IOException ignored) {}
            dtlsTransport = null;
        }
        closeSocket();
    }

    private void closeSocket() {
        if (socket != null && !socket.isClosed()) {
            socket.close();
            socket = null;
        }
    }

    private static class HueDTLSClient extends PSKTlsClient {

        HueDTLSClient(TlsPSKIdentity pskIdentity) {
            super(new BcTlsCrypto(new SecureRandom()), pskIdentity);
        }

        @Override
        public int[] getSupportedCipherSuites() {
            // Exactly mirror Scandium's cipher suite advertisement (same codes, same order).
            // The bridge picks 0x00A9 (AES256-GCM-SHA384) in practice but its reconnect
            // behaviour appears sensitive to what the client advertises.
            return new int[]{
                0xd001, // TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256 (draft)
                0xd002, // TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384 (draft)
                0xd003, // TLS_ECDHE_PSK_WITH_NULL_SHA256 (draft)
                0xd005, // TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256 (draft)
                CipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256,  // 0x00A8 — A8 before A9, like Scandium
                CipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384,  // 0x00A9
                CipherSuite.TLS_PSK_WITH_AES_128_CCM_8,       // 0xC0A8
                CipherSuite.TLS_PSK_WITH_AES_256_CCM_8,       // 0xC0A9
                CipherSuite.TLS_PSK_WITH_AES_128_CCM,         // 0xC0A4
                CipherSuite.TLS_PSK_WITH_AES_256_CCM,         // 0xC0A5
            };
        }

        @Override
        public java.util.Hashtable<Integer, byte[]> getClientExtensions() throws IOException {
            java.util.Hashtable<Integer, byte[]> exts = super.getClientExtensions();
            if (exts != null) {
                // Strip extensions BC adds by default that Scandium doesn't send.
                // The bridge may behave differently (session cache lookup) based on
                // which extensions appear in the ClientHello.
                exts.remove(TlsExtensionsUtils.EXT_encrypt_then_mac);
                exts.remove(TlsExtensionsUtils.EXT_status_request);
                exts.remove(TlsExtensionsUtils.EXT_signature_algorithms);
            }
            return exts;
        }

        @Override
        public TlsAuthentication getAuthentication() {
            return new TlsAuthentication() {
                @Override public TlsCredentials getClientCredentials(CertificateRequest req) { return null; }
                @Override public void notifyServerCertificate(TlsServerCertificate cert)     {}
            };
        }

        @Override
        public ProtocolVersion[] getSupportedVersions() {
            return ProtocolVersion.DTLSv12.downTo(ProtocolVersion.DTLSv12);
        }

    }

    /**
     * Coalesces the client's final handshake flight (CKE + CCS + Finished) into a single
     * UDP datagram, matching the behaviour of Scandium and avoiding a Hue bridge bug that
     * triggers when CCS arrives as a standalone record for a reconnecting session.
     *
     * Buffering starts from the first send call and ends when the epoch-1 Finished record
     * is seen; everything up to and including Finished is emitted in one write.  All
     * subsequent sends (AppData, close_notify) pass straight through.
     */
    private static class BundlingUDPTransport implements DatagramTransport {

        private final DatagramTransport delegate;
        private final java.util.List<byte[]> buffered = new java.util.ArrayList<>();
        private boolean buffering = false;
        private boolean handshakeDone = false;

        BundlingUDPTransport(DatagramTransport delegate) {
            this.delegate = delegate;
        }

        @Override
        public void send(byte[] buf, int off, int len) throws IOException {
            if (handshakeDone) {
                delegate.send(buf, off, len);
                return;
            }

            int type  = buf[off] & 0xFF;
            int epoch = ((buf[off + 3] & 0xFF) << 8) | (buf[off + 4] & 0xFF);

            if (!buffering) {
                // Only start buffering when we see ClientKeyExchange (hs_type=16, epoch=0).
                // Earlier records (ClientHello, etc.) are passed straight through so the
                // handshake can proceed normally; without this guard every ClientHello would
                // be swallowed and the server would never respond.
                if (type == 22 && epoch == 0 && len > 13 && (buf[off + 13] & 0xFF) == 16) {
                    buffering = true;
                    // fall through to buffer the CKE
                } else {
                    delegate.send(buf, off, len);
                    return;
                }
            }

            byte[] copy = new byte[len];
            System.arraycopy(buf, off, copy, 0, len);
            buffered.add(copy);

            // Detect epoch=1 Handshake record (Finished) — flush the whole flight now
            if (type == 22 && epoch == 1) {
                int total = buffered.stream().mapToInt(b -> b.length).sum();
                byte[] combined = new byte[total];
                int pos = 0;
                for (byte[] rec : buffered) {
                    System.arraycopy(rec, 0, combined, pos, rec.length);
                    pos += rec.length;
                }
                buffered.clear();
                handshakeDone = true;
                delegate.send(combined, 0, combined.length);
            }
        }

        @Override
        public int receive(byte[] buf, int off, int len, int waitMillis) throws IOException {
            return delegate.receive(buf, off, len, waitMillis);
        }

        @Override public void close() throws IOException { delegate.close(); }
        @Override public int getReceiveLimit() throws IOException { return delegate.getReceiveLimit(); }
        @Override public int getSendLimit()    throws IOException { return delegate.getSendLimit(); }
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
