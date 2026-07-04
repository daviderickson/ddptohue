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
        DatagramTransport transport = new LoggingUDPTransport(new UDPTransport(socket, 1400));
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
            return new int[]{ CipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256 };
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
