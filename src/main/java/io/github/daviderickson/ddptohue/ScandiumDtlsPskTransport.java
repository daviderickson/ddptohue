package io.github.daviderickson.ddptohue;

import org.eclipse.californium.elements.AddressEndpointContext;
import org.eclipse.californium.elements.EndpointContext;
import org.eclipse.californium.elements.MessageCallback;
import org.eclipse.californium.elements.RawData;
import org.eclipse.californium.elements.config.Configuration;
import org.eclipse.californium.scandium.ConnectionListener;
import org.eclipse.californium.scandium.DTLSConnector;
import org.eclipse.californium.scandium.config.DtlsConnectorConfig;
import org.eclipse.californium.scandium.dtls.pskstore.AdvancedSinglePskStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * DTLS/PSK transport using Eclipse Californium Scandium — a pure-Java DTLS implementation
 * that natively supports TLS_PSK_WITH_AES_128_GCM_SHA256.
 *
 * Scandium calls standard JCA/JCE APIs for crypto (AES-GCM, HMAC-SHA256). If Conscrypt is
 * on the classpath it is registered as a JCA provider during class initialization, giving
 * Scandium BoringSSL-backed cipher implementations. Otherwise SunJCE is used.
 */
public class ScandiumDtlsPskTransport implements DtlsPskTransport {

    private static final Logger log = LoggerFactory.getLogger(ScandiumDtlsPskTransport.class);
    private static final int HANDSHAKE_TIMEOUT_SECS = 10;

    static {
        // Conscrypt is optional — if absent, Scandium falls back to SunJCE (also correct, just slower).
        try {
            Class<?> cls = Class.forName("org.conscrypt.Conscrypt");
            java.security.Provider provider = (java.security.Provider)
                    cls.getMethod("newProvider").invoke(null);
            if (Security.getProvider(provider.getName()) == null) {
                Security.addProvider(provider);
                log.debug("Conscrypt registered as JCA provider");
            }
        } catch (ClassNotFoundException ignored) {
            log.debug("Conscrypt not on classpath; using SunJCE for AES-GCM");
        } catch (Exception e) {
            log.warn("Failed to register Conscrypt: {}", e.getMessage());
        }
    }

    private DTLSConnector connector;
    private InetSocketAddress remoteAddress;

    @Override
    public void connect(String host, int port, byte[] pskIdentity, byte[] psk) throws IOException {
        remoteAddress = new InetSocketAddress(host, port);
        String identityStr = new String(pskIdentity, StandardCharsets.UTF_8);

        CountDownLatch established = new CountDownLatch(1);
        AtomicReference<Throwable> handshakeError = new AtomicReference<>();

        DtlsConnectorConfig dtlsConfig = new DtlsConnectorConfig.Builder(new Configuration())
                .setAddress(new InetSocketAddress(0))
                .setAdvancedPskStore(new AdvancedSinglePskStore(identityStr, psk))
                .setConnectionListener(new ConnectionListener() {
                    @Override
                    public void onConnectionEstablished(
                            org.eclipse.californium.scandium.dtls.Connection c) {
                        established.countDown();
                    }
                    @Override
                    public void onConnectionRemoved(
                            org.eclipse.californium.scandium.dtls.Connection c) {}
                    @Override
                    public boolean onConnectionUpdatesSequenceNumbers(
                            org.eclipse.californium.scandium.dtls.Connection c, boolean write) {
                        return false;
                    }
                    @Override
                    public boolean onConnectionMacError(
                            org.eclipse.californium.scandium.dtls.Connection c) {
                        return true;
                    }
                    @Override
                    public void beforeExecution(
                            org.eclipse.californium.scandium.dtls.Connection c) {}
                    @Override
                    public void updateExecution(
                            org.eclipse.californium.scandium.dtls.Connection c) {}
                    @Override
                    public void afterExecution(
                            org.eclipse.californium.scandium.dtls.Connection c) {}
                })
                .build();

        connector = new DTLSConnector(dtlsConfig);
        connector.setRawDataReceiver(raw -> {});
        try {
            connector.start();
        } catch (IOException e) {
            connector.destroy();
            connector = null;
            throw e;
        }

        // Sending triggers the DTLS handshake. ConnectionListener.onConnectionEstablished
        // fires when the handshake completes; the actual bytes arrive at the peer after that.
        connector.send(RawData.outbound(
                new byte[0],
                new AddressEndpointContext(remoteAddress),
                new MessageCallback() {
                    @Override public void onConnecting() {}
                    @Override public void onDtlsRetransmission(int flight) {}
                    @Override public void onContextEstablished(EndpointContext ctx) {}
                    @Override public void onSent() {}
                    @Override public void onError(Throwable error) {
                        handshakeError.set(error);
                        established.countDown();
                    }
                },
                false));

        try {
            if (!established.await(HANDSHAKE_TIMEOUT_SECS, TimeUnit.SECONDS)) {
                destroy();
                throw new IOException("DTLS handshake timed out after " + HANDSHAKE_TIMEOUT_SECS + "s");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            destroy();
            throw new IOException("DTLS handshake interrupted", e);
        }

        Throwable err = handshakeError.get();
        if (err != null) {
            destroy();
            throw new IOException("DTLS handshake failed", err);
        }
    }

    @Override
    public void send(byte[] data, int offset, int length) throws IOException {
        if (connector == null) throw new IllegalStateException("Not connected");
        byte[] payload = new byte[length];
        System.arraycopy(data, offset, payload, 0, length);
        connector.send(RawData.outbound(payload, new AddressEndpointContext(remoteAddress), null, false));
    }

    @Override
    public boolean isConnected() {
        return connector != null;
    }

    @Override
    public void disconnect() {
        destroy();
    }

    @Override
    public void close() throws IOException {
        destroy();
    }

    private void destroy() {
        if (connector != null) {
            connector.destroy();
            connector = null;
        }
    }
}
