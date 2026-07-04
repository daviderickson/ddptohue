package io.github.daviderickson.ddptohue;

import java.io.IOException;

/**
 * Abstraction over a DTLS/PSK client transport. Implementations handle the handshake
 * and framing; callers own the DatagramSocket lifecycle outside of connect/disconnect.
 */
public interface DtlsPskTransport extends AutoCloseable {

    /**
     * Perform the DTLS handshake to the given remote host and port.
     * Each implementation owns its own socket lifecycle.
     * On failure all resources are released before the IOException propagates.
     */
    void connect(String host, int port, byte[] pskIdentity, byte[] psk) throws IOException;

    void send(byte[] data, int offset, int length) throws IOException;

    boolean isConnected();

    /** Drop the connection abruptly without sending a DTLS close_notify. */
    void disconnect();

    @Override
    void close() throws IOException;
}
