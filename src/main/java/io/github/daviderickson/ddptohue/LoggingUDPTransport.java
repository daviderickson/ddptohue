package io.github.daviderickson.ddptohue;

import org.bouncycastle.tls.DatagramTransport;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;

class LoggingUDPTransport implements DatagramTransport {

    private static final Logger log = LoggerFactory.getLogger(LoggingUDPTransport.class);

    private final DatagramTransport delegate;

    LoggingUDPTransport(DatagramTransport delegate) {
        this.delegate = delegate;
    }

    @Override
    public int getReceiveLimit() throws IOException {
        return delegate.getReceiveLimit();
    }

    @Override
    public int getSendLimit() throws IOException {
        return delegate.getSendLimit();
    }

    @Override
    public int receive(byte[] buf, int off, int len, int waitMillis) throws IOException {
        int n = delegate.receive(buf, off, len, waitMillis);
        if (n > 0 && log.isDebugEnabled()) {
            logDatagram("RECV", buf, off, n);
        }
        return n;
    }

    @Override
    public void send(byte[] buf, int off, int len) throws IOException {
        if (log.isDebugEnabled()) {
            logDatagram("SEND", buf, off, len);
        }
        delegate.send(buf, off, len);
    }

    @Override
    public void close() throws IOException {
        delegate.close();
    }

    private static void logDatagram(String direction, byte[] buf, int off, int len) {
        int pos = off;
        int end = off + len;
        int recordIndex = 0;
        while (pos + 13 <= end) {
            int contentType   = buf[pos] & 0xFF;
            int versionMajor  = buf[pos + 1] & 0xFF;
            int versionMinor  = buf[pos + 2] & 0xFF;
            int epoch         = ((buf[pos + 3] & 0xFF) << 8) | (buf[pos + 4] & 0xFF);
            long seqNum       = 0;
            for (int i = 5; i <= 10; i++) seqNum = (seqNum << 8) | (buf[pos + i] & 0xFF);
            int fragLen       = ((buf[pos + 11] & 0xFF) << 8) | (buf[pos + 12] & 0xFF);
            int fragStart     = pos + 13;

            StringBuilder sb = new StringBuilder();
            sb.append(direction).append(" record[").append(recordIndex++).append("]");
            sb.append(" type=").append(contentTypeName(contentType));
            sb.append(" version=").append(dtlsVersion(versionMajor, versionMinor));
            sb.append(" epoch=").append(epoch);
            sb.append(" seq=").append(seqNum);
            sb.append(" fragLen=").append(fragLen);

            if (fragStart + fragLen > end) {
                sb.append(" [truncated]");
            } else if (epoch > 0) {
                sb.append(" [encrypted]");
            } else {
                switch (contentType) {
                    case 20 -> { // ChangeCipherSpec
                        sb.append(" value=").append(fragLen >= 1 ? buf[fragStart] & 0xFF : '?');
                    }
                    case 21 -> { // Alert
                        if (fragLen >= 2) {
                            sb.append(" alertLevel=").append(alertLevel(buf[fragStart] & 0xFF));
                            sb.append(" alertDesc=").append(alertDesc(buf[fragStart + 1] & 0xFF));
                        }
                    }
                    case 22 -> { // Handshake
                        if (fragLen >= 12) {
                            int hsType     = buf[fragStart] & 0xFF;
                            int hsBodyLen  = ((buf[fragStart + 1] & 0xFF) << 16) | ((buf[fragStart + 2] & 0xFF) << 8) | (buf[fragStart + 3] & 0xFF);
                            int msgSeq     = ((buf[fragStart + 4] & 0xFF) << 8) | (buf[fragStart + 5] & 0xFF);
                            int fragOffset = ((buf[fragStart + 6] & 0xFF) << 16) | ((buf[fragStart + 7] & 0xFF) << 8) | (buf[fragStart + 8] & 0xFF);
                            int fragLength = ((buf[fragStart + 9] & 0xFF) << 16) | ((buf[fragStart + 10] & 0xFF) << 8) | (buf[fragStart + 11] & 0xFF);
                            sb.append(" hs=").append(handshakeType(hsType));
                            sb.append(" msgSeq=").append(msgSeq);
                            sb.append(" fragOffset=").append(fragOffset);
                            sb.append(" fragLength=").append(fragLength);
                            sb.append(" bodyLen=").append(hsBodyLen);
                        }
                    }
                }
            }

            log.debug(sb.toString());
            pos = fragStart + fragLen;
        }
    }

    private static String contentTypeName(int type) {
        return switch (type) {
            case 20 -> "ChangeCipherSpec";
            case 21 -> "Alert";
            case 22 -> "Handshake";
            case 23 -> "ApplicationData";
            default -> String.valueOf(type);
        };
    }

    private static String dtlsVersion(int major, int minor) {
        if (major == 0xFE && minor == 0xFF) return "DTLS1.0";
        if (major == 0xFE && minor == 0xFD) return "DTLS1.2";
        return String.format("0x%02x%02x", major, minor);
    }

    private static String handshakeType(int type) {
        return switch (type) {
            case 1  -> "ClientHello";
            case 2  -> "ServerHello";
            case 3  -> "HelloVerifyRequest";
            case 4  -> "NewSessionTicket";
            case 11 -> "Certificate";
            case 12 -> "ServerKeyExchange";
            case 13 -> "CertificateRequest";
            case 14 -> "ServerHelloDone";
            case 15 -> "CertificateVerify";
            case 16 -> "ClientKeyExchange";
            case 20 -> "Finished";
            default -> String.valueOf(type);
        };
    }

    private static String alertLevel(int level) {
        return switch (level) {
            case 1 -> "warning";
            case 2 -> "fatal";
            default -> String.valueOf(level);
        };
    }

    private static String alertDesc(int desc) {
        return switch (desc) {
            case 0   -> "close_notify";
            case 10  -> "unexpected_message";
            case 20  -> "bad_record_mac";
            case 21  -> "decryption_failed";
            case 22  -> "record_overflow";
            case 30  -> "decompression_failure";
            case 40  -> "handshake_failure";
            case 42  -> "bad_certificate";
            case 43  -> "unsupported_certificate";
            case 44  -> "certificate_revoked";
            case 45  -> "certificate_expired";
            case 46  -> "certificate_unknown";
            case 47  -> "illegal_parameter";
            case 48  -> "unknown_ca";
            case 49  -> "access_denied";
            case 50  -> "decode_error";
            case 51  -> "decrypt_error";
            case 70  -> "protocol_version";
            case 71  -> "insufficient_security";
            case 80  -> "internal_error";
            case 86  -> "inappropriate_fallback";
            case 90  -> "user_canceled";
            case 100 -> "no_renegotiation";
            case 110 -> "unsupported_extension";
            case 115 -> "unknown_psk_identity";
            case 116 -> "certificate_required";
            default  -> String.valueOf(desc);
        };
    }
}
