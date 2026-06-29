package io.github.daviderickson.ddptohue;

/**
 * Parses a DDP (Distributed Display Protocol) UDP packet.
 *
 * Header layout (10 bytes):
 *   [0]   flags  — bits 7-6: version (01=v1), bit 4: timecode present, bit 0: push
 *   [1]   type   — 0x8A is the WLED/xLights de-facto standard for 8-bit RGB
 *   [2-3] id     — big-endian uint16
 *   [4-7] offset — big-endian uint32, byte offset into destination pixel buffer
 *   [8-9] length — big-endian uint16, byte count of data payload
 *   [10+] optional 4-byte timecode if FLAG_TIMECODE is set, then pixel data
 */
public class DDPPacket {

    // From the WLED / xLights practical convention (most common DDP senders)
    private static final int FLAG_PUSH     = 0x01;
    private static final int FLAG_TIMECODE = 0x10;

    private static final int HEADER_SIZE   = 10;
    private static final int TIMECODE_SIZE = 4;

    private final int flags;
    private final long offset;
    private final byte[] data;

    private DDPPacket(int flags, long offset, byte[] data) {
        this.flags  = flags;
        this.offset = offset;
        this.data   = data;
    }

    /**
     * Returns null if the packet is too short or the data length field is inconsistent.
     */
    public static DDPPacket parse(byte[] raw, int length) {
        if (length < HEADER_SIZE) return null;

        int flags   = raw[0] & 0xFF;
        long offset = ((long)(raw[4] & 0xFF) << 24)
                    | ((long)(raw[5] & 0xFF) << 16)
                    | ((long)(raw[6] & 0xFF) <<  8)
                    |  (long)(raw[7] & 0xFF);
        int dataLen = ((raw[8] & 0xFF) << 8) | (raw[9] & 0xFF);

        int dataStart = HEADER_SIZE + ((flags & FLAG_TIMECODE) != 0 ? TIMECODE_SIZE : 0);
        if (length < dataStart + dataLen) return null;

        byte[] data = new byte[dataLen];
        System.arraycopy(raw, dataStart, data, 0, dataLen);
        return new DDPPacket(flags, offset, data);
    }

    /** True when the sender wants the device to output immediately. */
    public boolean isPush() { return (flags & FLAG_PUSH) != 0; }

    /** Byte offset into the destination pixel buffer where this data starts. */
    public long getOffset() { return offset; }

    /** Raw pixel bytes (R,G,B triples for standard 8-bit RGB streams). */
    public byte[] getData() { return data; }
}
