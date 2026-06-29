package io.github.daviderickson.ddptohue;

import java.net.DatagramPacket;
import java.net.DatagramSocket;

/**
 * DDPToHue — bridges DDP (Distributed Display Protocol) UDP packets to the
 * Philips Hue Entertainment API.
 *
 * Usage:
 *   java -jar ddptohue.jar [path/to/ddptohue.properties]
 *
 * Default config file: ddptohue.properties in the working directory.
 *
 * Example config:
 *   bridge.ip=192.168.1.100
 *   bridge.username=abc123def456...
 *   bridge.clientkey=AABBCCDDEEFF...  (32-byte hex from Hue API registration)
 *   entertainment.group.id=1
 *   # Map Hue channel 0 → DDP pixel 0, channel 1 → DDP pixel 1, etc.
 *   channel.0=0
 *   channel.1=1
 *   channel.2=2
 *
 * DDP listens on UDP port 4048 (the standard DDP port).
 * Compatible with xLights, WLED, and other DDP senders.
 */
public class DDPToHue {

    private static final int DDP_PORT    = 4048;
    private static final int MAX_UDP_LEN = 65535;

    public static void main(String[] args) throws Exception {
        String configPath = args.length > 0 ? args[0] : "ddptohue.properties";
        HueConfig config  = HueConfig.load(configPath);

        HueEntertainmentClient hue = new HueEntertainmentClient(config);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.out.println("Shutting down...");
            hue.close();
        }));

        hue.enableStreaming();
        hue.connect();

        System.out.println("Listening for DDP packets on UDP port " + DDP_PORT + "...");

        byte[] buf = new byte[MAX_UDP_LEN];
        DatagramPacket udpPacket = new DatagramPacket(buf, buf.length);

        try (DatagramSocket ddpSocket = new DatagramSocket(DDP_PORT)) {
            while (!Thread.currentThread().isInterrupted()) {
                ddpSocket.receive(udpPacket);

                DDPPacket ddp = DDPPacket.parse(udpPacket.getData(), udpPacket.getLength());
                if (ddp == null) continue;

                hue.sendLightData(ddp, config.getChannelMappings());
            }
        }
    }
}
