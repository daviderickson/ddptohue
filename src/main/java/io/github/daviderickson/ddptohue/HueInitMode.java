package io.github.daviderickson.ddptohue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import javax.net.ssl.*;
import java.io.*;
import java.net.URI;
import java.net.http.*;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.*;

/**
 * Registers a new credential with the Hue bridge, then discovers and prints
 * all Entertainment groups with their channel/light assignments, and writes
 * (or overwrites) the properties file.
 *
 * Usage: ddptohue init <bridge-ip> <username> [properties-file]
 *
 * <username> is sent as the "devicetype" in the Hue API registration call.
 * The bridge responds with the actual app key ("username") and "clientkey"
 * that are needed for DTLS streaming.  Press the link button on the bridge
 * before running this command.
 */
public class HueInitMode {

    private final String bridgeIp;
    private final String deviceType;
    private final String propertiesPath;
    private final HttpClient http;
    private final ObjectMapper mapper = new ObjectMapper();

    public HueInitMode(String bridgeIp, String deviceType, String propertiesPath) throws Exception {
        this.bridgeIp       = bridgeIp;
        this.deviceType     = deviceType;
        this.propertiesPath = propertiesPath;
        this.http           = HttpClient.newBuilder().sslContext(trustAllSslContext()).build();
    }

    public void run() throws Exception {
        System.out.println("Press the link button on your Hue bridge, then press Enter...");
        //noinspection ResultOfMethodCallIgnored
        System.in.read();

        // --- Register with the bridge ---
        String regBody = "{\"devicetype\":\"" + deviceType + "\",\"generateclientkey\":true}";
        JsonNode regRoot = mapper.readTree(post("https://" + bridgeIp + "/api", regBody));

        if (regRoot.get(0).has("error")) {
            System.err.println("Bridge error: " + regRoot.get(0).get("error").get("description").asText());
            System.err.println("Make sure you pressed the link button within the last 30 seconds.");
            return;
        }

        JsonNode success   = regRoot.get(0).get("success");
        String username    = success.get("username").asText();
        String clientkey   = success.get("clientkey").asText();
        System.out.println("Registered successfully.");
        System.out.println("  Username  : " + username);
        System.out.println("  Client key: " + clientkey);

        // --- Query lights ---
        JsonNode lights = mapper.readTree(get("https://" + bridgeIp + "/api/" + username + "/lights"));

        // --- Query groups, filter Entertainment ---
        JsonNode groups = mapper.readTree(get("https://" + bridgeIp + "/api/" + username + "/groups"));

        // Ordered map so we print groups in numeric order
        Map<String, EntertainmentGroup> entGroups = new LinkedHashMap<>();
        List<String> sortedGroupIds = new ArrayList<>();
        groups.fields().forEachRemaining(e -> sortedGroupIds.add(e.getKey()));
        sortedGroupIds.sort(Comparator.comparingInt(Integer::parseInt));

        for (String groupId : sortedGroupIds) {
            JsonNode g = groups.get(groupId);
            if (!"Entertainment".equals(g.path("type").asText())) continue;

            String groupName = g.path("name").asText("Group " + groupId);
            List<ChannelEntry> channels = new ArrayList<>();
            JsonNode groupLights = g.path("lights");
            for (int i = 0; i < groupLights.size(); i++) {
                String lightId   = groupLights.get(i).asText();
                String lightName = lights.path(lightId).path("name").asText("Light " + lightId);
                channels.add(new ChannelEntry(i, lightId, lightName));
            }
            entGroups.put(groupId, new EntertainmentGroup(groupId, groupName, channels));
        }

        // --- Print results ---
        if (entGroups.isEmpty()) {
            System.out.println("\nNo Entertainment groups found.");
            System.out.println("Create one in the Philips Hue app under Settings → Entertainment areas.");
        } else {
            System.out.println("\nEntertainment groups:");
            for (EntertainmentGroup eg : entGroups.values()) {
                System.out.println("  Group " + eg.id + ": \"" + eg.name + "\"");
                for (ChannelEntry ch : eg.channels) {
                    System.out.printf("    Channel %d: %s (light id: %s)%n",
                            ch.channel, ch.lightName, ch.lightId);
                }
            }
        }

        // --- Write properties file ---
        writeProperties(username, clientkey, entGroups);
    }

    private void writeProperties(String username, String clientkey,
                                 Map<String, EntertainmentGroup> entGroups) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("bridge.ip=").append(bridgeIp).append("\n");
        sb.append("bridge.username=").append(username).append("\n");
        sb.append("bridge.clientkey=").append(clientkey).append("\n");

        if (entGroups.size() == 1) {
            String onlyId = entGroups.keySet().iterator().next();
            sb.append("entertainment.group.id=").append(onlyId).append("\n");
        } else if (entGroups.isEmpty()) {
            sb.append("entertainment.group.id=\n");
        } else {
            sb.append("\n# Multiple entertainment groups found — uncomment the one to use:\n");
            for (EntertainmentGroup eg : entGroups.values()) {
                sb.append("# entertainment.group.id=").append(eg.id)
                  .append("  # ").append(eg.name).append("\n");
            }
            sb.append("entertainment.group.id=\n");
        }

        sb.append("\n# Channel mappings: channel.<hue-channel>=<ddp-pixel-index>\n");
        sb.append("# DDP pixel 0 = bytes 0-2 (R,G,B), pixel 1 = bytes 3-5, etc.\n");

        if (!entGroups.isEmpty()) {
            sb.append("#\n");
            for (EntertainmentGroup eg : entGroups.values()) {
                sb.append("# Group ").append(eg.id).append(": \"").append(eg.name).append("\"\n");
                for (ChannelEntry ch : eg.channels) {
                    sb.append("#   channel.").append(ch.channel).append("=").append(ch.channel)
                      .append("  # ").append(ch.lightName).append("\n");
                }
            }
        }

        // If exactly one group, emit ready-to-use default mappings (identity: channel N → pixel N)
        if (entGroups.size() == 1) {
            EntertainmentGroup eg = entGroups.values().iterator().next();
            sb.append("\n# Default mappings for \"").append(eg.name)
              .append("\" (edit the pixel indices to match your DDP source):\n");
            for (ChannelEntry ch : eg.channels) {
                sb.append("channel.").append(ch.channel).append("=").append(ch.channel).append("\n");
            }
        }

        try (PrintWriter pw = new PrintWriter(new FileWriter(propertiesPath))) {
            pw.print(sb);
        }
        System.out.println("\nConfiguration written to: " + propertiesPath);
    }

    // --- HTTP helpers ---

    private String get(String url) throws Exception {
        HttpRequest req = HttpRequest.newBuilder().uri(URI.create(url)).GET().build();
        return http.send(req, HttpResponse.BodyHandlers.ofString()).body();
    }

    private String post(String url, String body) throws Exception {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        return http.send(req, HttpResponse.BodyHandlers.ofString()).body();
    }

    @SuppressWarnings("java:S4830")
    private static SSLContext trustAllSslContext() throws Exception {
        TrustManager[] trustAll = new TrustManager[]{
            new X509TrustManager() {
                public X509Certificate[] getAcceptedIssuers()                 { return new X509Certificate[0]; }
                public void checkClientTrusted(X509Certificate[] c, String a) {}
                public void checkServerTrusted(X509Certificate[] c, String a) {}
            }
        };
        SSLContext sc = SSLContext.getInstance("TLS");
        sc.init(null, trustAll, new SecureRandom());
        return sc;
    }

    // --- Value types ---

    private record EntertainmentGroup(String id, String name, List<ChannelEntry> channels) {}

    private record ChannelEntry(int channel, String lightId, String lightName) {}
}
