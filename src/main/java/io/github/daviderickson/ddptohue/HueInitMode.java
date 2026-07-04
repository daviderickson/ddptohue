package io.github.daviderickson.ddptohue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.*;
import java.io.*;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.*;

/**
 * Registers a new credential with the Hue bridge, then discovers and prints
 * all Entertainment configurations with their channel/light assignments via the
 * CLIP v2 API, and writes (or overwrites) the properties file.
 *
 * Usage: ddptohue init <bridge-ip> <username> [properties-file]
 *
 * <username> is sent as the "devicetype" in the Hue API registration call.
 * The bridge responds with the actual app key ("username") and "clientkey"
 * that are needed for DTLS streaming.  Press the link button on the bridge
 * before running this command.
 *
 * CLIP v2 endpoints used:
 *   POST /api                                         — registration (unchanged from v1)
 *   GET  /clip/v2/resource/device                     — device names (light names)
 *   GET  /clip/v2/resource/entertainment_configuration — entertainment areas
 */
public class HueInitMode {

    private static final Logger log = LoggerFactory.getLogger(HueInitMode.class);

    // HttpsURLConnection lets us set a HostnameVerifier directly, which reliably
    // bypasses SAN/hostname checking for the Hue bridge's self-signed cert.
    @SuppressWarnings("java:S4830")
    private static final SSLSocketFactory TRUST_ALL_FACTORY;
    private static final HostnameVerifier TRUST_ALL_VERIFIER = (host, session) -> true;

    static {
        try {
            TrustManager[] trustAll = new TrustManager[]{
                new X509TrustManager() {
                    public X509Certificate[] getAcceptedIssuers()                 { return new X509Certificate[0]; }
                    public void checkClientTrusted(X509Certificate[] c, String a) {}
                    public void checkServerTrusted(X509Certificate[] c, String a) {}
                }
            };
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, trustAll, new SecureRandom());
            TRUST_ALL_FACTORY = sc.getSocketFactory();
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private final String bridgeIp;
    private final String deviceType;
    private final String propertiesPath;
    private final ObjectMapper mapper = new ObjectMapper();

    public HueInitMode(String bridgeIp, String deviceType, String propertiesPath) {
        this.bridgeIp       = bridgeIp;
        this.deviceType     = deviceType;
        this.propertiesPath = propertiesPath;
    }

    public void run() throws Exception {
        log.info("Press the link button on your Hue bridge, then press Enter...");
        //noinspection ResultOfMethodCallIgnored
        System.in.read();

        // --- Register with the bridge (same endpoint as v1) ---
        String regBody = "{\"devicetype\":\"" + deviceType + "\",\"generateclientkey\":true}";
        JsonNode regRoot = mapper.readTree(post("https://" + bridgeIp + "/api", regBody));

        if (regRoot.get(0).has("error")) {
            log.error("Bridge error: {}", regRoot.get(0).get("error").get("description").asText());
            log.error("Make sure you pressed the link button within the last 30 seconds.");
            return;
        }

        JsonNode success = regRoot.get(0).get("success");
        String username  = success.get("username").asText();
        String clientkey = success.get("clientkey").asText();
        log.info("Registered successfully.");
        log.info("  Username  : {}", username);
        log.info("  Client key: {}", clientkey);

        // --- Build map: entertainment service rid → light name (CLIP v2) ---
        // Entertainment channel members reference an "entertainment" service by rid.
        // That service is listed under the device resource (not the light resource),
        // and the device carries the user-visible name.
        JsonNode devicesRoot = mapper.readTree(get("https://" + bridgeIp + "/clip/v2/resource/device", username));
        Map<String, String> ridToLightName = new HashMap<>();
        for (JsonNode device : devicesRoot.path("data")) {
            String name = device.path("metadata").path("name").asText("Unknown device");
            for (JsonNode svc : device.path("services")) {
                if ("entertainment".equals(svc.path("rtype").asText())) {
                    ridToLightName.put(svc.path("rid").asText(), name);
                }
            }
        }

        // --- Query entertainment configurations (CLIP v2) ---
        JsonNode entRoot = mapper.readTree(
                get("https://" + bridgeIp + "/clip/v2/resource/entertainment_configuration", username));

        Map<String, EntertainmentGroup> entGroups = new LinkedHashMap<>();
        for (JsonNode cfg : entRoot.path("data")) {
            String id   = cfg.path("id").asText();
            String name = cfg.path("metadata").path("name").asText("Group " + id);

            List<ChannelEntry> channels = new ArrayList<>();
            for (JsonNode ch : cfg.path("channels")) {
                int channelId = ch.path("channel_id").asInt();
                // A channel can have multiple members (e.g. gradient strips); use the first.
                String rid       = ch.path("members").path(0).path("service").path("rid").asText();
                String lightName = ridToLightName.getOrDefault(rid, "Light " + rid);
                channels.add(new ChannelEntry(channelId, lightName));
            }
            channels.sort(Comparator.comparingInt(c -> c.channelId));
            entGroups.put(id, new EntertainmentGroup(id, name, channels));
        }

        // --- Print results ---
        if (entGroups.isEmpty()) {
            log.warn("No Entertainment configurations found.");
            log.warn("Create one in the Philips Hue app under Settings -> Entertainment areas.");
        } else {
            log.info("Entertainment configurations:");
            for (EntertainmentGroup eg : entGroups.values()) {
                log.info("  \"{}\"  id: {}", eg.name, eg.id);
                for (ChannelEntry ch : eg.channels) {
                    log.info("    Channel {}: {}", ch.channelId, ch.lightName);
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
            sb.append("entertainment.group.id=").append(entGroups.keySet().iterator().next()).append("\n");
        } else if (entGroups.isEmpty()) {
            sb.append("entertainment.group.id=\n");
        } else {
            sb.append("\n# Multiple entertainment configurations found — uncomment the one to use:\n");
            for (EntertainmentGroup eg : entGroups.values()) {
                sb.append("# entertainment.group.id=").append(eg.id)
                  .append("  # ").append(eg.name).append("\n");
            }
            sb.append("entertainment.group.id=\n");
        }

        sb.append("\n# Channel mappings: channel.<hue-channel-id>=<ddp-pixel-index>\n");
        sb.append("# DDP pixel 0 = bytes 0-2 (R,G,B), pixel 1 = bytes 3-5, etc.\n");

        if (!entGroups.isEmpty()) {
            sb.append("#\n");
            for (EntertainmentGroup eg : entGroups.values()) {
                sb.append("# \"").append(eg.name).append("\"  id: ").append(eg.id).append("\n");
                for (ChannelEntry ch : eg.channels) {
                    sb.append("#   channel.").append(ch.channelId).append("=").append(ch.channelId)
                      .append("  # ").append(ch.lightName).append("\n");
                }
            }
        }

        if (entGroups.size() == 1) {
            EntertainmentGroup eg = entGroups.values().iterator().next();
            sb.append("\n# Default mappings for \"").append(eg.name)
              .append("\" (edit the pixel indices to match your DDP source):\n");
            for (ChannelEntry ch : eg.channels) {
                sb.append("channel.").append(ch.channelId).append("=").append(ch.channelId).append("\n");
            }
        }

        try (PrintWriter pw = new PrintWriter(new FileWriter(propertiesPath))) {
            pw.print(sb);
        }
        log.info("Configuration written to: {}", propertiesPath);
    }

    // --- HTTPS helpers ---

    private static String get(String url, String appKey) throws Exception {
        HttpsURLConnection conn = open(url, appKey);
        conn.setRequestMethod("GET");
        try (InputStream is = conn.getInputStream()) {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static String post(String url, String body) throws Exception {
        HttpsURLConnection conn = open(url, null);
        conn.setRequestMethod("POST");
        conn.setRequestProperty("Content-Type", "application/json");
        conn.setDoOutput(true);
        try (OutputStream os = conn.getOutputStream()) {
            os.write(body.getBytes(StandardCharsets.UTF_8));
        }
        try (InputStream is = conn.getInputStream()) {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static HttpsURLConnection open(String url, String appKey) throws Exception {
        HttpsURLConnection conn = (HttpsURLConnection) new URL(url).openConnection();
        conn.setSSLSocketFactory(TRUST_ALL_FACTORY);
        conn.setHostnameVerifier(TRUST_ALL_VERIFIER);
        if (appKey != null) {
            conn.setRequestProperty("hue-application-key", appKey);
        }
        return conn;
    }

    // --- Value types ---

    private record EntertainmentGroup(String id, String name, List<ChannelEntry> channels) {}

    private record ChannelEntry(int channelId, String lightName) {}
}
