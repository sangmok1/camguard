package com.smlee.camguard;

import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.FileReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Native LAN scanner for personal hidden-camera auditing.
 * Discovers live hosts on the local /24, probes camera-specific ports,
 * and best-effort maps MAC OUI to known camera / IoT chip vendors.
 *
 * Nothing is uploaded anywhere; all scanning is local and on-demand.
 */
@CapacitorPlugin(name = "NetworkScan")
public class NetworkScanPlugin extends Plugin {

    // Common camera / DVR / NVR / streaming ports.
    private static final int[] CAMERA_PORTS = {554, 8554, 80, 8080, 8000, 88, 81, 37777, 34567, 9000, 443, 8899, 10554};

    // Partial OUI table: first 3 MAC bytes -> vendor. Flagged = likely camera/IoT chip.
    private static final Map<String, String[]> OUI = new HashMap<>();
    static {
        // {vendor, "cam"|"iot"}
        // Hikvision
        put("4419B6", "Hikvision", "cam"); put("4CBD8F", "Hikvision", "cam");
        put("C056E3", "Hikvision", "cam"); put("BCAD28", "Hikvision", "cam");
        put("2857BE", "Hikvision", "cam"); put("18680F", "Hikvision", "cam");
        // Dahua
        put("3CEF8C", "Dahua", "cam"); put("9002A9", "Dahua", "cam");
        put("14A78B", "Dahua", "cam"); put("08EDED", "Dahua", "cam");
        put("E07C62", "Dahua", "cam");
        // Espressif (ESP32/ESP8266 — very common in cheap spy cams)
        put("240AC4", "Espressif", "cam"); put("30AEA4", "Espressif", "cam");
        put("3C71BF", "Espressif", "cam"); put("840D8E", "Espressif", "cam");
        put("8CAAB5", "Espressif", "cam"); put("A4CF12", "Espressif", "cam");
        put("246F28", "Espressif", "cam"); put("7C9EBD", "Espressif", "cam");
        put("84CCA8", "Espressif", "cam"); put("D8A01D", "Espressif", "cam");
        put("ECFABC", "Espressif", "cam"); put("B4E62D", "Espressif", "cam");
        put("5CCF7F", "Espressif", "cam"); put("18FE34", "Espressif", "cam");
        // Realtek (IoT SoC)
        put("00E04C", "Realtek", "iot"); put("525400", "Realtek/QEMU", "iot");
        // Xiaomi / smart cam ecosystem
        put("286C07", "Xiaomi", "iot"); put("50EC50", "Xiaomi", "iot");
        put("640980", "Xiaomi", "iot"); put("7811DC", "Xiaomi", "iot");
        put("64B473", "Xiaomi", "iot"); put("F0B429", "Xiaomi", "iot");
        put("286D97", "Xiaomi", "iot");
        // Tuya / Shenzhen generic smart (often cheap cams)
        put("D81F12", "Tuya", "cam"); put("68572D", "Tuya", "cam");
        put("10D561", "Shenzhen Bilian", "cam"); put("C8478C", "Shenzhen", "cam");
        // Wyze / Anker Eufy / Amcrest-ish
        put("2CAA8E", "Wyze", "cam"); put("7C78B2", "Eufy/Anker", "cam");
        put("9C8ECD", "Amcrest", "cam");
        // HiSilicon-based generic
        put("001252", "HiSilicon-gen", "cam");
    }
    private static void put(String oui, String v, String kind) { OUI.put(oui, new String[]{v, kind}); }

    @PluginMethod
    public void scan(final PluginCall call) {
        final int portTimeout = call.getInt("portTimeout", 350);
        final int hostTimeout = call.getInt("hostTimeout", 300);

        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    JSObject result = doScan(hostTimeout, portTimeout);
                    call.resolve(result);
                } catch (Exception e) {
                    call.reject("scan_failed: " + e.getMessage());
                }
            }
        }).start();
    }

    private JSObject doScan(int hostTimeout, int portTimeout) throws Exception {
        String localIp = getLocalIpv4();
        JSObject out = new JSObject();
        JSArray hostsArr = new JSArray();

        if (localIp == null) {
            out.put("localIp", null);
            out.put("subnet", null);
            out.put("hosts", hostsArr);
            out.put("note", "no_ipv4");
            return out;
        }

        String base = localIp.substring(0, localIp.lastIndexOf('.') + 1); // "192.168.0."
        out.put("localIp", localIp);
        out.put("subnet", base + "0/24");

        // 1) reachability sweep across .1 - .254
        final List<String> alive = Collections.synchronizedList(new ArrayList<String>());
        ExecutorService pool = Executors.newFixedThreadPool(64);
        final CountDownLatch latch = new CountDownLatch(254);
        final int ht = hostTimeout;
        for (int i = 1; i <= 254; i++) {
            final String ip = base + i;
            pool.execute(new Runnable() {
                @Override public void run() {
                    try {
                        InetAddress addr = InetAddress.getByName(ip);
                        if (addr.isReachable(ht)) alive.add(ip);
                    } catch (Exception ignored) {
                    } finally {
                        latch.countDown();
                    }
                }
            });
        }
        latch.await(25, TimeUnit.SECONDS);
        pool.shutdownNow();

        // ARP table (best effort; restricted on Android 10+)
        Map<String, String> arp = readArp();

        // 2) port-probe each live host
        ExecutorService pool2 = Executors.newFixedThreadPool(32);
        final Map<String, JSONArray> openMap = new ConcurrentHashMap<>();
        final CountDownLatch latch2 = new CountDownLatch(alive.size());
        final int pt = portTimeout;
        for (final String ip : new ArrayList<>(alive)) {
            pool2.execute(new Runnable() {
                @Override public void run() {
                    JSONArray open = new JSONArray();
                    for (int port : CAMERA_PORTS) {
                        if (isOpen(ip, port, pt)) open.put(port);
                    }
                    openMap.put(ip, open);
                    latch2.countDown();
                }
            });
        }
        latch2.await(30, TimeUnit.SECONDS);
        pool2.shutdownNow();

        // 3) assemble + score
        List<String> sorted = new ArrayList<>(alive);
        Collections.sort(sorted, (a, b) -> {
            int ai = Integer.parseInt(a.substring(a.lastIndexOf('.') + 1));
            int bi = Integer.parseInt(b.substring(b.lastIndexOf('.') + 1));
            return ai - bi;
        });

        for (String ip : sorted) {
            JSObject h = new JSObject();
            h.put("ip", ip);
            String mac = arp.get(ip);
            h.put("mac", mac != null ? mac : null);

            String vendor = null, kind = null;
            if (mac != null) {
                String oui = mac.replace(":", "").toUpperCase(Locale.US);
                if (oui.length() >= 6) {
                    String[] v = OUI.get(oui.substring(0, 6));
                    if (v != null) { vendor = v[0]; kind = v[1]; }
                }
            }
            h.put("vendor", vendor);

            JSONArray open = openMap.get(ip);
            if (open == null) open = new JSONArray();
            h.put("openPorts", open);

            // suspicion score: open camera ports + vendor hint
            int score = 0;
            boolean rtsp = contains(open, 554) || contains(open, 8554) || contains(open, 10554);
            boolean onvifish = contains(open, 80) || contains(open, 8080) || contains(open, 8000) || contains(open, 88);
            boolean dvr = contains(open, 37777) || contains(open, 34567) || contains(open, 8899);
            if (rtsp) score += 3;
            if (dvr) score += 3;
            if (onvifish) score += 1;
            if ("cam".equals(kind)) score += 3;
            if ("iot".equals(kind)) score += 1;

            String level = score >= 3 ? "high" : (score >= 1 ? "watch" : "normal");
            h.put("score", score);
            h.put("level", level);
            h.put("isSelf", ip.equals(localIp));
            hostsArr.put(h);
        }

        out.put("hosts", hostsArr);
        out.put("arpAvailable", !arp.isEmpty());
        return out;
    }

    private static boolean contains(JSONArray a, int v) {
        for (int i = 0; i < a.length(); i++) {
            if (a.optInt(i) == v) return true;
        }
        return false;
    }

    private boolean isOpen(String host, int port, int timeout) {
        Socket s = new Socket();
        try {
            s.connect(new InetSocketAddress(host, port), timeout);
            return true;
        } catch (Exception e) {
            return false;
        } finally {
            try { s.close(); } catch (Exception ignored) {}
        }
    }

    private String getLocalIpv4() {
        try {
            for (NetworkInterface nif : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!nif.isUp() || nif.isLoopback()) continue;
                String name = nif.getName().toLowerCase(Locale.US);
                // prefer wifi
                for (InetAddress addr : Collections.list(nif.getInetAddresses())) {
                    if (addr.isLoopbackAddress()) continue;
                    String ip = addr.getHostAddress();
                    if (ip == null || ip.contains(":")) continue; // ipv4 only
                    if (name.startsWith("wlan") || name.startsWith("ap") || name.startsWith("eth")) {
                        return ip;
                    }
                }
            }
            // fallback: any non-loopback ipv4
            for (NetworkInterface nif : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!nif.isUp() || nif.isLoopback()) continue;
                for (InetAddress addr : Collections.list(nif.getInetAddresses())) {
                    String ip = addr.getHostAddress();
                    if (ip != null && !ip.contains(":") && !addr.isLoopbackAddress()) return ip;
                }
            }
        } catch (Exception ignored) {}
        return null;
    }

    /** Reads /proc/net/arp (ip -> mac). Returns empty map on Android 10+ where it's blocked. */
    private Map<String, String> readArp() {
        Map<String, String> map = new HashMap<>();
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader("/proc/net/arp"));
            String line = br.readLine(); // header
            while ((line = br.readLine()) != null) {
                String[] p = line.split("\\s+");
                if (p.length >= 4) {
                    String ip = p[0];
                    String mac = p[3];
                    if (mac != null && !mac.equals("00:00:00:00:00:00") && mac.contains(":")) {
                        map.put(ip, mac);
                    }
                }
            }
        } catch (Exception ignored) {
        } finally {
            if (br != null) try { br.close(); } catch (Exception ignored) {}
        }
        return map;
    }
}
