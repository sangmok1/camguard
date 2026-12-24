package com.smlee.camguard;

import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import org.json.JSONArray;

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
 *
 * Liveness is determined by TCP connect (not InetAddress.isReachable, which
 * needs ICMP/root on Android and silently stalls). A host is "alive" if any
 * probe port accepts a connection; camera-specific ports raise the suspicion
 * score. MAC/OUI is best-effort (ARP table is restricted on Android 10+).
 *
 * All scanning is local and on-demand; nothing is uploaded.
 */
@CapacitorPlugin(name = "NetworkScan")
public class NetworkScanPlugin extends Plugin {

    // Broad liveness set: if ANY accepts a connection the host is alive.
    private static final int[] PROBE_PORTS = {
        80, 443, 8080, 554, 8554, 8000, 8888, 81, 88, 8081, 37777, 34567,
        9000, 22, 23, 5000, 1883, 9999, 8899
    };

    // Camera/DVR/NVR ports that specifically raise suspicion.
    private static final int[] CAMERA_PORTS = {554, 8554, 10554, 37777, 34567, 8899, 8000, 88, 8080, 80};

    private static final Map<String, String[]> OUI = new HashMap<>();
    static {
        put("4419B6", "Hikvision", "cam"); put("4CBD8F", "Hikvision", "cam");
        put("C056E3", "Hikvision", "cam"); put("BCAD28", "Hikvision", "cam");
        put("2857BE", "Hikvision", "cam"); put("18680F", "Hikvision", "cam");
        put("3CEF8C", "Dahua", "cam"); put("9002A9", "Dahua", "cam");
        put("14A78B", "Dahua", "cam"); put("08EDED", "Dahua", "cam"); put("E07C62", "Dahua", "cam");
        put("240AC4", "Espressif", "cam"); put("30AEA4", "Espressif", "cam");
        put("3C71BF", "Espressif", "cam"); put("840D8E", "Espressif", "cam");
        put("8CAAB5", "Espressif", "cam"); put("A4CF12", "Espressif", "cam");
        put("246F28", "Espressif", "cam"); put("7C9EBD", "Espressif", "cam");
        put("84CCA8", "Espressif", "cam"); put("D8A01D", "Espressif", "cam");
        put("ECFABC", "Espressif", "cam"); put("B4E62D", "Espressif", "cam");
        put("5CCF7F", "Espressif", "cam"); put("18FE34", "Espressif", "cam");
        put("00E04C", "Realtek", "iot"); put("525400", "Realtek/QEMU", "iot");
        put("286C07", "Xiaomi", "iot"); put("50EC50", "Xiaomi", "iot");
        put("640980", "Xiaomi", "iot"); put("7811DC", "Xiaomi", "iot");
        put("64B473", "Xiaomi", "iot"); put("F0B429", "Xiaomi", "iot"); put("286D97", "Xiaomi", "iot");
        put("D81F12", "Tuya", "cam"); put("68572D", "Tuya", "cam");
        put("10D561", "Shenzhen Bilian", "cam"); put("C8478C", "Shenzhen", "cam");
        put("2CAA8E", "Wyze", "cam"); put("7C78B2", "Eufy/Anker", "cam"); put("9C8ECD", "Amcrest", "cam");
        put("001252", "HiSilicon-gen", "cam");
    }
    private static void put(String oui, String v, String kind) { OUI.put(oui, new String[]{v, kind}); }

    @PluginMethod
    public void scan(final PluginCall call) {
        final int portTimeout = call.getInt("portTimeout", 300);
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    call.resolve(doScan(portTimeout));
                } catch (Exception e) {
                    call.reject("scan_failed: " + e.getMessage());
                }
            }
        }).start();
    }

    private JSObject doScan(int portTimeout) throws Exception {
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

        String base = localIp.substring(0, localIp.lastIndexOf('.') + 1);
        out.put("localIp", localIp);
        out.put("subnet", base + "0/24");

        // TCP-connect sweep: probe every host's ports in parallel.
        final Map<String, JSONArray> openMap = new ConcurrentHashMap<>();
        ExecutorService pool = Executors.newFixedThreadPool(80);
        final CountDownLatch latch = new CountDownLatch(254);
        final int pt = portTimeout;
        for (int i = 1; i <= 254; i++) {
            final String ip = base + i;
            pool.execute(new Runnable() {
                @Override public void run() {
                    try {
                        JSONArray open = new JSONArray();
                        for (int port : PROBE_PORTS) {
                            if (isOpen(ip, port, pt)) open.put(port);
                        }
                        if (open.length() > 0) openMap.put(ip, open);
                    } finally {
                        latch.countDown();
                    }
                }
            });
        }
        latch.await(40, TimeUnit.SECONDS);
        pool.shutdownNow();

        // make sure our own host is listed even if it has nothing open
        if (!openMap.containsKey(localIp)) openMap.put(localIp, new JSONArray());

        Map<String, String> arp = readArp();

        List<String> ips = new ArrayList<>(openMap.keySet());
        Collections.sort(ips, (a, b) -> lastOctet(a) - lastOctet(b));

        for (String ip : ips) {
            JSObject h = new JSObject();
            h.put("ip", ip);
            String mac = arp.get(ip);
            h.put("mac", mac);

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
            h.put("openPorts", open);

            int score = 0;
            boolean rtsp = has(open, 554) || has(open, 8554) || has(open, 10554);
            boolean dvr = has(open, 37777) || has(open, 34567) || has(open, 8899);
            boolean onvifish = has(open, 80) || has(open, 8080) || has(open, 8000) || has(open, 88);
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
        out.put("method", "tcp-connect");
        return out;
    }

    private static int lastOctet(String ip) {
        try { return Integer.parseInt(ip.substring(ip.lastIndexOf('.') + 1)); }
        catch (Exception e) { return 0; }
    }

    private static boolean has(JSONArray a, int v) {
        if (a == null) return false;
        for (int i = 0; i < a.length(); i++) if (a.optInt(i) == v) return true;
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
                for (InetAddress addr : Collections.list(nif.getInetAddresses())) {
                    if (addr.isLoopbackAddress()) continue;
                    String ip = addr.getHostAddress();
                    if (ip == null || ip.contains(":")) continue;
                    if (name.startsWith("wlan") || name.startsWith("ap") || name.startsWith("eth")) return ip;
                }
            }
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

    private Map<String, String> readArp() {
        Map<String, String> map = new HashMap<>();
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader("/proc/net/arp"));
            String line = br.readLine();
            while ((line = br.readLine()) != null) {
                String[] p = line.split("\\s+");
                if (p.length >= 4) {
                    String ip = p[0], mac = p[3];
                    if (mac != null && !mac.equals("00:00:00:00:00:00") && mac.contains(":")) map.put(ip, mac);
                }
            }
        } catch (Exception ignored) {
        } finally {
            if (br != null) try { br.close(); } catch (Exception ignored) {}
        }
        return map;
    }
}
