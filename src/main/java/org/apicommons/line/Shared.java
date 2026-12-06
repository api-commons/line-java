package org.apicommons.line;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Shared state (BOUNDARIES.md#shared-state): a boundary's limits counted across every
 * line in it. Lines count locally and sync deltas for totals every 500 ms; if the
 * service is down they keep enforcing what they know.
 */
public final class Shared {
    /** Names this process for as long as it runs (service.instance.id). */
    public static final String INSTANCE_ID = java.util.HexFormat.of().formatHex(new java.security.SecureRandom().generateSeed(16));

    private static final HttpClient CLIENT = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();

    private static final class Counter {
        final String id;
        final long window, start;
        double total, pending;
        Counter(String id, long window, long start) { this.id = id; this.window = window; this.start = start; }
    }

    private final String url, boundary;
    private final Map<String, Counter> counters = new HashMap<>();
    private volatile boolean failing;

    public Shared(String url, String boundary) { this.url = url; this.boundary = boundary; }

    /** The clock-aligned window a moment falls in: its start, in unix seconds. */
    public static long windowStart(long nowMs, long windowMs) {
        long w = Math.max(1, windowMs / 1000);
        return nowMs / 1000 / w * w;
    }

    /** Count amount; the boundary's count in this window, as far as this line knows. */
    public synchronized double add(String id, long windowMs, long start, double amount) {
        Counter c = counters.computeIfAbsent(id + "@" + start, k -> new Counter(id, Math.max(1, windowMs / 1000), start));
        c.pending += amount;
        return c.total + c.pending;
    }

    public double known(String id, long windowMs, long start) { return add(id, windowMs, start, 0); }

    @SuppressWarnings("unchecked")
    void sync() {
        long now = System.currentTimeMillis() / 1000;
        List<Map<String, Object>> out = new ArrayList<>();
        synchronized (this) {
            counters.entrySet().removeIf(e -> e.getValue().start + 2 * e.getValue().window < now && e.getValue().pending == 0);
            for (Counter c : counters.values()) {
                if (c.pending == 0) continue;
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("id", c.id);
                m.put("window", c.window);
                m.put("start", c.start);
                m.put("delta", c.pending);
                out.add(m);
            }
        }
        if (out.isEmpty()) return;
        Map<String, Object> msg = new LinkedHashMap<>();
        msg.put("boundary", boundary);
        msg.put("instance", INSTANCE_ID);
        msg.put("counters", out);
        Object reply;
        try {
            HttpResponse<String> r = CLIENT.send(HttpRequest.newBuilder(URI.create(url + "/sync")).timeout(Duration.ofSeconds(2))
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(Json.write(msg))).build(),
                    HttpResponse.BodyHandlers.ofString());
            if (r.statusCode() != 200) throw new java.io.IOException("HTTP " + r.statusCode());
            reply = Config.parse(r.body());
        } catch (Exception e) {
            if (!failing) System.err.println("line: shared state " + url + " unreachable, enforcing locally: " + e);
            failing = true;
            return;
        }
        if (failing) System.err.println("line: shared state " + url + " reachable again");
        failing = false;
        Map<String, Double> sent = new HashMap<>();
        for (Map<String, Object> c : out) sent.put(c.get("id") + "@" + c.get("start"), (Double) c.get("delta"));
        if (!(reply instanceof Map<?, ?> rm) || !(rm.get("counters") instanceof List<?> list)) return;
        synchronized (this) {
            for (Object o : list) {
                if (!(o instanceof Map<?, ?> r) || !(r.get("total") instanceof Number total)) continue;
                String k = r.get("id") + "@" + (r.get("start") instanceof Number s ? s.longValue() : r.get("start"));
                Counter c = counters.get(k);
                if (c == null || Double.isNaN(total.doubleValue())) continue;
                c.pending -= sent.getOrDefault(k, 0.0); // what arrived since the sync was sent stays pending
                c.total = total.doubleValue();
            }
        }
    }

    /** Sync every 500 ms until stopped; the returned action stops it after a final sync. */
    public Runnable start() {
        java.util.concurrent.atomic.AtomicBoolean stop = new java.util.concurrent.atomic.AtomicBoolean();
        Thread t = Thread.ofVirtual().start(() -> {
            while (!stop.get()) {
                try { Thread.sleep(500); } catch (InterruptedException e) { break; }
                if (!stop.get()) sync();
            }
        });
        return () -> {
            stop.set(true);
            t.interrupt();
            Thread.ofVirtual().start(this::sync);
        };
    }
}
