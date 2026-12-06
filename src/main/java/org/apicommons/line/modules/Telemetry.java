package org.apicommons.line.modules;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apicommons.line.Config;
import org.apicommons.line.ConfigError;
import org.apicommons.line.Json;
import org.apicommons.line.Modules;

/** telemetry: OpenTelemetry traces, logs and metrics over OTLP/HTTP JSON, with W3C Trace Context. */
public final class Telemetry implements Modules.Factory {
    /** Names this process for as long as it runs (service.instance.id). */
    static final String INSTANCE_ID = java.util.HexFormat.of().formatHex(new java.security.SecureRandom().generateSeed(16));

    private static final Pattern TRACEPARENT = Pattern.compile("00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})");
    private static final double[] BOUNDS = {0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10};
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Map<String, Object> SCOPE = Map.of("name", "line-java", "version", Config.SPEC_VERSION);

    private static final class Rec {
        String trace, span, parent, method, path, host;
        boolean sampled;
        int status;
        long start, end;
    }

    @Override
    @SuppressWarnings("unchecked")
    public Modules.Middleware build(Map<String, Object> block, Modules.Setup setup) throws Exception {
        Modules.strict(block, Set.of("otlp", "signals", "sampleRate"), "modules.telemetry");
        String base = String.valueOf(block.get("otlp"));
        if (!base.matches("https?://.+")) throw new ConfigError("modules.telemetry.otlp: an http(s) URL is required");
        List<String> signals = block.get("signals") instanceof List<?> s ? (List<String>) s : List.of("logs", "metrics", "traces");
        for (String sig : signals) if (!Set.of("logs", "metrics", "traces").contains(sig)) throw new ConfigError("modules.telemetry.signals: " + sig + " is not logs, metrics or traces");
        double rate = 1;
        if (block.containsKey("sampleRate")) {
            if (!(block.get("sampleRate") instanceof Number n) || n.doubleValue() < 0 || n.doubleValue() > 1) throw new ConfigError("modules.telemetry.sampleRate: must be between 0 and 1");
            rate = n.doubleValue();
        }
        List<String> endpoints = new ArrayList<>(List.of(base.replaceAll("/$", "")));
        Object name = setup.config().get("name");
        List<Object> attrs = new ArrayList<>(List.of(str("service.name", name == null ? "line" : String.valueOf(name)),
                str("service.instance.id", INSTANCE_ID), str("line.mode", String.valueOf(setup.config().get("mode")))));
        if (setup.config().get("upstream") != null) attrs.add(str("line.upstream", String.valueOf(setup.config().get("upstream"))));
        attrs.add(str("line.modules", String.join(",", setup.inForce())));
        if (setup.boundary() != null) {
            for (String u : setup.boundary().extraOtlp()) endpoints.add(u.replaceAll("/$", ""));
            attrs.add(str("line.boundary.id", setup.boundary().id()));
            attrs.add(str("line.boundary.version", setup.boundary().version()));
        }
        Map<String, Object> resource = Map.of("attributes", attrs);
        List<Rec> pending = new ArrayList<>();

        ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor(r -> { Thread t = new Thread(r, "line-telemetry"); t.setDaemon(true); return t; });
        Runnable flush = () -> {
            List<Rec> batch;
            synchronized (pending) {
                if (pending.isEmpty()) return;
                batch = new ArrayList<>(pending);
                pending.clear();
            }
            for (String endpoint : endpoints) {
                if (signals.contains("traces")) post(endpoint + "/v1/traces", traces(batch, resource));
                if (signals.contains("logs")) post(endpoint + "/v1/logs", logs(batch, resource));
                if (signals.contains("metrics")) post(endpoint + "/v1/metrics", metrics(batch, resource, setup));
            }
        };
        timer.scheduleAtFixedRate(flush, 1, 1, TimeUnit.SECONDS);
        // Replaced by a refresh: let in-flight requests finish, flush, stop.
        setup.options().onStop.add(() -> {
            timer.schedule(() -> { flush.run(); timer.shutdown(); }, 2, TimeUnit.SECONDS);
        });

        double sampleRate = rate;
        return (ex, next) -> {
            Rec r = new Rec();
            r.span = hex(8);
            r.method = ex.method;
            r.path = ex.path();
            r.host = ex.header("host") == null ? "" : ex.header("host");
            r.start = now();
            String tp = ex.header("traceparent");
            Matcher m = tp == null ? null : TRACEPARENT.matcher(tp);
            if (m != null && m.matches() && !m.group(1).equals("0".repeat(32))) {
                r.trace = m.group(1);
                r.parent = m.group(2);
                r.sampled = m.group(3).equals("01");
            } else {
                r.trace = hex(16);
                r.sampled = RANDOM.nextDouble() < sampleRate;
            }
            ex.setHeader("traceparent", "00-" + r.trace + "-" + r.span + "-" + (r.sampled ? "01" : "00"));
            ex.onFinish.add(() -> {
                r.status = ex.status;
                r.end = now();
                synchronized (pending) { pending.add(r); }
            });
            next.run();
        };
    }

    // Dropped on failure: telemetry never holds up the line.
    private static void post(String url, Object body) {
        HttpRequest req = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(3))
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(Json.write(body))).build();
        Modules.client().sendAsync(req, HttpResponse.BodyHandlers.discarding()).exceptionally(e -> null);
    }

    private static long now() {
        java.time.Instant i = java.time.Instant.now();
        return i.getEpochSecond() * 1_000_000_000L + i.getNano();
    }

    private static String hex(int n) {
        byte[] b = new byte[n];
        RANDOM.nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    private static Map<String, Object> str(String k, String v) { return Map.of("key", k, "value", Map.of("stringValue", v)); }

    private static Map<String, Object> num(String k, long v) { return Map.of("key", k, "value", Map.of("intValue", String.valueOf(v))); }

    private static List<Object> attrs(Rec r) {
        return List.of(str("http.request.method", r.method), str("url.path", r.path), num("http.response.status_code", r.status), str("server.address", r.host));
    }

    private static Map<String, Object> traces(List<Rec> batch, Map<String, Object> resource) {
        List<Object> spans = new ArrayList<>();
        for (Rec r : batch) {
            if (!r.sampled) continue;
            Map<String, Object> span = new LinkedHashMap<>();
            span.put("traceId", r.trace);
            span.put("spanId", r.span);
            if (r.parent != null) span.put("parentSpanId", r.parent);
            span.put("name", r.method);
            span.put("kind", 2);
            span.put("startTimeUnixNano", String.valueOf(r.start));
            span.put("endTimeUnixNano", String.valueOf(r.end));
            span.put("attributes", attrs(r));
            if (r.status >= 500) span.put("status", Map.of("code", 2));
            spans.add(span);
        }
        return Map.of("resourceSpans", List.of(Map.of("resource", resource, "scopeSpans", List.of(Map.of("scope", SCOPE, "spans", spans)))));
    }

    private static Map<String, Object> logs(List<Rec> batch, Map<String, Object> resource) {
        List<Object> records = new ArrayList<>();
        for (Rec r : batch) {
            Map<String, Object> rec = new LinkedHashMap<>();
            rec.put("timeUnixNano", String.valueOf(r.end));
            rec.put("severityNumber", 9);
            rec.put("severityText", "INFO");
            rec.put("body", Map.of("stringValue", r.method + " " + r.path + " " + r.status));
            rec.put("attributes", attrs(r));
            rec.put("traceId", r.trace);
            rec.put("spanId", r.span);
            records.add(rec);
        }
        return Map.of("resourceLogs", List.of(Map.of("resource", resource, "scopeLogs", List.of(Map.of("scope", SCOPE, "logRecords", records)))));
    }

    private static Map<String, Object> metrics(List<Rec> batch, Map<String, Object> resource, Modules.Setup setup) {
        Map<String, long[]> counts = new LinkedHashMap<>();
        Map<String, double[]> sums = new LinkedHashMap<>();
        Map<String, Rec> sample = new LinkedHashMap<>();
        long start = Long.MAX_VALUE, end = 0;
        for (Rec r : batch) {
            String k = r.method + " " + r.status;
            long[] buckets = counts.computeIfAbsent(k, x -> new long[BOUNDS.length + 2]);
            double d = (r.end - r.start) / 1e9;
            int i = 0;
            while (i < BOUNDS.length && d > BOUNDS[i]) i++;
            buckets[i]++;
            buckets[BOUNDS.length + 1]++;
            sums.computeIfAbsent(k, x -> new double[1])[0] += d;
            sample.putIfAbsent(k, r);
            start = Math.min(start, r.start);
            end = Math.max(end, r.end);
        }
        List<Object> points = new ArrayList<>();
        List<Double> bounds = Arrays.stream(BOUNDS).boxed().toList();
        for (String k : counts.keySet()) {
            long[] b = counts.get(k);
            List<String> bucketCounts = new ArrayList<>();
            for (int i = 0; i <= BOUNDS.length; i++) bucketCounts.add(String.valueOf(b[i]));
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("startTimeUnixNano", String.valueOf(start));
            p.put("timeUnixNano", String.valueOf(end));
            p.put("count", String.valueOf(b[BOUNDS.length + 1]));
            p.put("sum", Math.round(sums.get(k)[0] * 1e6) / 1e6);
            p.put("bucketCounts", bucketCounts);
            p.put("explicitBounds", bounds);
            p.put("attributes", List.of(str("http.request.method", sample.get(k).method), num("http.response.status_code", sample.get(k).status)));
            points.add(p);
        }
        Map<String, Object> metric = Map.of("name", "http.server.request.duration", "unit", "s",
                "histogram", Map.of("aggregationTemporality", 1, "dataPoints", points));
        List<Object> metrics = new ArrayList<>();
        metrics.add(metric);
        for (var more : setup.metrics()) metrics.addAll(more.get());
        return Map.of("resourceMetrics", List.of(Map.of("resource", resource, "scopeMetrics", List.of(Map.of("scope", SCOPE, "metrics", metrics)))));
    }
}
