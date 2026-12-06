package org.apicommons.line.modules;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import org.apicommons.line.Config;
import org.apicommons.line.ConfigError;
import org.apicommons.line.Exchange;
import org.apicommons.line.Http;
import org.apicommons.line.Json;
import org.apicommons.line.Modules;

/** meter: the economics of the traffic, by operation and consumer (MODULES.md#meter). */
public final class Meter implements Modules.Factory {
    private static final int MAX_JSON = 4 << 20;

    private record Price(String operation, String host, String method, double call, double megabyte, double inputTokens, double outputTokens) {}

    /** Totals for one operation and consumer, or for the line. */
    private static final class Counts {
        final String operation, consumer;
        long calls, errors, bytesIn, bytesOut, inputTokens, outputTokens;
        double cost;

        Counts(String operation, String consumer) { this.operation = operation; this.consumer = consumer; }

        void add(Counts o) {
            calls += o.calls; errors += o.errors; bytesIn += o.bytesIn; bytesOut += o.bytesOut;
            inputTokens += o.inputTokens; outputTokens += o.outputTokens; cost += o.cost;
        }

        Map<String, Object> json() {
            Map<String, Object> m = new LinkedHashMap<>();
            if (operation != null) m.put("operation", operation);
            if (consumer != null) m.put("consumer", consumer);
            m.put("calls", calls); m.put("errors", errors); m.put("bytesIn", bytesIn); m.put("bytesOut", bytesOut);
            m.put("inputTokens", inputTokens); m.put("outputTokens", outputTokens); m.put("cost", round(cost));
            return m;
        }
    }

    static double round(double x) { return Math.round(x * 1e6) / 1e6; }

    private static double num(Object v, String where) throws ConfigError {
        if (v == null) return 0;
        if (!(v instanceof Number n) || n.doubleValue() < 0) throw new ConfigError(where + ": prices must be numbers, never negative");
        return n.doubleValue();
    }

    @Override
    public Modules.Middleware build(Map<String, Object> block, Modules.Setup setup) throws Exception {
        Map<String, Object> c = block == null ? Map.of() : Modules.strict(block, Set.of("currency", "expose", "prices"), "modules.meter");
        String currency = c.get("currency") == null ? "USD" : String.valueOf(c.get("currency"));
        if (!currency.matches("[A-Z]{3}")) throw new ConfigError("modules.meter: currency: " + currency + " is not a three-letter currency code");
        List<Price> prices = new ArrayList<>();
        if (c.get("prices") != null) {
            if (!(c.get("prices") instanceof List<?> list)) throw new ConfigError("modules.meter: prices: must be a list");
            for (int i = 0; i < list.size(); i++) {
                String w = "modules.meter: prices[" + i + "]";
                Map<String, Object> p = Modules.strict(list.get(i), Set.of("operation", "host", "method", "call", "megabyte", "inputTokens", "outputTokens"), w);
                prices.add(new Price(str(p.get("operation")), str(p.get("host")), str(p.get("method")),
                        num(p.get("call"), w), num(p.get("megabyte"), w), num(p.get("inputTokens"), w), num(p.get("outputTokens"), w)));
            }
        }
        Object expose = c.get("expose");
        if (expose != null && !String.valueOf(expose).startsWith("/")) throw new ConfigError("modules.meter: expose: must be a path starting with /");
        String direction = "forward".equals(setup.config().get("mode")) ? "consumed" : "produced";
        String name = setup.config().get("name") == null ? "line" : String.valueOf(setup.config().get("name"));
        String since = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
        Map<List<String>, Counts> usage = new HashMap<>();

        if (expose != null) {
            setup.endpoints().put(String.valueOf(expose), ex -> {
                Counts total = new Counts(null, null);
                List<Counts> ops;
                synchronized (usage) {
                    ops = new ArrayList<>();
                    for (Counts u : usage.values()) {
                        total.add(u);
                        Counts copy = new Counts(u.operation, u.consumer);
                        copy.add(u);
                        ops.add(copy);
                    }
                }
                ops.sort(Comparator.comparingDouble((Counts o) -> -round(o.cost)).thenComparingLong(o -> -o.calls)
                        .thenComparing(o -> o.operation + o.consumer));
                Map<String, Object> doc = new LinkedHashMap<>();
                doc.put("line", name);
                doc.put("direction", direction);
                doc.put("currency", currency);
                doc.put("since", since);
                doc.put("totals", total.json());
                List<Object> list = new ArrayList<>();
                for (Counts o : ops) list.add(o.json());
                doc.put("operations", list);
                ex.respond(200, List.of(new Http.Header("Content-Type", "application/json")), Json.write(doc).getBytes(StandardCharsets.UTF_8));
            });
        }

        return (ex, next) -> {
            Recorder rec = new Recorder();
            rec.onEnd = () -> {
                String host = host(ex);
                Object opState = ex.state.get("operation");
                String op = opState instanceof String s && !s.isEmpty() ? s
                        : direction.equals("consumed") ? ex.method + " " + host
                        : ex.method + " /" + ex.path().replaceFirst("^/", "").split("/", 2)[0];
                Object who = ex.state.get("consumer");
                String consumer = who == null ? "anonymous" : String.valueOf(who);
                Counts n = new Counts(op, consumer);
                n.calls = 1;
                try { n.bytesIn = ex.requestBytes(); } catch (Exception ignored) { }
                n.bytesOut = rec.bytes;
                long[] t = rec.tokens();
                n.inputTokens = t[0];
                n.outputTokens = t[1];
                int status = rec.status != 0 ? rec.status : ex.status;
                if (status >= 400) n.errors = 1;
                else for (Price p : prices) {
                    if ((p.operation() == null || p.operation().equals(op)) && (p.host() == null || p.host().equalsIgnoreCase(host))
                            && (p.method() == null || p.method().equalsIgnoreCase(ex.method))) {
                        n.cost = p.call() + p.megabyte() * (n.bytesIn + n.bytesOut) / 1e6
                                + p.inputTokens() * n.inputTokens / 1e6 + p.outputTokens() * n.outputTokens / 1e6;
                        break;
                    }
                }
                synchronized (usage) {
                    usage.computeIfAbsent(List.of(op, consumer), k -> new Counts(op, consumer)).add(n);
                }
            };
            ex.tap = rec;
            try {
                next.run();
            } finally {
                ex.tap = null;
                rec.end();
            }
        };
    }

    private static String str(Object o) { return o == null ? null : String.valueOf(o); }

    private static String host(Exchange ex) {
        try {
            URI u = URI.create(ex.target);
            if (u.getHost() != null) return u.getHost();
        } catch (IllegalArgumentException ignored) { }
        String h = ex.header("host");
        if (h == null) return "";
        if (h.startsWith("[")) return h.substring(1, Math.max(1, h.indexOf(']')));
        int colon = h.lastIndexOf(':');
        return colon < 0 ? h : h.substring(0, colon);
    }

    /** Counts the response and keeps what it needs to find token usage. */
    private static final class Recorder implements Exchange.Tap {
        int status;
        long bytes;
        String kind = "";
        final ByteArrayOutputStream body = new ByteArrayOutputStream();
        final ByteArrayOutputStream line = new ByteArrayOutputStream();
        String lastUsage;
        Runnable onEnd;
        private boolean ended;

        /** Records the call once: when the body is complete, or when the request ends without one. */
        @Override
        public void end() {
            if (ended) return;
            ended = true;
            onEnd.run();
        }

        @Override
        public void start(int status, List<Http.Header> headers) {
            this.status = status;
            String ct = "";
            for (Http.Header h : headers) if (h.name().equalsIgnoreCase("content-type")) ct = h.value().toLowerCase(Locale.ROOT);
            kind = ct.startsWith("application/json") ? "json" : ct.startsWith("text/event-stream") ? "stream" : "";
        }

        @Override
        public void data(byte[] b, int off, int n) {
            bytes += n;
            if (kind.equals("json")) {
                if (body.size() + n <= MAX_JSON) body.write(b, off, n);
                else kind = "";
            } else if (kind.equals("stream")) {
                for (int i = off; i < off + n; i++) {
                    if (b[i] != '\n') {
                        line.write(b[i]);
                        continue;
                    }
                    String l = line.toString(StandardCharsets.UTF_8).trim();
                    line.reset();
                    if (l.startsWith("data:") && l.contains("\"usage\"")) lastUsage = l.substring(5).trim();
                }
            }
        }

        /** Usage as OpenAI (prompt_tokens, completion_tokens) or Anthropic (input_tokens, output_tokens) report it. */
        long[] tokens() {
            String raw = kind.equals("json") ? body.toString(StandardCharsets.UTF_8) : kind.equals("stream") ? lastUsage : null;
            if (raw == null || raw.isEmpty()) return new long[] {0, 0};
            try {
                if (Config.parse(raw) instanceof Map<?, ?> doc && doc.get("usage") instanceof Map<?, ?> u)
                    return new long[] {n(u.get("prompt_tokens")) + n(u.get("input_tokens")), n(u.get("completion_tokens")) + n(u.get("output_tokens"))};
            } catch (RuntimeException ignored) { }
            return new long[] {0, 0};
        }

        private static long n(Object o) { return o instanceof Number x ? x.longValue() : 0; }
    }
}
