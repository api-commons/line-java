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

import org.apicommons.line.Boundary;
import org.apicommons.line.Config;
import org.apicommons.line.ConfigError;
import org.apicommons.line.Exchange;
import org.apicommons.line.Http;
import org.apicommons.line.Json;
import org.apicommons.line.Modules;

/** meter: the economics of the traffic, by operation and consumer (MODULES.md#meter). */
public final class Meter implements Modules.Factory {
    private static final int MAX_JSON = 4 << 20;
    private static final java.util.regex.Pattern MODEL = java.util.regex.Pattern.compile("\"model\"\\s*:\\s*\"([^\"]+)\"");

    private record Price(String operation, String host, String method, String plan, double call, double megabyte, double inputTokens, double outputTokens) {}

    /** Totals for one operation and consumer, or for the line. */
    private static final class Counts {
        final String operation, consumer;
        String model, plan;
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
            if (model != null && !model.isEmpty()) m.put("model", model);
            if (plan != null && !plan.isEmpty()) m.put("plan", plan);
            m.put("calls", calls); m.put("errors", errors); m.put("bytesIn", bytesIn); m.put("bytesOut", bytesOut);
            m.put("inputTokens", inputTokens); m.put("outputTokens", outputTokens); m.put("cost", round(cost));
            return m;
        }
    }

    static double round(double x) { return Math.round(x * 1e6) / 1e6; }

    /** A plan's per-unit prices, from an API Commons Plans document. */
    private record Plan(String slug, double input, double output, double perCall) {}

    static String slugOf(String s) {
        return s.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "-").replaceAll("^-+|-+$", "");
    }

    private static double dnum(Object v, double dflt) {
        if (v == null) return dflt;
        try { return Double.parseDouble(String.valueOf(v)); } catch (NumberFormatException e) { return dflt; }
    }

    @SuppressWarnings("unchecked")
    private static Object[] loadPlans(String url, String fixed) throws Exception {
        Object parsed = Config.parse(Modules.readSource(url));
        if (!(parsed instanceof Map<?, ?> doc) || !(doc.get("plans") instanceof List<?> list) || list.isEmpty()) throw new Exception("no plans");
        List<Plan> plans = new ArrayList<>();
        for (Object o : list) {
            if (!(o instanceof Map<?, ?> p)) continue;
            if (fixed != null && !fixed.equals(String.valueOf(p.get("id"))) && !fixed.equals(String.valueOf(p.get("name")))) continue;
            double in = 0, out = 0, call = 0;
            if (p.get("entries") instanceof List<?> es) for (Object eo : es) {
                if (!(eo instanceof Map<?, ?> e)) continue;
                if (e.get("type") != null && !"metered".equals(String.valueOf(e.get("type")))) continue;
                double per = dnum(e.get("price"), 0) / dnum(e.get("unit"), 1);
                String metric = String.valueOf(e.get("metric")).toLowerCase(Locale.ROOT), name = String.valueOf(e.get("name"));
                if (metric.equals("tokens") && name.equals("input")) in = per;
                else if (metric.equals("tokens") && name.equals("output")) out = per;
                else if (metric.equals("requests") || metric.equals("calls")) call = per;
            }
            plans.add(new Plan(slugOf(p.get("name") == null ? "" : String.valueOf(p.get("name"))), in, out, call));
        }
        if (plans.isEmpty()) throw new Exception("no plan " + fixed);
        Object mod = doc.get("modified");
        String modified = mod == null ? "" : mod instanceof java.util.Date d ? d.toInstant().toString().substring(0, 10) : String.valueOf(mod);
        return new Object[] {plans, modified};
    }

    private static Plan planFor(List<Plan> plans, boolean fixed, String model) {
        if (fixed) return plans.get(0);
        String m = slugOf(model == null ? "" : model);
        Plan best = null;
        for (Plan p : plans)
            if (!p.slug().isEmpty() && (m.equals(p.slug()) || m.startsWith(p.slug() + "-")) && (best == null || p.slug().length() > best.slug().length())) best = p;
        return best;
    }

    private static double num(Object v, String where) throws ConfigError {
        if (v == null) return 0;
        if (!(v instanceof Number n) || n.doubleValue() < 0) throw new ConfigError(where + ": prices must be numbers, never negative");
        return n.doubleValue();
    }

    @Override
    public Modules.Middleware build(Map<String, Object> block, Modules.Setup setup) throws Exception {
        Map<String, Object> c = block == null ? Map.of() : Modules.strict(block, Set.of("currency", "direction", "expose", "prices", "plans", "budget"), "modules.meter");
        String currency = c.get("currency") == null ? "USD" : String.valueOf(c.get("currency"));
        if (!currency.matches("[A-Z]{3}")) throw new ConfigError("modules.meter: currency: " + currency + " is not a three-letter currency code");
        List<Price> prices = new ArrayList<>();
        if (c.get("prices") != null) {
            if (!(c.get("prices") instanceof List<?> list)) throw new ConfigError("modules.meter: prices: must be a list");
            for (int i = 0; i < list.size(); i++) {
                String w = "modules.meter: prices[" + i + "]";
                Map<String, Object> p = Modules.strict(list.get(i), Set.of("operation", "host", "method", "plan", "call", "megabyte", "inputTokens", "outputTokens"), w);
                prices.add(new Price(str(p.get("operation")), str(p.get("host")), str(p.get("method")), str(p.get("plan")),
                        num(p.get("call"), w), num(p.get("megabyte"), w), num(p.get("inputTokens"), w), num(p.get("outputTokens"), w)));
            }
        }
        Object expose = c.get("expose");
        if (expose != null && !String.valueOf(expose).startsWith("/")) throw new ConfigError("modules.meter: expose: must be a path starting with /");
        List<Plan> plans = null;
        Map<String, Object> pricing = null;
        String fixedPlan = null;
        if (c.get("plans") != null) {
            Map<String, Object> pr = Modules.strict(c.get("plans"), Set.of("url", "plan"), "modules.meter.plans");
            String url = str(pr.get("url"));
            fixedPlan = str(pr.get("plan"));
            try {
                Object[] lp = loadPlans(url, fixedPlan);
                @SuppressWarnings("unchecked") List<Plan> got = (List<Plan>) lp[0];
                plans = got;
                pricing = new LinkedHashMap<>();
                pricing.put("source", url);
                pricing.put("modified", lp[1]);
            } catch (Exception e) {
                throw new ConfigError("modules.meter: plans: " + url + ": " + e.getMessage());
            }
        }
        List<Boundary.Budget> budgets = new ArrayList<>();
        if (c.get("budget") != null) budgets.add(Boundary.parseBudget("default", c.get("budget"), "modules.meter.budget"));
        if (setup.boundary() != null && setup.boundary().budgets() != null) budgets.addAll(setup.boundary().budgets());
        Map<String, double[]> spent = new HashMap<>(); // budget name + key -> {window start ms, cost, window ms}
        long[] swept = {0}; // when spend in windows that are over was last dropped
        final List<Plan> fPlans = plans;
        final Map<String, Object> fPricing = pricing;
        final boolean fixed = fixedPlan != null;
        Object d = c.get("direction");
        if (d != null && !"produced".equals(d) && !"consumed".equals(d)) throw new ConfigError("modules.meter: direction: \"" + d + "\" must be produced or consumed");
        final String direction = d != null ? (String) d : "forward".equals(setup.config().get("mode")) ? "consumed" : "produced";
        String name = setup.config().get("name") == null ? "line" : String.valueOf(setup.config().get("name"));
        String since = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
        Map<List<String>, Counts> usage = new HashMap<>();
        long started = System.currentTimeMillis();
        setup.metrics().add(() -> {
            String now = System.currentTimeMillis() * 1_000_000L + "", t0 = started * 1_000_000L + "";
            Map<String, List<Object>> series = new LinkedHashMap<>();
            List<String> names = List.of("line.meter.calls", "line.meter.errors", "line.meter.bytes", "line.meter.tokens", "line.meter.cost");
            for (String n : names) series.put(n, new ArrayList<>());
            synchronized (usage) {
                for (Counts u : usage.values()) {
                    List<Object> base = new ArrayList<>(List.of(sv("line.meter.operation", u.operation), sv("line.meter.consumer", u.consumer),
                            sv("line.meter.direction", direction), sv("line.meter.currency", currency)));
                    if (u.model != null && !u.model.isEmpty()) base.add(sv("line.meter.model", u.model));
                    if (u.plan != null && !u.plan.isEmpty()) base.add(sv("line.meter.plan", u.plan));
                    series.get("line.meter.calls").add(point(base, null, u.calls, t0, now));
                    series.get("line.meter.errors").add(point(base, null, u.errors, t0, now));
                    series.get("line.meter.bytes").add(point(base, sv("line.meter.flow", "in"), u.bytesIn, t0, now));
                    series.get("line.meter.bytes").add(point(base, sv("line.meter.flow", "out"), u.bytesOut, t0, now));
                    series.get("line.meter.tokens").add(point(base, sv("line.meter.flow", "input"), u.inputTokens, t0, now));
                    series.get("line.meter.tokens").add(point(base, sv("line.meter.flow", "output"), u.outputTokens, t0, now));
                    series.get("line.meter.cost").add(point(base, null, round(u.cost), t0, now));
                }
            }
            Map<String, String> units = Map.of("line.meter.calls", "{call}", "line.meter.errors", "{call}", "line.meter.bytes", "By", "line.meter.tokens", "{token}", "line.meter.cost", currency);
            List<Map<String, Object>> out = new ArrayList<>();
            for (String n : names) {
                if (series.get(n).isEmpty()) continue;
                Map<String, Object> sum = new LinkedHashMap<>();
                sum.put("aggregationTemporality", 2);
                sum.put("isMonotonic", true);
                sum.put("dataPoints", series.get(n));
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("name", n);
                m.put("unit", units.get(n));
                m.put("sum", sum);
                out.add(m);
            }
            return out;
        });

        if (expose != null) {
            setup.endpoints().put(String.valueOf(expose), ex -> {
                Counts total = new Counts(null, null);
                List<Counts> ops;
                synchronized (usage) {
                    ops = new ArrayList<>();
                    for (Counts u : usage.values()) {
                        total.add(u);
                        Counts copy = new Counts(u.operation, u.consumer);
                        copy.model = u.model;
                        copy.plan = u.plan;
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
                if (fPricing != null) doc.put("pricing", fPricing);
                ex.respond(200, List.of(new Http.Header("Content-Type", "application/json")), Json.write(doc).getBytes(StandardCharsets.UTF_8));
            });
        }

        return (ex, next) -> {
            Object whoState = ex.state.get("consumer");
            String who = whoState == null ? "" : String.valueOf(whoState);
            List<Boundary.Budget> bs = new ArrayList<>(budgets);
            if (ex.state.get("planLimits") instanceof PlanLimits pl && pl.budget() != null) bs.add(pl.budget());
            java.util.function.Function<Boundary.Budget, String> bkey = b -> b.key().equals("consumer")
                    ? b.name() + "|" + (who.isEmpty() ? "ip:" + ex.clientIp : who) : b.name();
            java.util.function.Function<Boundary.Budget, String> sharedId = b -> b.key().equals("consumer")
                    ? (who.isEmpty() ? "budget/" + b.name() + "/ip:" + ex.clientIp : "budget/" + b.name() + "/consumer:" + who)
                    : "budget/" + b.name() + "/global";
            if (!bs.isEmpty()) {
                long nowMs = System.currentTimeMillis();
                long retry = 0;
                for (Boundary.Budget b : bs) {
                    if (b.shared() == null) continue;
                    long start = org.apicommons.line.Shared.windowStart(nowMs, b.windowMs());
                    if (b.shared().known(sharedId.apply(b), b.windowMs(), start) >= b.limit() - 1e-9)
                        retry = Math.max(retry, (long) Math.ceil((start * 1000 + b.windowMs() - nowMs) / 1000.0));
                }
                synchronized (usage) {
                    for (Boundary.Budget b : bs) {
                        if (b.shared() != null) continue;
                        double[] sp = spent.get(bkey.apply(b));
                        if (sp != null && nowMs - sp[0] < b.windowMs() && sp[1] >= b.limit() - 1e-9)
                            retry = Math.max(retry, (long) Math.ceil((sp[0] + b.windowMs() - nowMs) / 1000.0));
                    }
                }
                if (retry > 0) {
                    ex.addResponseHeader("Retry-After", String.valueOf(retry));
                    ex.problem(429, "Budget Exhausted", "the spend budget for this window is used up");
                    return;
                }
            }
            Recorder rec = new Recorder();
            rec.onEnd = () -> {
                String host = host(ex);
                Object opState = ex.state.get("operation");
                String mcp = opState instanceof String s0 && !s0.isEmpty() ? null : mcpTool(ex);
                String op = opState instanceof String s && !s.isEmpty() ? s
                        : mcp != null ? mcp
                        : direction.equals("consumed") ? ex.method + " " + host
                        : ex.method + " /" + ex.path().replaceFirst("^/", "").split("/", 2)[0];
                String consumer = who.isEmpty() ? "anonymous" : who;
                Counts n = new Counts(op, consumer);
                n.calls = 1;
                try { n.bytesIn = ex.requestBytes(); } catch (Exception ignored) { }
                n.bytesOut = rec.bytes;
                long[] t = rec.tokens();
                n.inputTokens = t[0];
                n.outputTokens = t[1];
                String model = rec.model == null ? "" : rec.model;
                n.model = model;
                String plan = ex.state.get("plan") instanceof String ps ? ps : "";
                int status = rec.status != 0 ? rec.status : ex.status;
                if (status >= 400) n.errors = 1;
                else {
                    boolean priced = false;
                    for (Price p : prices) {
                        if ((p.operation() == null || p.operation().equals(op)) && (p.host() == null || p.host().equalsIgnoreCase(host))
                                && (p.method() == null || p.method().equalsIgnoreCase(ex.method)) && (p.plan() == null || p.plan().equals(plan))) {
                            n.cost = p.call() + p.megabyte() * (n.bytesIn + n.bytesOut) / 1e6
                                    + p.inputTokens() * n.inputTokens / 1e6 + p.outputTokens() * n.outputTokens / 1e6;
                            priced = true;
                            break;
                        }
                    }
                    if (!priced && fPlans != null) {
                        Plan pl = planFor(fPlans, fixed, model);
                        if (pl != null) n.cost = pl.perCall() + pl.input() * n.inputTokens + pl.output() * n.outputTokens;
                    }
                }
                long nowMs = System.currentTimeMillis();
                synchronized (usage) {
                    usage.computeIfAbsent(List.of(op, consumer, model, plan), k -> {
                        Counts u = new Counts(op, consumer);
                        u.model = model;
                        u.plan = plan;
                        return u;
                    }).add(n);
                    if (nowMs - swept[0] >= 60_000) { // spend in windows that are over
                        spent.values().removeIf(sp -> nowMs - sp[0] >= sp[2]);
                        swept[0] = nowMs;
                    }
                    for (Boundary.Budget b : bs) {
                        if (b.shared() != null) {
                            if (n.cost > 0) b.shared().add(sharedId.apply(b), b.windowMs(), org.apicommons.line.Shared.windowStart(nowMs, b.windowMs()), n.cost);
                            continue;
                        }
                        String k = bkey.apply(b);
                        double[] sp = spent.get(k);
                        if (sp == null || nowMs - sp[0] >= b.windowMs()) spent.put(k, sp = new double[] {nowMs, 0, b.windowMs()});
                        sp[1] += n.cost;
                    }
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

    private static Map<String, Object> sv(String k, String v) { return Map.of("key", k, "value", Map.of("stringValue", v)); }

    private static Map<String, Object> point(List<Object> base, Map<String, Object> extra, Object v, String t0, String now) {
        List<Object> attrs = new ArrayList<>(base);
        if (extra != null) attrs.add(extra);
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("attributes", attrs);
        p.put("startTimeUnixNano", t0);
        p.put("timeUnixNano", now);
        if (v instanceof Double d) p.put("asDouble", d);
        else p.put("asInt", String.valueOf(v));
        return p;
    }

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
        String lastUsage, model;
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
                    if (model == null && l.startsWith("data:")) {
                        java.util.regex.Matcher mm = MODEL.matcher(l);
                        if (mm.find()) model = mm.group(1);
                    }
                    if (l.startsWith("data:") && l.contains("\"usage\"")) lastUsage = l.substring(5).trim();
                }
            }
        }

        /** Usage as OpenAI (prompt_tokens, completion_tokens) or Anthropic (input_tokens, output_tokens) report it. */
        long[] tokens() {
            String raw = kind.equals("json") ? body.toString(StandardCharsets.UTF_8) : kind.equals("stream") ? lastUsage : null;
            if (raw == null || raw.isEmpty()) return new long[] {0, 0};
            try {
                Object parsed = Config.parse(raw);
                if (parsed instanceof Map<?, ?> d && d.get("model") instanceof String m && !m.isEmpty()) model = m;
                if (parsed instanceof Map<?, ?> doc && doc.get("usage") instanceof Map<?, ?> u)
                    return new long[] {n(u.get("prompt_tokens")) + n(u.get("input_tokens")), n(u.get("completion_tokens")) + n(u.get("output_tokens"))};
            } catch (RuntimeException ignored) { }
            return new long[] {0, 0};
        }

        private static long n(Object o) { return o instanceof Number x ? x.longValue() : 0; }
    }

    /** "tools/call <name>" for a POST whose JSON body (at most 1 MiB) is one JSON-RPC 2.0 tools/call message (MODULES.md#meter); null otherwise. */
    static String mcpTool(org.apicommons.line.Exchange ex) {
        try {
            if (!"POST".equals(ex.method)) return null;
            String ct = ex.header("Content-Type");
            if (ct == null || !ct.toLowerCase(java.util.Locale.ROOT).contains("json")) return null;
            byte[] b = ex.requestBody();
            if (b.length == 0 || b.length > (1 << 20)) return null;
            String text = new String(b, StandardCharsets.UTF_8).strip();
            if (!text.startsWith("{")) return null;
            if (!(org.apicommons.line.Config.parse(text) instanceof Map<?, ?> m)) return null;
            if (!"2.0".equals(m.get("jsonrpc")) || !"tools/call".equals(m.get("method"))) return null;
            if (!(m.get("params") instanceof Map<?, ?> p) || !(p.get("name") instanceof String n) || n.isEmpty()) return null;
            return "tools/call " + n;
        } catch (Exception e) {
            return null;
        }
    }
}
