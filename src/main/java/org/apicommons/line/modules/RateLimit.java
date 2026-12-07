package org.apicommons.line.modules;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.apicommons.line.Boundary;
import org.apicommons.line.ConfigError;
import org.apicommons.line.Modules;

/**
 * rateLimit: fixed windows, with the IETF RateLimit headers. The line's own limit is
 * "default"; limits from its boundary chain ("boundary", "boundary-2", ...) count alongside it.
 */
public final class RateLimit implements Modules.Factory {
    static final class Counter {
        final Boundary.Limit limit;
        final Map<String, long[]> windows = new HashMap<>(); // key -> {window start ms, count}
        private long swept;

        Counter(Boundary.Limit limit) { this.limit = limit; }

        /** Drops windows that are over, at most once a window, so a line that sees many
         *  clients or consumers does not keep every one it ever saw. Returns how many are
         *  still open. Callers hold the windows lock. */
        int sweep(long now) {
            if (now - swept >= limit.windowMs()) {
                windows.values().removeIf(w -> now - w[0] >= limit.windowMs());
                swept = now;
            }
            return windows.size();
        }

        /** Counts one hit for key at now; returns {count, reset ms}. */
        long[] hit(String key, long now) {
            synchronized (windows) {
                sweep(now);
                long[] win = windows.get(key);
                if (win == null || now - win[0] >= limit.windowMs()) windows.put(key, win = new long[] {now, 0});
                return new long[] {++win[1], win[0] + limit.windowMs() - now};
            }
        }
    }

    @Override
    public Modules.Middleware build(Map<String, Object> block, Modules.Setup setup) throws Exception {
        List<Counter> counters = new ArrayList<>();
        if (block != null) {
            Modules.strict(block, Set.of("limit", "window", "key"), "modules.rateLimit");
            if (!(block.get("limit") instanceof Integer limit) || limit < 1) throw new ConfigError("modules.rateLimit.limit: must be at least 1");
            long length = Modules.duration(block.get("window"), "modules.rateLimit.window");
            if (length == 0) throw new ConfigError("modules.rateLimit.window: required");
            counters.add(new Counter(new Boundary.Limit("default", limit, length, String.valueOf(block.getOrDefault("key", "ip")))));
        }
        if (setup.boundary() != null) for (Boundary.Limit l : setup.boundary().limits()) counters.add(new Counter(l));
        List<String> policies = new ArrayList<>();
        for (Counter c : counters) {
            if (!Set.of("ip", "consumer", "global").contains(c.limit.key())) throw new ConfigError("rateLimit.key: " + c.limit.key() + " must be ip, consumer or global");
            policies.add("\"" + c.limit.name() + "\";q=" + c.limit.limit() + ";w=" + c.limit.windowMs() / 1000);
        }
        String policy = String.join(", ", policies);
        Map<String, List<Counter>> plans = new java.util.concurrent.ConcurrentHashMap<>(); // plan limits, by plan and settings
        return (ex, next) -> {
            List<Counter> all = counters;
            String pol = policy;
            if (ex.state.get("planLimits") instanceof PlanLimits pl && !pl.rates().isEmpty()) {
                List<Counter> pcs;
                synchronized (plans) {
                    long t = System.currentTimeMillis();
                    plans.entrySet().removeIf(e -> { // settings replaced by a refresh, once their windows are over
                        if (e.getKey().equals(pl.id())) return false;
                        int open = 0;
                        for (Counter c : e.getValue()) synchronized (c.windows) { open += c.sweep(t); }
                        return open == 0;
                    });
                    pcs = plans.computeIfAbsent(pl.id(), k -> pl.rates().stream().map(Counter::new).toList());
                }
                all = new ArrayList<>(counters);
                StringBuilder p = new StringBuilder(policy);
                for (Counter pc : pcs) {
                    all.add(pc);
                    if (p.length() > 0) p.append(", ");
                    p.append("\"").append(pc.limit.name()).append("\";q=").append(pc.limit.limit()).append(";w=").append(pc.limit.windowMs() / 1000);
                }
                pol = p.toString();
            }
            if (all.isEmpty()) {
                next.run();
                return;
            }
            Object consumer = ex.state.get("consumer");
            long now = System.currentTimeMillis();
            List<String> states = new ArrayList<>();
            Counter over = null;
            long retry = 0;
            for (Counter c : all) {
                String key = switch (c.limit.key()) {
                    case "global" -> "global";
                    case "consumer" -> consumer != null ? "consumer:" + consumer : "ip:" + ex.clientIp;
                    default -> "ip:" + ex.clientIp;
                };
                long count, reset;
                if (c.limit.shared() != null) {
                    // counted across the boundary, in clock-aligned windows
                    long start = org.apicommons.line.Shared.windowStart(now, c.limit.windowMs());
                    count = Math.round(c.limit.shared().add("rateLimit/" + c.limit.name() + "/" + key, c.limit.windowMs(), start, 1));
                    reset = start * 1000 + c.limit.windowMs() - now;
                } else {
                    long[] h = c.hit(key, now);
                    count = h[0];
                    reset = h[1];
                }
                long t = (reset + 999) / 1000;
                states.add("\"" + c.limit.name() + "\";r=" + Math.max(c.limit.limit() - count, 0) + ";t=" + t);
                if (count > c.limit.limit()) {
                    if (over == null) over = c;
                    retry = Math.max(retry, t);
                }
            }
            ex.addResponseHeader("RateLimit-Policy", pol);
            ex.addResponseHeader("RateLimit", String.join(", ", states));
            if (over != null) {
                ex.addResponseHeader("Retry-After", String.valueOf(retry));
                ex.problem(429, "Too Many Requests", over.limit.name() + " limit of " + over.limit.limit() + " per " + over.limit.windowMs() / 1000 + "s reached");
                return;
            }
            next.run();
        };
    }
}
