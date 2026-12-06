package org.apicommons.line.modules;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import org.apicommons.line.ConfigError;
import org.apicommons.line.Modules;

/** rateLimit: fixed windows, with the IETF RateLimit headers. */
public final class RateLimit implements Modules.Factory {
    @Override
    public Modules.Middleware build(Map<String, Object> block, Modules.Setup setup) throws Exception {
        Modules.strict(block, Set.of("limit", "window", "key"), "modules.rateLimit");
        if (!(block.get("limit") instanceof Integer limit) || limit < 1) throw new ConfigError("modules.rateLimit.limit: must be at least 1");
        long length = Modules.duration(block.get("window"), "modules.rateLimit.window");
        if (length == 0) throw new ConfigError("modules.rateLimit.window: required");
        String keyBy = String.valueOf(block.getOrDefault("key", "ip"));
        if (!Set.of("ip", "consumer", "global").contains(keyBy)) throw new ConfigError("modules.rateLimit.key: " + keyBy + " must be ip, consumer or global");
        Map<String, long[]> windows = new HashMap<>();
        String policy = "\"default\";q=" + limit + ";w=" + length / 1000;
        return (ex, next) -> {
            Object consumer = ex.state.get("consumer");
            String key = switch (keyBy) {
                case "global" -> "global";
                case "consumer" -> consumer != null ? "consumer:" + consumer : "ip:" + ex.clientIp;
                default -> "ip:" + ex.clientIp;
            };
            long now = System.currentTimeMillis();
            long count, reset;
            synchronized (windows) {
                long[] win = windows.get(key);
                if (win == null || now - win[0] >= length) windows.put(key, win = new long[] {now, 0});
                count = ++win[1];
                reset = win[0] + length - now;
            }
            long t = (reset + 999) / 1000;
            ex.addResponseHeader("RateLimit-Policy", policy);
            ex.addResponseHeader("RateLimit", "\"default\";r=" + Math.max(limit - count, 0) + ";t=" + t);
            if (count > limit) {
                ex.addResponseHeader("Retry-After", String.valueOf(t));
                ex.problem(429, "Too Many Requests", "limit of " + limit + " per " + block.get("window") + " reached");
                return;
            }
            next.run();
        };
    }
}
