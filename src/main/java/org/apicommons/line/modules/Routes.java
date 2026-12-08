package org.apicommons.line.modules;

import java.net.URI;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import org.apicommons.line.Config;
import org.apicommons.line.ConfigError;
import org.apicommons.line.Modules;

/** routes: other upstreams by prefix, or only the operations of an OpenAPI. */
public final class Routes implements Modules.Factory {
    private static final Set<String> METHODS = Set.of("get", "put", "post", "delete", "options", "head", "patch", "trace", "query");

    private record Rule(String prefix, String base, String upstream, boolean strip) {}

    /** methods: lowercase method -> operationId ("" when none). */
    private record Operation(String[] segments, Map<String, String> methods) {}

    @Override
    @SuppressWarnings("unchecked")
    public Modules.Middleware build(Map<String, Object> block, Modules.Setup setup) throws Exception {
        Modules.strict(block, Set.of("openapi", "overlay", "unmatched", "rules"), "modules.routes");
        Object unmatched = block.get("unmatched");
        if (unmatched != null && !"reject".equals(unmatched) && !"pass".equals(unmatched))
            throw new ConfigError("modules.routes.unmatched: reject or pass, not " + unmatched);
        boolean pass = "pass".equals(unmatched);
        if (block.containsKey("overlay")) throw new ConfigError("modules.routes.overlay: not provided by this install");
        List<Rule> rules = new ArrayList<>();
        if (block.get("rules") instanceof List<?> list) {
            for (int i = 0; i < list.size(); i++) {
                Map<String, Object> r = Modules.strict(list.get(i), Set.of("prefix", "upstream", "stripPrefix"), "modules.routes.rules[" + i + "]");
                String prefix = String.valueOf(r.get("prefix"));
                String upstream = String.valueOf(r.get("upstream"));
                URI u;
                try { u = URI.create(upstream); } catch (IllegalArgumentException e) { u = null; }
                if (u == null || !(("http".equals(u.getScheme()) || "https".equals(u.getScheme()))) || !prefix.startsWith("/"))
                    throw new ConfigError("modules.routes.rules[" + i + "]: needs a /prefix and an http(s) upstream");
                rules.add(new Rule(prefix, prefix.replaceAll("/$", ""), upstream, Boolean.TRUE.equals(r.get("stripPrefix"))));
            }
        }
        rules.sort(Comparator.comparingInt((Rule r) -> r.prefix().length()).reversed());
        if (!rules.isEmpty()) {
            setup.options().target = path -> {
                for (Rule r : rules) {
                    if (path.equals(r.prefix()) || path.startsWith(r.base() + "/")) {
                        String p = r.strip() ? "/" + path.substring(r.base().length()).replaceAll("^/", "") : path;
                        return new String[] {r.upstream(), p};
                    }
                }
                return null;
            };
        }
        if (!block.containsKey("openapi")) return null;
        List<Operation> ops = new ArrayList<>();
        try {
            Object doc = Config.parse(Modules.readSource(String.valueOf(block.get("openapi"))));
            String base = "";
            if (doc instanceof Map<?, ?> d0 && d0.get("servers") instanceof List<?> servers && !servers.isEmpty()
                    && servers.get(0) instanceof Map<?, ?> server && server.get("url") != null) {
                // Paths are relative to the server: the first server's path prefixes them all.
                String u = String.valueOf(server.get("url"));
                if (server.get("variables") instanceof Map<?, ?> vars)
                    for (Map.Entry<?, ?> v : vars.entrySet())
                        if (v.getValue() instanceof Map<?, ?> vm && vm.get("default") != null)
                            u = u.replace("{" + v.getKey() + "}", String.valueOf(vm.get("default")));
                int i = u.indexOf("://");
                if (i >= 0) {
                    u = u.substring(i + 3);
                    int j = u.indexOf('/');
                    u = j >= 0 ? u.substring(j) : "";
                }
                int q = -1;
                for (int k = 0; k < u.length(); k++) if (u.charAt(k) == '?' || u.charAt(k) == '#') { q = k; break; }
                if (q >= 0) u = u.substring(0, q);
                base = u.endsWith("/") ? u.substring(0, u.length() - 1) : u;
            }
            Map<String, Object> paths = doc instanceof Map<?, ?> d && d.get("paths") instanceof Map<?, ?> p ? (Map<String, Object>) p : Map.of();
            for (Map.Entry<String, Object> e : paths.entrySet()) {
                Map<String, String> methods = new java.util.HashMap<>();
                if (e.getValue() instanceof Map<?, ?> item)
                    for (Map.Entry<?, ?> m : item.entrySet()) {
                        String name = String.valueOf(m.getKey()).toLowerCase(Locale.ROOT);
                        if (!METHODS.contains(name)) continue;
                        Object id = m.getValue() instanceof Map<?, ?> o ? o.get("operationId") : null;
                        methods.put(name, id instanceof String str ? str : "");
                    }
                ops.add(new Operation(split(base + "/" + e.getKey().replaceFirst("^/", "")), methods));
            }
        } catch (Exception e) {
            throw new ConfigError("modules.routes.openapi: " + e.getMessage());
        }
        if (ops.isEmpty()) throw new ConfigError("modules.routes.openapi: no paths");
        return (ex, next) -> {
            String[] segs = split(ex.path());
            boolean found = false;
            for (Operation op : ops) {
                if (!matches(op.segments(), segs)) continue;
                found = true;
                String id = op.methods().get(ex.method.toLowerCase(Locale.ROOT));
                if (id != null) {
                    if (!id.isEmpty()) ex.state.put("operation", id);
                    next.run();
                    return;
                }
            }
            if (pass) { next.run(); return; }
            if (found) ex.problem(405, "Method Not Allowed", ex.method + " is not an operation on " + ex.path());
            else ex.problem(404, "Not Found", ex.path() + " is not in this API");
        };
    }

    private static String[] split(String p) {
        return p.replaceAll("^/+|/+$", "").split("/", -1);
    }

    private static boolean matches(String[] template, String[] path) {
        if (template.length != path.length) return false;
        for (int i = 0; i < template.length; i++) {
            String t = template[i];
            if (t.startsWith("{") && t.endsWith("}")) {
                if (path[i].isEmpty()) return false;
            } else if (!t.equals(path[i])) return false;
        }
        return true;
    }
}
