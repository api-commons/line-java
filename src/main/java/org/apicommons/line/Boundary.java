package org.apicommons.line;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Boundaries: fetching, verifying and federating policy floors (BOUNDARIES.md). */
public final class Boundary {
    private Boundary() {}

    /** One rate limit counted alongside the line's own. */
    public record Limit(String name, int limit, long windowMs, String key, Shared shared) {
        public Limit(String name, int limit, long windowMs, String key) { this(name, limit, windowMs, key, null); }
    }

    /** What the boundary chain contributes to a line's modules. */
    public record Floor(String id, String version, List<Limit> limits, List<String> extraOtlp, List<Budget> budgets, List<Shared> shared) {}

    /** A spend cap per fixed window, global or per consumer. */
    public record Budget(String name, double limit, long windowMs, String key, Shared shared) {
        public Budget(String name, double limit, long windowMs, String key) { this(name, limit, windowMs, key, null); }
    }

    /** A budget block (line.schema.json#/$defs/budget). */
    public static Budget parseBudget(String name, Object block, String where) throws ConfigError {
        Map<String, Object> b = Modules.strict(block, Set.of("limit", "window", "key"), where);
        long w = Modules.duration(b.get("window"), where + ".window");
        if (!(b.get("limit") instanceof Number n) || n.doubleValue() <= 0 || w == 0)
            throw new ConfigError(where + ": a positive limit and a window are required");
        String key = String.valueOf(b.getOrDefault("key", "global"));
        if (!key.equals("global") && !key.equals("consumer")) throw new ConfigError(where + ".key: " + key + " must be global or consumer");
        return new Budget(name, n.doubleValue(), w, key);
    }

    private record Link(Map<String, Object> doc, String raw) {}

    private static final Set<String> DOC_KEYS = Set.of("boundary", "id", "version", "owner", "refresh", "parents", "state", "floor");
    private static final Set<String> FLOOR_KEYS = Set.of("require", "timeouts", "rateLimit", "cors", "telemetry", "budget");

    @SuppressWarnings("unchecked")
    static Map<String, Object> modulesOf(Map<String, Object> config) {
        return config.get("modules") instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
    }

    @SuppressWarnings("unchecked")
    private static void walk(Map<String, Object> ref, List<String> path, List<Link> out) throws Exception {
        String url = String.valueOf(ref.get("url"));
        if (path.contains(url)) throw new ConfigError("boundary " + url + ": parents loop");
        if (path.size() >= 8) throw new ConfigError("boundary " + url + ": chain deeper than 8");
        String raw;
        try {
            raw = Modules.readSource(url);
        } catch (Exception e) {
            throw new ConfigError("boundary " + url + ": " + e.getMessage());
        }
        if (ref.get("key") != null) verify(url, String.valueOf(ref.get("key")), raw);
        Object parsed;
        try {
            parsed = Config.parse(raw);
        } catch (Exception e) {
            throw new ConfigError("boundary " + url + ": " + e.getMessage());
        }
        if (!(parsed instanceof Map<?, ?> pm)) throw new ConfigError("boundary " + url + ": must be a mapping");
        Map<String, Object> doc = (Map<String, Object>) pm;
        Modules.strict(doc, DOC_KEYS, "boundary " + url);
        if (!"0.1".equals(doc.get("boundary")) || !(doc.get("id") instanceof String) || !(doc.get("version") instanceof String))
            throw new ConfigError("boundary " + url + ": boundary 0.1, id and version are required");
        if (doc.containsKey("state")) {
            Map<String, Object> st = Modules.strict(doc.get("state"), Set.of("url"), "boundary " + url + " state");
            if (!(st.get("url") instanceof String su) || su.isEmpty()) throw new ConfigError("boundary " + url + ": state.url: required");
        }
        Map<String, Object> floor = Modules.strict(doc.get("floor"), FLOOR_KEYS, "boundary " + url + " floor");
        if (floor.get("require") != null) {
            if (!(floor.get("require") instanceof List<?> req)) throw new ConfigError("boundary " + url + ": floor.require must be a list");
            for (Object r : req) if (!Modules.ORDER.contains(String.valueOf(r))) throw new ConfigError("boundary " + url + ": require: " + r + " is not a module");
        }
        out.add(new Link(doc, raw));
        if (doc.get("parents") != null) {
            if (!(doc.get("parents") instanceof List<?> parents)) throw new ConfigError("boundary " + url + ": parents must be a list");
            List<String> next = new ArrayList<>(path);
            next.add(url);
            for (Object p : parents) {
                if (!(p instanceof Map<?, ?> pr) || !(pr.get("url") instanceof String)) throw new ConfigError("boundary " + url + ": parents: url required");
                walk((Map<String, Object>) pr, next, out);
            }
        }
    }

    private static List<Link> fetch(Map<String, Object> ref) throws Exception {
        List<Link> out = new ArrayList<>();
        walk(ref, new ArrayList<>(), out);
        return out;
    }

    private static String all(List<Link> chain) {
        StringBuilder b = new StringBuilder();
        for (Link l : chain) b.append(l.raw).append('\0');
        return b.toString();
    }

    /** The detached ES256 signature at url.sig, checked against the pinned JWK. */
    private static void verify(String url, String keyUrl, String raw) throws ConfigError {
        verifySigned("boundary " + url, url, keyUrl, raw);
    }

    /** Checks a document fetched from url against the detached ES256 signature at url.sig, made by the JWK at keyUrl. */
    public static void verifySigned(String url, String keyUrl, String raw) throws ConfigError {
        verifySigned(url, url, keyUrl, raw);
    }

    @SuppressWarnings("unchecked")
    private static void verifySigned(String what, String url, String keyUrl, String raw) throws ConfigError {
        try {
            Map<String, Object> jwk = (Map<String, Object>) Config.parse(Modules.readSource(keyUrl));
            if (!"EC".equals(jwk.get("kty")) || !"P-256".equals(jwk.get("crv"))) throw new ConfigError("key: not an EC P-256 JWK");
            Base64.Decoder d = Base64.getUrlDecoder();
            ECPoint point = new ECPoint(new BigInteger(1, d.decode(String.valueOf(jwk.get("x")))), new BigInteger(1, d.decode(String.valueOf(jwk.get("y")))));
            AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec("secp256r1"));
            PublicKey key = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(point, params.getParameterSpec(ECParameterSpec.class)));
            String sigText;
            try {
                sigText = Modules.readSource(url + ".sig").trim().replaceAll("=+$", "");
            } catch (Exception e) {
                throw new ConfigError("signature: " + e.getMessage());
            }
            byte[] sig = d.decode(sigText);
            if (sig.length != 64) throw new ConfigError("signature: not a 64-byte ES256 signature");
            Signature v = Signature.getInstance("SHA256withECDSAinP1363Format");
            v.initVerify(key);
            v.update(raw.getBytes(StandardCharsets.UTF_8));
            if (!v.verify(sig)) throw new ConfigError("signature: does not verify with the pinned key");
        } catch (ConfigError e) {
            throw new ConfigError(what + ": " + e.getMessage());
        } catch (Exception e) {
            throw new ConfigError(what + ": " + e);
        }
    }

    private static List<String> strs(Object o) {
        List<String> out = new ArrayList<>();
        if (o instanceof List<?> l) for (Object x : l) out.add(String.valueOf(x));
        return out;
    }

    private static List<String> intersect(List<String> a, List<String> b) {
        if (a.contains("*")) return b;
        if (b.contains("*")) return a;
        List<String> out = new ArrayList<>();
        for (String x : a) if (b.contains(x)) out.add(x);
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> copy(Object o) {
        return new LinkedHashMap<>((Map<String, Object>) o);
    }

    @SuppressWarnings("unchecked")
    private static Line.State build(Map<String, Object> config, List<Link> chain) throws Exception {
        Map<String, Object> own = modulesOf(config);
        Map<String, Object> mods = new LinkedHashMap<>(own);
        Map<String, Object> root = chain.get(0).doc;
        List<Limit> limits = new ArrayList<>();
        List<String> extra = new ArrayList<>();
        List<Budget> budgets = new ArrayList<>();
        List<Shared> sharedAll = new ArrayList<>();
        for (int i = 0; i < chain.size(); i++) {
            Map<String, Object> doc = chain.get(i).doc;
            String id = String.valueOf(doc.get("id"));
            Shared shared = null;
            if (doc.get("state") instanceof Map<?, ?> st) sharedAll.add(shared = new Shared(String.valueOf(st.get("url")), id));
            Map<String, Object> f = (Map<String, Object>) doc.get("floor");
            for (String r : strs(f.get("require")))
                if (!own.containsKey(r)) throw new ConfigError("boundary " + id + " requires modules." + r + ", which this line does not declare");
            if (f.get("timeouts") != null) {
                Map<String, Object> ft = Modules.strict(f.get("timeouts"), Set.of("connect", "upstream", "idle"), "boundary " + id + " timeouts");
                Map<String, Object> cur = mods.get("timeouts") instanceof Map<?, ?> m ? copy(m) : new LinkedHashMap<>();
                for (var e : ft.entrySet()) {
                    long fd = Modules.duration(e.getValue(), "boundary " + id + " timeouts." + e.getKey());
                    Object old = cur.get(e.getKey());
                    if (old != null && Modules.duration(old, "timeouts") <= fd) continue;
                    cur.put(e.getKey(), e.getValue());
                }
                mods.put("timeouts", cur);
            }
            if (f.get("rateLimit") != null) {
                Map<String, Object> rl = Modules.strict(f.get("rateLimit"), Set.of("limit", "window", "key"), "boundary " + id + " rateLimit");
                long w = Modules.duration(rl.get("window"), "boundary " + id + " rateLimit.window");
                if (!(rl.get("limit") instanceof Integer n) || n < 1 || w == 0) throw new ConfigError("boundary " + id + ": rateLimit: limit and window are required");
                limits.add(new Limit(i == 0 ? "boundary" : "boundary-" + (i + 1), n, w, String.valueOf(rl.getOrDefault("key", "ip")), shared));
            }
            if (f.get("budget") != null) {
                Budget b = parseBudget(i == 0 ? "boundary" : "boundary-" + (i + 1), f.get("budget"), "boundary " + id + ": budget");
                if (!own.containsKey("meter")) throw new ConfigError("boundary " + id + " sets a budget, which needs modules.meter to count spend; declare meter");
                budgets.add(new Budget(b.name(), b.limit(), b.windowMs(), b.key(), shared));
            }
            if (f.get("cors") != null) {
                Map<String, Object> fc = copy(f.get("cors"));
                if (mods.get("cors") instanceof Map<?, ?> m) {
                    Map<String, Object> cur = copy(m);
                    cur.put("origins", intersect(strs(cur.get("origins")), strs(fc.get("origins"))));
                    for (String k : List.of("methods", "headers")) {
                        if (cur.get(k) != null && fc.get(k) != null) cur.put(k, intersect(strs(cur.get(k)), strs(fc.get(k))));
                        else if (fc.get(k) != null) cur.put(k, fc.get(k));
                    }
                    cur.put("credentials", Boolean.TRUE.equals(cur.get("credentials")) && Boolean.TRUE.equals(fc.get("credentials")));
                    if (fc.get("maxAge") != null && (cur.get("maxAge") == null
                            || Modules.duration(fc.get("maxAge"), "cors.maxAge") < Modules.duration(cur.get("maxAge"), "cors.maxAge")))
                        cur.put("maxAge", fc.get("maxAge"));
                    mods.put("cors", cur);
                } else mods.put("cors", fc);
            }
            if (f.get("telemetry") != null) {
                Map<String, Object> ft = copy(f.get("telemetry"));
                if (mods.get("telemetry") instanceof Map<?, ?> m) {
                    Map<String, Object> cur = copy(m);
                    if (ft.get("otlp") != null && !ft.get("otlp").equals(cur.get("otlp"))) extra.add(String.valueOf(ft.get("otlp")));
                    if (cur.get("signals") != null) {
                        List<String> sig = strs(cur.get("signals"));
                        List<String> add = ft.get("signals") == null ? List.of("logs", "metrics", "traces") : strs(ft.get("signals"));
                        for (String s : add) if (!sig.contains(s)) sig.add(s);
                        cur.put("signals", sig);
                    }
                    if (cur.get("sampleRate") instanceof Number a) {
                        double b = ft.get("sampleRate") instanceof Number n ? n.doubleValue() : 1;
                        cur.put("sampleRate", Math.max(a.doubleValue(), b));
                    }
                    mods.put("telemetry", cur);
                } else mods.put("telemetry", ft);
            }
        }
        Floor floor = new Floor(String.valueOf(root.get("id")), String.valueOf(root.get("version")), limits, extra, budgets, sharedAll);
        return Line.build(config, mods, floor);
    }

    private static long refreshOf(List<Link> chain) {
        try {
            long d = Modules.duration(chain.get(0).doc.get("refresh"), "refresh");
            return d > 0 ? d : 60_000;
        } catch (ConfigError e) {
            return 60_000;
        }
    }

    /** Fetch, verify and apply the chain, refusing to start on any failure; then keep it fresh. */
    @SuppressWarnings("unchecked")
    static void start(Line line, Map<String, Object> config) throws Exception {
        Map<String, Object> ref = (Map<String, Object>) config.get("boundary");
        List<Link> first = fetch(ref);
        line.swap(build(config, first));
        Thread.ofVirtual().name("line-boundary").start(() -> {
            List<Link> chain = first;
            String last = all(first);
            while (true) {
                try {
                    Thread.sleep(refreshOf(chain));
                } catch (InterruptedException e) {
                    return;
                }
                try {
                    List<Link> next = fetch(ref);
                    String nextAll = all(next);
                    if (nextAll.equals(last)) continue;
                    line.swap(build(config, next));
                    chain = next;
                    last = nextAll;
                    System.err.println("line: boundary now at version " + next.get(0).doc.get("version"));
                } catch (Exception e) {
                    System.err.println("line: boundary refresh failed, keeping version " + chain.get(0).doc.get("version") + ": " + e.getMessage());
                }
            }
        });
    }
}
