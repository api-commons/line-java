package org.apicommons.line.modules;

import java.math.BigInteger;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import org.apicommons.line.Boundary;
import org.apicommons.line.Config;
import org.apicommons.line.ConfigError;
import org.apicommons.line.Exchange;
import org.apicommons.line.Modules;

/** auth: API keys and JWTs. */
public final class Auth implements Modules.Factory {
    private static final long LEEWAY = 60;

    /** One method's answer: the consumer it accepts, or why not. */
    private record Verdict(String consumer, String plan, PlanLimits limits, boolean insufficientScope) {
        Verdict(String consumer, boolean insufficientScope) { this(consumer, null, null, insufficientScope); }
        static final Verdict NO = new Verdict(null, false);
    }

    @Override
    @SuppressWarnings("unchecked")
    public Modules.Middleware build(Map<String, Object> block, Modules.Setup setup) throws Exception {
        Modules.strict(block, Set.of("apiKey", "jwt", "anonymous", "identity"), "modules.auth");
        List<Function<Exchange, Verdict>> methods = new ArrayList<>();
        String challenge = "";
        Function<String, PlanLimits> plans = p -> null;
        Map<String, Object> apiKeyConfig = null;
        if (block.containsKey("apiKey")) {
            Map<String, Object> c = Modules.strict(block.get("apiKey"), Set.of("in", "name", "keys", "key", "refresh"), "modules.auth.apiKey");
            apiKeyConfig = c;
            AtomicReference<KeyList> list = new AtomicReference<>();
            methods.add(apiKey(c, setup, list));
            plans = p -> list.get().plans().get(p);
            challenge = "ApiKey in=\"" + c.get("in") + "\", name=\"" + c.get("name") + "\"";
        }
        List<String> scopes = new ArrayList<>();
        if (block.containsKey("jwt")) {
            Map<String, Object> c = Modules.strict(block.get("jwt"), Set.of("issuer", "audience", "audiences", "scopes", "plan"), "modules.auth.jwt");
            if (c.get("scopes") instanceof List<?> s) scopes.addAll((List<String>) s);
            methods.add(jwt(c, scopes, plans));
            challenge = "Bearer realm=\"line\"";
        }
        if (block.containsKey("anonymous")) {
            methods.add(anonymous(Modules.strict(block.get("anonymous"), Set.of("consumer", "plan", "origins"), "modules.auth.anonymous"), apiKeyConfig, plans));
        }
        if (methods.isEmpty()) throw new ConfigError("modules.auth: at least one of apiKey, jwt or anonymous is required");
        byte[] secret = null;
        if (block.containsKey("identity")) {
            Map<String, Object> id = Modules.strict(block.get("identity"), Set.of("secret"), "modules.auth.identity");
            secret = readSecret(String.valueOf(id.get("secret")));
        }
        byte[] finalSecret = secret;
        String finalChallenge = challenge;
        return (ex, next) -> {
            boolean scopeShort = false;
            for (Function<Exchange, Verdict> m : methods) {
                Verdict v = m.apply(ex);
                if (v.consumer() != null) {
                    ex.state.put("consumer", v.consumer());
                    if (v.plan() != null && !v.plan().isEmpty()) ex.state.put("plan", v.plan());
                    if (v.limits() != null) ex.state.put("planLimits", v.limits());
                    if (finalSecret != null) sign(ex, finalSecret, v.consumer(), v.plan() == null ? "" : v.plan());
                    next.run();
                    return;
                }
                scopeShort |= v.insufficientScope();
            }
            if (scopeShort) {
                ex.addResponseHeader("WWW-Authenticate", "Bearer error=\"insufficient_scope\", scope=\"" + String.join(" ", scopes) + "\"");
                ex.problem(403, "Forbidden", "the token lacks a required scope");
                return;
            }
            if (!finalChallenge.isEmpty()) ex.addResponseHeader("WWW-Authenticate", finalChallenge);
            ex.problem(401, "Unauthorized", "a valid credential is required");
        };
    }

    private record KeyList(List<Map<String, Object>> keys, Map<String, PlanLimits> plans) {}

    /** Reads and checks a keys document; one with a pinned key must carry a valid detached signature. */
    @SuppressWarnings("unchecked")
    private static KeyList loadKeys(String source, String keyUrl, boolean metered) throws ConfigError {
        List<Map<String, Object>> keys;
        Object doc;
        try {
            String raw = Modules.readSource(source);
            if (keyUrl != null) Boundary.verifySigned(source, keyUrl, raw);
            doc = Config.parse(raw);
            keys = doc instanceof Map<?, ?> d && d.get("keys") instanceof List<?> l ? (List<Map<String, Object>>) l : List.of();
        } catch (Exception e) {
            throw new ConfigError("modules.auth.apiKey.keys: " + e.getMessage());
        }
        Map<String, PlanLimits> plans = new HashMap<>();
        if (doc instanceof Map<?, ?> d && d.get("plans") != null) {
            if (!(d.get("plans") instanceof Map<?, ?> pm)) throw new ConfigError("keys: plans: must be a mapping");
            for (Map.Entry<?, ?> e : pm.entrySet()) {
                String name = String.valueOf(e.getKey()), where = "keys: plans." + name;
                Map<String, Object> p = Modules.strict(e.getValue(), Set.of("rateLimit", "budget"), where);
                List<Boundary.Limit> rates = new ArrayList<>();
                Boundary.Budget budget = null;
                String id = name;
                if (p.get("rateLimit") != null) {
                    List<?> items = p.get("rateLimit") instanceof List<?> l ? l : List.of(p.get("rateLimit"));
                    if (items.isEmpty()) throw new ConfigError(where + ".rateLimit: {limit, window} or a list of them");
                    Set<Long> seen = new HashSet<>();
                    for (Object item : items) {
                        Map<String, Object> r = Modules.strict(item, Set.of("limit", "window"), where + ".rateLimit");
                        long w;
                        try { w = Modules.duration(r.get("window"), where + ".rateLimit.window"); } catch (ConfigError x) { w = 0; }
                        if (w == 0 || !(r.get("limit") instanceof Integer n) || n < 1)
                            throw new ConfigError(where + ".rateLimit: a limit of at least 1 and a window like 60s");
                        if (!seen.add(w)) throw new ConfigError(where + ".rateLimit: two limits with the window " + r.get("window"));
                        String limitName = items.size() > 1 ? "plan-" + r.get("window") : "plan";
                        rates.add(new Boundary.Limit(limitName, n, w, "consumer"));
                        id += "|rate:" + n + "/" + w;
                    }
                }
                if (p.get("budget") != null) {
                    Map<String, Object> b = Modules.strict(p.get("budget"), Set.of("limit", "window"), where + ".budget");
                    long w;
                    try { w = Modules.duration(b.get("window"), where + ".budget.window"); } catch (ConfigError x) { w = 0; }
                    if (w == 0 || !(b.get("limit") instanceof Number n) || n.doubleValue() <= 0)
                        throw new ConfigError(where + ".budget: a positive limit and a window like 24h");
                    if (!metered) throw new ConfigError(where + ".budget: a plan budget is spent at the meter's prices, and this line declares no meter");
                    id += "|budget:" + n.doubleValue() + "/" + w;
                    budget = new Boundary.Budget("plan " + id, n.doubleValue(), w, "consumer");
                }
                if (!rates.isEmpty() || budget != null) plans.put(name, new PlanLimits(name, List.copyOf(rates), budget, id));
            }
        }
        for (int i = 0; i < keys.size(); i++) {
            Map<String, Object> k = keys.get(i);
            if (k.get("consumer") == null || (k.get("key") == null) == (k.get("sha256") == null))
                throw new ConfigError("modules.auth.apiKey.keys[" + i + "]: needs a consumer and exactly one of key or sha256");
        }
        return new KeyList(keys, plans);
    }

    private static Function<Exchange, Verdict> apiKey(Map<String, Object> c, Modules.Setup setup, AtomicReference<KeyList> list) throws ConfigError {
        String in = String.valueOf(c.get("in")), name = (String) c.get("name"), source = (String) c.get("keys");
        if (!(in.equals("header") || in.equals("query")) || name == null || source == null)
            throw new ConfigError("modules.auth.apiKey: needs in (header or query), name and keys");
        String keyUrl = c.get("key") == null ? null : String.valueOf(c.get("key"));
        long every = c.get("refresh") == null ? 60_000 : Modules.duration(c.get("refresh"), "modules.auth.apiKey.refresh");
        if (every <= 0) throw new ConfigError("modules.auth.apiKey.refresh: a duration like 60s");
        boolean metered = setup.config().get("modules") instanceof Map<?, ?> mods && mods.containsKey("meter");
        list.set(loadKeys(source, keyUrl, metered));
        if (source.startsWith("http://") || source.startsWith("https://")) {
            Thread refresher = Thread.ofVirtual().name("line-auth-keys").start(() -> {
                while (true) {
                    try {
                        Thread.sleep(every);
                    } catch (InterruptedException e) {
                        return;
                    }
                    try {
                        list.set(loadKeys(source, keyUrl, metered));
                    } catch (Exception e) {
                        if (Thread.currentThread().isInterrupted()) return;
                        System.err.println("line: auth: keeping the last good consumer list: " + e.getMessage());
                    }
                }
            });
            setup.options().onStop.add(refresher::interrupt);
        }
        return ex -> {
            String presented = in.equals("header") ? ex.header(name) : queryParam(ex.query(), name);
            if (presented == null || presented.isEmpty()) return Verdict.NO;
            String digest = Modules.sha256Hex(presented);
            KeyList l = list.get();
            for (Map<String, Object> k : l.keys()) {
                boolean hit = k.get("key") != null
                        ? MessageDigest.isEqual(String.valueOf(k.get("key")).getBytes(StandardCharsets.UTF_8), presented.getBytes(StandardCharsets.UTF_8))
                        : MessageDigest.isEqual(String.valueOf(k.get("sha256")).toLowerCase().getBytes(StandardCharsets.UTF_8), digest.getBytes(StandardCharsets.UTF_8));
                if (hit) {
                    String plan = k.get("plan") == null ? null : String.valueOf(k.get("plan"));
                    return new Verdict(String.valueOf(k.get("consumer")), plan, plan == null ? null : l.plans().get(plan), false);
                }
            }
            return Verdict.NO;
        };
    }

    private static String queryParam(String query, String name) {
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            String k = URLDecoder.decode(eq < 0 ? pair : pair.substring(0, eq), StandardCharsets.UTF_8);
            if (k.equals(name)) return eq < 0 ? "" : URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
        }
        return null;
    }

    /** Signing keys fetched on first use, and again for an unknown kid at most once a minute. */
    private static final class KeySet {
        private final String issuer;
        private Map<String, PublicKey> keys = new HashMap<>();
        private long fetched;

        KeySet(String issuer) { this.issuer = issuer.replaceAll("/$", ""); }

        synchronized PublicKey get(String kid) {
            if (keys.containsKey(kid) || System.currentTimeMillis() - fetched < 60_000) return keys.get(kid);
            fetched = System.currentTimeMillis();
            try { keys = fetch(); } catch (Exception ignored) { }
            return keys.get(kid);
        }

        @SuppressWarnings("unchecked")
        private Map<String, PublicKey> fetch() throws Exception {
            String jwksUri = null;
            for (String path : List.of("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server")) {
                try {
                    Object meta = Config.parse(Modules.readSource(issuer + path));
                    if (meta instanceof Map<?, ?> m && m.get("jwks_uri") != null) { jwksUri = String.valueOf(m.get("jwks_uri")); break; }
                } catch (Exception ignored) { }
            }
            Object set = Config.parse(Modules.readSource(jwksUri));
            Map<String, PublicKey> out = new HashMap<>();
            if (!(set instanceof Map<?, ?> s) || !(s.get("keys") instanceof List<?> list)) return out;
            AlgorithmParameters p256 = AlgorithmParameters.getInstance("EC");
            p256.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec curve = p256.getParameterSpec(ECParameterSpec.class);
            for (Object o : list) {
                Map<String, Object> k = (Map<String, Object>) o;
                try {
                    if ("EC".equals(k.get("kty")) && "P-256".equals(k.get("crv")))
                        out.put(String.valueOf(k.get("kid")), KeyFactory.getInstance("EC").generatePublic(
                                new ECPublicKeySpec(new ECPoint(num(k.get("x")), num(k.get("y"))), curve)));
                    else if ("RSA".equals(k.get("kty")))
                        out.put(String.valueOf(k.get("kid")), KeyFactory.getInstance("RSA").generatePublic(
                                new RSAPublicKeySpec(num(k.get("n")), num(k.get("e")))));
                } catch (Exception ignored) { }
            }
            return out;
        }
    }

    private static BigInteger num(Object b64) {
        return new BigInteger(1, Base64.getUrlDecoder().decode(String.valueOf(b64)));
    }

    @SuppressWarnings("unchecked")
    private static Function<Exchange, Verdict> jwt(Map<String, Object> c, List<String> scopes, Function<String, PlanLimits> plans) throws ConfigError {
        if (c.get("issuer") == null) throw new ConfigError("modules.auth.jwt.issuer: required");
        String issuer = String.valueOf(c.get("issuer"));
        List<String> audience = strs(c.get("audience"), "modules.auth.jwt.audience");
        List<String[]> prefixes = new ArrayList<>(); // {prefix}
        List<List<String>> prefixAudiences = new ArrayList<>();
        if (c.get("audiences") != null) {
            if (!(c.get("audiences") instanceof List<?> l)) throw new ConfigError("modules.auth.jwt.audiences: a list");
            for (int i = 0; i < l.size(); i++) {
                String where = "modules.auth.jwt.audiences[" + i + "]";
                Map<String, Object> a = Modules.strict(l.get(i), Set.of("prefix", "audience"), where);
                if (!(a.get("prefix") instanceof String px) || !px.startsWith("/")) throw new ConfigError(where + ".prefix: a path starting with /");
                List<String> auds = strs(a.get("audience"), where + ".audience");
                if (auds.isEmpty()) throw new ConfigError(where + ".audience: a string or a list of strings");
                prefixes.add(new String[] {px});
                prefixAudiences.add(auds);
            }
        }
        Map<String, Object> plan = c.get("plan") == null ? null : Modules.strict(c.get("plan"), Set.of("claim", "scope", "values", "otherwise"), "modules.auth.jwt.plan");
        if (plan != null && !(plan.get("claim") instanceof String cl && !cl.isEmpty())) throw new ConfigError("modules.auth.jwt.plan.claim: required");
        KeySet ks = new KeySet(issuer);
        return ex -> {
            String auth = ex.header("authorization");
            if (auth == null || !auth.startsWith("Bearer ")) return Verdict.NO;
            String[] parts = auth.substring(7).trim().split("\\.");
            if (parts.length != 3) return Verdict.NO;
            try {
                Map<String, Object> header = (Map<String, Object>) Config.parse(new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8));
                Map<String, Object> claims = (Map<String, Object>) Config.parse(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8));
                byte[] sig = Base64.getUrlDecoder().decode(parts[2]);
                PublicKey key = ks.get(String.valueOf(header.get("kid")));
                Signature verifier;
                if ("ES256".equals(header.get("alg")) && key instanceof ECPublicKey) verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
                else if ("RS256".equals(header.get("alg")) && key instanceof RSAPublicKey) verifier = Signature.getInstance("SHA256withRSA");
                else return Verdict.NO;
                verifier.initVerify(key);
                verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
                if (!verifier.verify(sig)) return Verdict.NO;
                long now = System.currentTimeMillis() / 1000;
                if (!issuer.equals(claims.get("iss")) || !(claims.get("exp") instanceof Number exp) || now > exp.longValue() + LEEWAY) return Verdict.NO;
                if (claims.get("nbf") instanceof Number nbf && now + LEEWAY < nbf.longValue()) return Verdict.NO;
                List<String> want = audiencesFor(ex.path(), audience, prefixes, prefixAudiences);
                if (want != null) { // a matched prefix whose audiences all dropped out admits no token
                    Object aud = claims.get("aud");
                    boolean ok = aud instanceof String a ? want.contains(a)
                            : aud instanceof List<?> l && l.stream().anyMatch(x -> x instanceof String a && want.contains(a));
                    if (!ok) return Verdict.NO;
                }
                Set<String> granted = new HashSet<>();
                if (claims.get("scp") instanceof List<?> scp) for (Object s : scp) granted.add(String.valueOf(s));
                if (claims.get("scope") instanceof String scope) granted.addAll(List.of(scope.trim().split("\\s+")));
                if (!granted.containsAll(scopes)) return new Verdict(null, true);
                Object sub = claims.get("sub");
                String p = planOf(plan, claims, granted);
                return new Verdict(sub == null || "".equals(sub) ? "jwt" : String.valueOf(sub), p, p == null ? null : plans.apply(p), false);
            } catch (Exception e) {
                return Verdict.NO;
            }
        };
    }

    /** A string or a list of strings. */
    private static List<String> strs(Object v, String where) throws ConfigError {
        if (v == null) return List.of();
        if (v instanceof String s) return List.of(s);
        if (v instanceof List<?> l && !l.isEmpty() && l.stream().allMatch(x -> x instanceof String)) {
            List<String> out = new ArrayList<>();
            for (Object x : l) out.add((String) x);
            return out;
        }
        throw new ConfigError(where + ": a string or a list of strings");
    }

    /** The audiences a token must carry one of on this path: the longest matching prefix's, else the line-wide ones. */
    private static List<String> audiencesFor(String path, List<String> lineWide, List<String[]> prefixes, List<List<String>> auds) {
        int best = -1;
        for (int i = 0; i < prefixes.size(); i++)
            if (pathUnder(path, prefixes.get(i)[0]) && (best < 0 || prefixes.get(i)[0].length() > prefixes.get(best)[0].length())) best = i;
        if (best < 0) return lineWide.isEmpty() ? null : lineWide; // null: nothing to check
        String p = prefixes.get(best)[0].replaceAll("/$", "");
        String rest = path.substring(Math.min(p.length(), path.length()));
        if (rest.startsWith("/")) rest = rest.substring(1);
        int slash = rest.indexOf('/');
        String seg = slash < 0 ? rest : rest.substring(0, slash);
        List<String> out = new ArrayList<>();
        for (String x : auds.get(best)) {
            if (x.contains("{segment}")) {
                if (seg.isEmpty()) continue;
                x = x.replace("{segment}", seg);
            }
            out.add(x);
        }
        return out;
    }

    private static boolean pathUnder(String path, String prefix) {
        String p = prefix.replaceAll("/$", "");
        return p.isEmpty() || path.equals(p) || path.startsWith(p + "/");
    }

    private static String planOf(Map<String, Object> plan, Map<String, Object> claims, Set<String> granted) {
        if (plan == null) return null;
        String v = claims.get(String.valueOf(plan.get("claim"))) instanceof String s ? s : "";
        Object scope = plan.get("scope");
        boolean valueOk = !(plan.get("values") instanceof List<?> vs) || vs.isEmpty() || vs.contains(v);
        if (!v.isEmpty() && (scope == null || "".equals(scope) || granted.contains(String.valueOf(scope))) && valueOk) return v;
        return plan.get("otherwise") == null ? null : String.valueOf(plan.get("otherwise"));
    }

    private record OriginMatch(String scheme, String host, boolean sub, String plan) {}

    /** Lets a request that presents no credential through as one consumer, on the plan its origin picks. */
    private static Function<Exchange, Verdict> anonymous(Map<String, Object> a, Map<String, Object> apiKey, Function<String, PlanLimits> plans) throws ConfigError {
        if (!(a.get("plan") instanceof String defaultPlan) || defaultPlan.isEmpty()) throw new ConfigError("modules.auth.anonymous.plan: required");
        String consumer = a.get("consumer") == null || "".equals(a.get("consumer")) ? "anonymous" : String.valueOf(a.get("consumer"));
        List<OriginMatch> ms = new ArrayList<>();
        if (a.get("origins") instanceof List<?> l) {
            for (int i = 0; i < l.size(); i++) {
                String where = "modules.auth.anonymous.origins[" + i + "]";
                Map<String, Object> o = Modules.strict(l.get(i), Set.of("origin", "plan"), where);
                java.net.URI u = null;
                try { u = new java.net.URI(String.valueOf(o.get("origin"))); } catch (Exception ignored) { }
                if (u == null || !("http".equals(u.getScheme()) || "https".equals(u.getScheme())) || u.getRawAuthority() == null
                        || !(u.getRawPath() == null || u.getRawPath().isEmpty() || u.getRawPath().equals("/")) || !(o.get("plan") instanceof String op) || op.isEmpty())
                    throw new ConfigError(where + ": {origin: an http(s) origin, plan}");
                String host = u.getRawAuthority().toLowerCase();
                boolean sub = host.startsWith("*.");
                ms.add(new OriginMatch(u.getScheme(), sub ? host.substring(2) : host, sub, op));
            }
        }
        return ex -> {
            if (ex.header("authorization") != null && !ex.header("authorization").isEmpty()) return Verdict.NO;
            if (apiKey != null) {
                String name = String.valueOf(apiKey.get("name"));
                String presented = "query".equals(apiKey.get("in")) ? queryParam(ex.query(), name) : ex.header(name);
                if (presented != null && !presented.isEmpty()) return Verdict.NO;
            }
            String plan = defaultPlan;
            String origin = ex.header("origin");
            if (origin == null || origin.isEmpty()) origin = ex.header("referer");
            if (origin != null) {
                try {
                    java.net.URI u = new java.net.URI(origin);
                    if (u.getRawAuthority() != null) {
                        String host = u.getRawAuthority().toLowerCase();
                        for (OriginMatch m : ms) {
                            if (m.scheme().equals(u.getScheme()) && ((!m.sub() && host.equals(m.host())) || (m.sub() && host.endsWith("." + m.host())))) {
                                plan = m.plan();
                                break;
                            }
                        }
                    }
                } catch (Exception ignored) { }
            }
            return new Verdict(consumer, plan, plans.apply(plan), false);
        };
    }

    /** Tells the upstream who crossed the line (MODULES.md#auth, identity). */
    private static void sign(Exchange ex, byte[] secret, String consumer, String plan) {
        ex.headers.removeIf(h -> h.name().equalsIgnoreCase("Line-Consumer") || h.name().equalsIgnoreCase("Line-Plan"));
        String t = String.valueOf(System.currentTimeMillis() / 1000);
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(secret, "HmacSHA256"));
            byte[] sum = mac.doFinal((t + "." + consumer + "." + plan).getBytes(StandardCharsets.UTF_8));
            ex.setHeader("Line-Consumer", consumer);
            if (!plan.isEmpty()) ex.setHeader("Line-Plan", plan);
            ex.setHeader("Line-Identity", "t=" + t + ",v1=" + java.util.HexFormat.of().formatHex(sum));
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] readSecret(String src) throws ConfigError {
        String v;
        if (src.startsWith("env:")) v = System.getenv(src.substring(4));
        else if (src.startsWith("file:")) {
            try { v = Modules.readSource(src).trim(); } catch (Exception e) { throw new ConfigError("modules.auth.identity.secret: " + e.getMessage()); }
        } else throw new ConfigError("modules.auth.identity.secret: env:NAME or a file: URL");
        if (v == null || v.isEmpty()) throw new ConfigError("modules.auth.identity.secret: " + src + " is missing or empty");
        return v.getBytes(StandardCharsets.UTF_8);
    }
}
