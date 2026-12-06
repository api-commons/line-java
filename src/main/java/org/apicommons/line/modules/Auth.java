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
        Modules.strict(block, Set.of("apiKey", "jwt"), "modules.auth");
        List<Function<Exchange, Verdict>> methods = new ArrayList<>();
        String challenge = "";
        if (block.containsKey("apiKey")) {
            Map<String, Object> c = Modules.strict(block.get("apiKey"), Set.of("in", "name", "keys", "key", "refresh"), "modules.auth.apiKey");
            methods.add(apiKey(c, setup));
            challenge = "ApiKey in=\"" + c.get("in") + "\", name=\"" + c.get("name") + "\"";
        }
        List<String> scopes = new ArrayList<>();
        if (block.containsKey("jwt")) {
            Map<String, Object> c = Modules.strict(block.get("jwt"), Set.of("issuer", "audience", "scopes"), "modules.auth.jwt");
            if (c.get("scopes") instanceof List<?> s) scopes.addAll((List<String>) s);
            methods.add(jwt(c, scopes));
            challenge = "Bearer realm=\"line\"";
        }
        if (methods.isEmpty()) throw new ConfigError("modules.auth: at least one of apiKey or jwt is required");
        String finalChallenge = challenge;
        return (ex, next) -> {
            boolean scopeShort = false;
            for (Function<Exchange, Verdict> m : methods) {
                Verdict v = m.apply(ex);
                if (v.consumer() != null) {
                    ex.state.put("consumer", v.consumer());
                    if (v.plan() != null && !v.plan().isEmpty()) ex.state.put("plan", v.plan());
                    if (v.limits() != null) ex.state.put("planLimits", v.limits());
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
            ex.addResponseHeader("WWW-Authenticate", finalChallenge);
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
                Boundary.Limit rate = null;
                Boundary.Budget budget = null;
                String id = name;
                if (p.get("rateLimit") != null) {
                    Map<String, Object> r = Modules.strict(p.get("rateLimit"), Set.of("limit", "window"), where + ".rateLimit");
                    long w;
                    try { w = Modules.duration(r.get("window"), where + ".rateLimit.window"); } catch (ConfigError x) { w = 0; }
                    if (w == 0 || !(r.get("limit") instanceof Integer n) || n < 1)
                        throw new ConfigError(where + ".rateLimit: a limit of at least 1 and a window like 60s");
                    rate = new Boundary.Limit("plan", n, w, "consumer");
                    id += "|rate:" + n + "/" + w;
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
                if (rate != null || budget != null) plans.put(name, new PlanLimits(name, rate, budget, id));
            }
        }
        for (int i = 0; i < keys.size(); i++) {
            Map<String, Object> k = keys.get(i);
            if (k.get("consumer") == null || (k.get("key") == null) == (k.get("sha256") == null))
                throw new ConfigError("modules.auth.apiKey.keys[" + i + "]: needs a consumer and exactly one of key or sha256");
        }
        return new KeyList(keys, plans);
    }

    private static Function<Exchange, Verdict> apiKey(Map<String, Object> c, Modules.Setup setup) throws ConfigError {
        String in = String.valueOf(c.get("in")), name = (String) c.get("name"), source = (String) c.get("keys");
        if (!(in.equals("header") || in.equals("query")) || name == null || source == null)
            throw new ConfigError("modules.auth.apiKey: needs in (header or query), name and keys");
        String keyUrl = c.get("key") == null ? null : String.valueOf(c.get("key"));
        long every = c.get("refresh") == null ? 60_000 : Modules.duration(c.get("refresh"), "modules.auth.apiKey.refresh");
        if (every <= 0) throw new ConfigError("modules.auth.apiKey.refresh: a duration like 60s");
        boolean metered = setup.config().get("modules") instanceof Map<?, ?> mods && mods.containsKey("meter");
        AtomicReference<KeyList> list = new AtomicReference<>(loadKeys(source, keyUrl, metered));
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
    private static Function<Exchange, Verdict> jwt(Map<String, Object> c, List<String> scopes) throws ConfigError {
        if (c.get("issuer") == null) throw new ConfigError("modules.auth.jwt.issuer: required");
        String issuer = String.valueOf(c.get("issuer"));
        Object audience = c.get("audience");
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
                Object aud = claims.get("aud");
                if (audience != null && !(audience.equals(aud) || (aud instanceof List<?> l && l.contains(audience)))) return Verdict.NO;
                Set<String> granted = new HashSet<>();
                if (claims.get("scp") instanceof List<?> scp) for (Object s : scp) granted.add(String.valueOf(s));
                if (claims.get("scope") instanceof String scope) granted.addAll(List.of(scope.trim().split("\\s+")));
                if (!granted.containsAll(scopes)) return new Verdict(null, true);
                Object sub = claims.get("sub");
                return new Verdict(sub == null ? "jwt" : String.valueOf(sub), false);
            } catch (Exception e) {
                return Verdict.NO;
            }
        };
    }
}
