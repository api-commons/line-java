package org.apicommons.line;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** The top-level hub declaration (HUB.md): expanded into ordinary module settings, and its token on every request to the hub. */
public final class Hub {
    private Hub() {}

    private static volatile String base;
    private static volatile String token;

    static String base(Map<?, ?> hub) {
        String u = String.valueOf(hub.get("url"));
        return u.endsWith("/") ? u.substring(0, u.length() - 1) : u;
    }

    /** Problems with a hub block, as "path: message" strings. */
    static void validate(Object block, List<String> errs) {
        if (!(block instanceof Map<?, ?> h)) {
            errs.add("hub: {url, token, key} with url and token required");
            return;
        }
        for (Object k : h.keySet()) if (!"url".equals(k) && !"token".equals(k) && !"key".equals(k)) errs.add("hub." + k + ": unknown key");
        if (!Config.isHttpUrl(h.get("url"))) errs.add("hub.url: " + h.get("url") + " is not an http(s) URL");
        if (!(h.get("token") instanceof String t) || !(t.startsWith("env:") || t.startsWith("file:")) || t.length() <= 5)
            errs.add("hub.token: env:NAME or file:PATH; a hub token is never written into a configuration");
        if (h.get("key") != null && !(h.get("key") instanceof String k && k.startsWith("file:"))) errs.add("hub.key: a file: URL");
    }

    /** Fills in only what the configuration left absent: telemetry and meter to the hub, and the hub's consumers for an apiKey without keys. Never declares auth. */
    @SuppressWarnings("unchecked")
    static void expand(Map<String, Object> c) throws ConfigError {
        Map<?, ?> h = (Map<?, ?>) c.get("hub");
        String b = base(h);
        Object mb = c.get("modules");
        if (mb != null && !(mb instanceof Map)) return; // validation reports it
        Map<String, Object> modules = mb == null ? new LinkedHashMap<>() : (Map<String, Object>) mb;
        c.put("modules", modules);
        Object tel = modules.get("telemetry");
        if (tel == null) {
            Map<String, Object> t = new LinkedHashMap<>();
            t.put("otlp", b);
            modules.put("telemetry", t);
        } else if (tel instanceof Map<?, ?> t && !t.containsKey("otlp")) {
            ((Map<String, Object>) t).put("otlp", b);
        }
        if (!modules.containsKey("meter")) modules.put("meter", new LinkedHashMap<>());
        if (modules.get("auth") instanceof Map<?, ?> a && a.get("apiKey") instanceof Map<?, ?> ak && !ak.containsKey("keys")) {
            Map<String, Object> k = (Map<String, Object>) ak;
            k.put("keys", b + "/line/v1/consumers");
            if (!k.containsKey("key")) k.put("key", h.get("key") != null ? h.get("key") : b + "/line/v1/key.jwk");
        }
    }

    /** Reads the token at start; an empty or unreadable token is a refusal to start. */
    public static void start(Map<String, Object> c) throws ConfigError {
        if (!(c.get("hub") instanceof Map<?, ?> h)) return;
        String ref = String.valueOf(h.get("token"));
        String tok;
        if (ref.startsWith("env:")) {
            tok = System.getenv(ref.substring(4));
        } else {
            String p = ref.substring(5);
            try {
                URI u = URI.create(ref);
                if (u.getPath() != null && !u.getPath().isEmpty()) p = u.getPath();
            } catch (IllegalArgumentException ignored) {}
            try {
                tok = Files.readString(Path.of(p));
            } catch (IOException e) {
                throw new ConfigError("hub.token: " + ref + " cannot be read: " + e.getMessage());
            }
        }
        if (tok == null || tok.strip().isEmpty()) throw new ConfigError("hub.token: " + ref + " is empty");
        token = tok.strip();
        base = base(h);
    }

    /** Adds the hub token to a request bound for the hub, and to nothing else. */
    public static HttpRequest.Builder authorize(HttpRequest.Builder req, String url) {
        String b = base, t = token;
        if (t != null && (url.equals(b) || url.startsWith(b + "/"))) req.header("Authorization", "Bearer " + t);
        return req;
    }
}
