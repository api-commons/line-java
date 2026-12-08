package org.apicommons.line;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** The module registry and the helpers modules share. */
public final class Modules {
    private Modules() {}

    /** The order modules apply in, outermost first (MODULES.md). */
    public static final List<String> ORDER = List.of("telemetry", "cors", "auth", "rateLimit", "routes", "meter", "timeouts");

    /** Wraps the rest of the line with one capability. */
    public interface Middleware {
        void handle(Exchange ex, Next next) throws Exception;
    }

    public interface Next {
        void run() throws Exception;
    }

    /** Builds a module from its configuration block; may adjust Options; may return null. */
    public interface Factory {
        Middleware build(Map<String, Object> block, Setup setup) throws Exception;
    }

    /** A path the line answers itself: GET from loopback clients only (e.g. meter's usage). */
    public interface Endpoint {
        void handle(Exchange ex) throws Exception;
    }

    /** metrics: OTLP metric objects other modules (meter) contribute to telemetry's metrics export. */
    /** inForce: every module this build runs, in order, declared or applied by the boundary. */
    public record Setup(Map<String, Object> config, Options options, Boundary.Floor boundary, Map<String, Endpoint> endpoints,
                        List<java.util.function.Supplier<List<Map<String, Object>>>> metrics, List<String> inForce) {
        public Setup(Map<String, Object> config, Options options) { this(config, options, null); }
        public Setup(Map<String, Object> config, Options options, Boundary.Floor boundary) {
            this(config, options, boundary, new java.util.concurrent.ConcurrentHashMap<>(), new java.util.concurrent.CopyOnWriteArrayList<>(), new java.util.ArrayList<>());
        }
    }

    /** Settings of the core proxy that modules may change. */
    public static final class Options {
        public long connectTimeoutMs, upstreamTimeoutMs, idleTimeoutMs;
        /** Picks a reverse-mode request's destination: [base URL, path], or null for the default. */
        public Function<String, String[]> target;
        /** Cleanup run when a boundary refresh replaces this build; modules stop background work here. */
        public final java.util.List<Runnable> onStop = new java.util.concurrent.CopyOnWriteArrayList<>();
        public void stop() { onStop.forEach(Runnable::run); }
    }

    /** Modules this install provides, by name, mapped to the class that implements them. */
    private static final Map<String, String> MODULES = new LinkedHashMap<>(Map.of(
            "timeouts", "org.apicommons.line.modules.Timeouts",
            "cors", "org.apicommons.line.modules.Cors",
            "auth", "org.apicommons.line.modules.Auth",
            "rateLimit", "org.apicommons.line.modules.RateLimit",
            "routes", "org.apicommons.line.modules.Routes",
            "telemetry", "org.apicommons.line.modules.Telemetry",
            "meter", "org.apicommons.line.modules.Meter"));

    public static boolean provides(String name) { return MODULES.containsKey(name); }

    /** The names of the modules this install provides, sorted. */
    public static java.util.List<String> provided() { return new java.util.ArrayList<>(new TreeSet<>(MODULES.keySet())); }

    /** Add a module from another library, by the name of a class implementing Factory. */
    public static void register(String name, String className) { MODULES.put(name, className); }

    /** A module's class is loaded only when a configuration declares it. */
    static Factory factory(String name) throws ReflectiveOperationException {
        return (Factory) Class.forName(MODULES.get(name)).getDeclaredConstructor().newInstance();
    }

    /** Refuse keys a module does not define. A line never ignores a setting. */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> strict(Object block, Set<String> allowed, String where) throws ConfigError {
        if (!(block instanceof Map)) throw new ConfigError(where + ": must be a mapping");
        Set<String> extra = new TreeSet<>(((Map<String, Object>) block).keySet());
        extra.removeAll(allowed);
        if (!extra.isEmpty()) throw new ConfigError(where + ": unknown key " + String.join(", ", extra));
        return (Map<String, Object>) block;
    }

    private static final Pattern DURATION = Pattern.compile("(\\d+)(ms|s|m|h)");

    /** A Line duration (250ms, 30s, 5m, 1h) in milliseconds; 0 when absent. */
    public static long duration(Object value, String where) throws ConfigError {
        if (value == null) return 0;
        Matcher m = DURATION.matcher(String.valueOf(value));
        if (!m.matches()) throw new ConfigError(where + ": " + value + " is not a duration");
        long n = Long.parseLong(m.group(1));
        return switch (m.group(2)) { case "ms" -> n; case "s" -> n * 1000; case "m" -> n * 60_000; default -> n * 3_600_000; };
    }

    private static final HttpClient CLIENT = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    /** Read a file: or http(s): URL named in a configuration. */
    public static String readSource(String uri) throws IOException {
        URI u = URI.create(uri);
        if ("file".equals(u.getScheme())) return Files.readString(Path.of(u));
        if ("http".equals(u.getScheme()) || "https".equals(u.getScheme())) {
            try {
                HttpResponse<String> r = CLIENT.send(Hub.authorize(HttpRequest.newBuilder(u), uri).timeout(Duration.ofSeconds(10)).build(), HttpResponse.BodyHandlers.ofString());
                if (r.statusCode() != 200) throw new IOException(uri + ": HTTP " + r.statusCode());
                return r.body();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException(e);
            }
        }
        throw new IOException(uri + ": unsupported scheme");
    }

    public static HttpClient client() { return CLIENT; }

    public static String sha256Hex(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
