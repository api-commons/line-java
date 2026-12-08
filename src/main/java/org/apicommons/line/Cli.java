package org.apicommons.line;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** The line command: init, check and explain (CLI.md). */
public final class Cli {
    private Cli() {}

    /** One reason a line would refuse to start, located and actionable. */
    public record Issue(String path, String message, String fix) {
        Map<String, Object> json() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("path", path);
            m.put("message", message);
            m.put("fix", fix);
            return m;
        }
    }

    private static final String SETTINGS = "line, name, mode, listen, upstream, health, boundary, hub and modules";

    static String fixFor(String path, String msg) {
        if (path.equals("line")) return "set line: \"0.1\"";
        if (path.equals("mode")) return "set mode to reverse (the line stands in front of an API) or forward (it carries your application's calls out)";
        if (path.equals("listen")) return "set listen to host:port, for example \":8080\"";
        if (path.equals("upstream") && msg.contains("forward")) return "remove upstream: a forward line has none, clients name where they are going";
        if (path.equals("upstream")) return "set upstream to the http(s) URL of the API this line stands in front of";
        if (path.equals("modules")) return "remove it, or use a module this build provides: " + String.join(", ", Modules.provided());
        if (path.equals("modules.routes") && msg.contains("reverse")) return "remove routes, or set mode: reverse";
        if (path.startsWith("modules.")) {
            String m = path.substring("modules.".length());
            return "correct modules." + m + " as https://github.com/api-commons/line-spec/blob/main/MODULES.md#" + m.toLowerCase(Locale.ROOT) + " describes it";
        }
        if (path.equals("hub.token")) return "set the environment variable or file hub.token names to the line token the hub issued (HUB.md)";
        if (path.startsWith("hub")) return "correct hub as https://github.com/api-commons/line-spec/blob/main/HUB.md describes it";
        if (path.startsWith("boundary"))
            return "check the boundary URL can be fetched, is signed with the pinned key if one is set, and that this line declares every module the boundary requires (BOUNDARIES.md)";
        if (!path.isEmpty()) return "remove " + path + ": a line accepts " + SETTINGS;
        return "fix the YAML or JSON syntax";
    }

    private static final Pattern PART = Pattern.compile("(?s)^(modules\\.\\w+|[\\w.]+): (.*)$");
    private static final Pattern UNKNOWN = Pattern.compile("unknown key (\\S+)");

    /** Turns any error from loading, building or joining a boundary into Issues. */
    static List<Issue> issuesOf(Throwable e) {
        String text = String.valueOf(e.getMessage());
        List<Issue> out = new ArrayList<>();
        String[] parts = e instanceof ConfigError ? text.split("; ") : new String[] {text};
        for (String part : parts) {
            String path = "", msg = part;
            if (part.startsWith("boundary ")) path = "boundary";
            else {
                Matcher m = PART.matcher(part);
                if (m.matches()) {
                    path = m.group(1);
                    msg = m.group(2);
                    if (path.startsWith("modules.")) path = "modules." + path.split("\\.")[1];
                    Matcher u = UNKNOWN.matcher(msg);
                    if (msg.equals("unknown key") && !path.contains(".")) msg = path + " is not a Line setting";
                    else if (u.find() && path.startsWith("modules.")) msg = u.group(1) + " is not a " + path.substring(8) + " setting";
                }
            }
            out.add(new Issue(path, msg, fixFor(path, msg)));
        }
        return out;
    }

    /** Everything a line does before it listens; an empty list means it would start. */
    public static List<Issue> check(Path file) {
        try {
            Map<String, Object> c = Config.load(file);
            Hub.start(c);
            new Line(c);
            return List.of();
        } catch (Throwable e) {
            return issuesOf(e);
        }
    }

    static final Map<String, String> DOES = Map.of(
            "telemetry", "Sends a trace, a log record and a duration metric for every request to the OpenTelemetry collector, continuing the caller's trace.",
            "cors", "Answers browsers' cross-origin preflights and allows only the origins listed.",
            "auth", "Lets through only requests with a valid API key or JWT, and records who the consumer is.",
            "rateLimit", "Counts requests in fixed windows, tells callers their limit in RateLimit headers, and refuses with 429 once it is reached.",
            "routes", "Decides where each request goes: by path prefix, or only to the operations an OpenAPI defines (404 or 405 otherwise).",
            "meter", "Records the economics of the traffic: calls, bytes, AI tokens and cost, by operation and consumer.",
            "timeouts", "Bounds how long the line waits to connect to the upstream and for its answer (504 when it is too slow).");

    /** What a line does, module by module, in the order they apply. */
    public static Map<String, Object> explain(Map<String, Object> c) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("mode", c.get("mode"));
        if (c.get("upstream") != null) e.put("upstream", c.get("upstream"));
        e.put("boundary", c.get("boundary") instanceof Map<?, ?> b ? b.get("url") : null);
        List<Object> mods = new ArrayList<>();
        Map<String, Object> declared = Boundary.modulesOf(c);
        for (String name : Modules.ORDER) {
            if (!declared.containsKey(name)) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("module", name);
            m.put("does", DOES.get(name));
            mods.add(m);
        }
        e.put("modules", mods);
        return e;
    }

    @SuppressWarnings("unchecked")
    static String explainText(Map<String, Object> e) {
        StringBuilder b = new StringBuilder();
        if ("forward".equals(e.get("mode"))) b.append("A forward line: it carries your application's calls out to the APIs it names.\n");
        else b.append("A reverse line in front of ").append(e.get("upstream")).append(".\n");
        if (e.get("boundary") != null) b.append("It enforces the boundary at ").append(e.get("boundary")).append(" underneath its own settings.\n");
        List<Object> mods = (List<Object>) e.get("modules");
        if (mods.isEmpty()) b.append("No modules: it forwards requests as they are and does nothing else.\n");
        for (int i = 0; i < mods.size(); i++) {
            Map<String, Object> m = (Map<String, Object>) mods.get(i);
            b.append(i + 1).append(". ").append(m.get("module")).append(": ").append(m.get("does")).append('\n');
        }
        return b.toString();
    }

    /* ------------------------------------------------------------- init */

    private static final Pattern PLAIN = Pattern.compile("^[A-Za-z0-9:/._~%?=&+-]+$");

    static String q(String s) { return PLAIN.matcher(s).matches() ? s : Json.write(s); }

    static String slug(String s) {
        return s.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "-").replaceAll("^-+|-+$", "");
    }

    static boolean absHttp(String s) {
        if (s == null) return false;
        try {
            URI u = URI.create(s);
            return ("http".equals(u.getScheme()) || "https".equals(u.getScheme())) && u.getHost() != null;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** What init wrote, and what to do next. */
    public record InitResult(String written, List<String> modules, List<String> next) {
        Map<String, Object> json() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("written", written);
            m.put("modules", modules);
            m.put("next", next);
            return m;
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) { return o instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of(); }

    private static List<Object> list(Object o) { return o instanceof List<?> l ? new ArrayList<>(l) : List.of(); }

    /** Writes a commented configuration that starts as it is. */
    public static InitResult init(String from, String outFile, String mode, String upstream, boolean force) throws Exception {
        return init(from, outFile, mode, upstream, force, null);
    }

    public static InitResult init(String from, String outFile, String mode, String upstream, boolean force, String direction) throws Exception {
        if (direction != null && !direction.isEmpty() && !direction.equals("produced") && !direction.equals("consumed"))
            throw new ConfigError("--direction: \"" + direction + "\" must be produced or consumed");
        if (outFile == null || outFile.isEmpty()) outFile = "line.yaml";
        if (mode == null || mode.isEmpty()) mode = "reverse";
        Path out = Path.of(outFile);
        if (Files.exists(out) && !force) throw new ConfigError(outFile + " already exists; pass --force to replace it");
        StringBuilder b = new StringBuilder();
        java.util.function.Consumer<String> w = l -> b.append(l).append('\n');
        List<String> modules = new ArrayList<>();
        w.accept("# A line: Line 0.1, a composable edge (https://github.com/api-commons/line-spec).");
        w.accept("# Written by `line init` from " + (from == null || from.isEmpty() ? "nothing" : from) + ". Every setting says what it does; read it back");
        w.accept("# with `line explain`, test it with `line check`, and run it with `line <this file>`.");
        w.accept("line: \"0.1\"");

        if (mode.equals("forward")) {
            w.accept("# A name for this line, reported in its telemetry and usage.");
            w.accept("name: outbound");
            w.accept("# forward: your application sends its API calls through this line (set it as the HTTP");
            w.accept("# proxy, e.g. HTTPS_PROXY=http://127.0.0.1:3128), and the line carries them out.");
            w.accept("# HTTPS calls pass as tunnels the line cannot read: it counts calls and bytes per host,");
            w.accept("# not tokens. For the full economics of one provider (an AI model API, say), run");
            w.accept("# `line init --from https://api.provider.com` and point your SDK's base URL at that line.");
            w.accept("mode: forward");
            w.accept("# Where the line listens.");
            w.accept("listen: \":3128\"");
            w.accept("modules:");
            meter(w, true, null);
            modules.add("meter");
            return finish(out, b.toString(), modules, List.of("line check " + outFile, "line " + outFile,
                    "HTTPS_PROXY=http://127.0.0.1:3128 <your application>", "curl http://127.0.0.1:3128/_line/usage"));
        }

        Map<String, Object> doc = Map.of();
        String src = null;
        if (from != null && !from.isEmpty()) {
            String scheme = null;
            try { scheme = URI.create(from).getScheme(); } catch (IllegalArgumentException ignored) { }
            if ("http".equals(scheme) || "https".equals(scheme) || "file".equals(scheme)) src = from;
            else src = Path.of(from).toAbsolutePath().toUri().toString();
            try {
                doc = map(Config.parse(Modules.readSource(src)));
            } catch (Exception e) {
                if (!absHttp(from)) throw new ConfigError("--from: " + e.getMessage());
            }
        }
        String name = "", spec = null;
        Map<String, Object> schemes = map(map(doc.get("components")).get("securitySchemes"));
        if (doc.get("openapi") != null) {
            spec = src;
            name = String.valueOf(map(doc.get("info")).getOrDefault("title", ""));
            List<Object> servers = list(doc.get("servers"));
            if ((upstream == null || upstream.isEmpty()) && !servers.isEmpty()) upstream = String.valueOf(map(servers.get(0)).get("url"));
        } else if (!list(doc.get("apis")).isEmpty()) {
            Map<String, Object> a = map(list(doc.get("apis")).get(0));
            name = String.valueOf(a.getOrDefault("name", ""));
            if (upstream == null || upstream.isEmpty()) upstream = a.get("baseURL") == null ? null : String.valueOf(a.get("baseURL"));
            for (Object po : list(a.get("properties"))) {
                Map<String, Object> p = map(po);
                if ("openapi".equalsIgnoreCase(String.valueOf(p.get("type"))) && p.get("url") != null) {
                    spec = URI.create(src).resolve(String.valueOf(p.get("url"))).toString();
                    try {
                        schemes = map(map(map(Config.parse(Modules.readSource(spec))).get("components")).get("securitySchemes"));
                    } catch (Exception ignored) { }
                    break;
                }
            }
        } else if ((upstream == null || upstream.isEmpty()) && absHttp(from)) {
            upstream = from;
        }
        if (upstream != null && !absHttp(upstream) && absHttp(src)) upstream = URI.create(src).resolve(upstream).toString();
        if (!absHttp(upstream)) throw new ConfigError("no upstream: --from names no absolute http(s) server; pass --upstream <url>");
        name = slug(name);
        if (name.isEmpty()) name = "edge";
        w.accept("# A name for this line, reported in its telemetry and usage.");
        w.accept("name: " + q(name));
        w.accept("# reverse: this line stands in front of an API and forwards requests to it.");
        w.accept("mode: reverse");
        w.accept("# Where the line listens.");
        w.accept("listen: \":8080\"");
        w.accept("# The API behind the line.");
        w.accept("upstream: " + q(upstream));
        w.accept("modules:");
        if (spec != null) {
            w.accept("  # Only the operations this OpenAPI defines pass; any other path is a 404, any other");
            w.accept("  # method a 405. The meter names each call by its operationId.");
            w.accept("  routes:");
            w.accept("    openapi: " + q(spec));
            modules.add("routes");
        }
        meter(w, false, direction);
        modules.add("meter");
        for (Map.Entry<String, Object> e : new TreeMap<>(schemes).entrySet()) {
            Map<String, Object> s = map(e.getValue());
            String type = String.valueOf(s.get("type")), in = String.valueOf(s.get("in")), sn = String.valueOf(s.get("name"));
            if (type.equals("apiKey") && (in.equals("header") || in.equals("query"))) {
                w.accept("  # The API asks for an API key (" + in + " " + sn + "). To require one at the line, uncomment this and");
                w.accept("  # point keys at a JSON file: {\"keys\": [{\"consumer\": \"acme\", \"key\": \"...\"}]}.");
                w.accept("  # auth:");
                w.accept("  #   apiKey: { in: " + in + ", name: " + sn + ", keys: file:./keys.json }");
            } else if (type.equals("oauth2") || type.equals("openIdConnect") || (type.equals("http") && "bearer".equalsIgnoreCase(String.valueOf(s.get("scheme"))))) {
                w.accept("  # The API asks for bearer tokens. To check JWTs at the line, uncomment this and");
                w.accept("  # name your identity provider:");
                w.accept("  # auth:");
                w.accept("  #   jwt: { issuer: https://id.example.com, audience: " + q(name) + " }");
            }
        }
        return finish(out, b.toString(), modules, List.of("line check " + outFile, "line explain " + outFile, "line " + outFile,
                "curl http://127.0.0.1:8080/_line/usage"));
    }

    private static void meter(java.util.function.Consumer<String> w, boolean forward, String direction) {
        boolean consumed = "consumed".equals(direction);
        if (consumed) {
            w.accept("  # The economics of what your application consumes from this provider: calls, bytes,");
            w.accept("  # AI tokens and cost, by operation and model. Point your SDK's base URL at this line.");
            w.accept("  # Usage is served at /_line/usage, to this machine only.");
            w.accept("  meter:");
            w.accept("    direction: consumed");
            w.accept("    expose: /_line/usage");
        } else if (forward) {
            w.accept("  # The economics of what your application consumes: calls, bytes, AI tokens and cost,");
            w.accept("  # by the provider called. Usage is served at /_line/usage, to this machine only.");
        } else {
            w.accept("  # The economics of this API: calls, bytes, AI tokens and cost, by operation and");
            w.accept("  # consumer. Usage is served at /_line/usage, to this machine only.");
        }
        if (!consumed) {
            w.accept("  meter:");
            w.accept("    expose: /_line/usage");
        }
        w.accept("    # Add prices to see cost (the first matching rule applies; errors are never priced):");
        w.accept("    # prices:");
        if (forward) {
            w.accept("    #   - host: api.openai.com");
            w.accept("    #     inputTokens: 2.50     # per million");
            w.accept("    #     outputTokens: 10.00   # per million");
        } else {
            w.accept("    #   - operation: createOrder");
            w.accept("    #     call: 0.01");
            w.accept("    #   - call: 0.001");
        }
        w.accept("    # Or price AI calls from the provider's published plans, matched by model (APIs.io");
        w.accept("    # publishes them for each provider, with the page and date every price was read from):");
        w.accept("    # plans:");
        w.accept("    #   url: https://raw.githubusercontent.com/api-evangelist/openai/main/plans/openai-plans-pricing.yml");
        w.accept("    # Cap spend per window; once it is used up, requests get 429 until the window ends:");
        w.accept("    # budget: { limit: 50, window: 24h }");
    }

    private static InitResult finish(Path out, String text, List<String> modules, List<String> next) throws IOException {
        Files.writeString(out, text);
        return new InitResult(out.toAbsolutePath().toString(), modules, next);
    }

    /* ------------------------------------------------------------- main */

    /** Runs init, check or explain; returns the exit code. */
    static int run(String cmd, List<String> args) {
        boolean json = false, force = false;
        String from = null, out = "line.yaml", mode = "reverse", upstream = null, config = null, direction = null;
        for (int i = 0; i < args.size(); i++) {
            String a = args.get(i).replaceFirst("^--?", "--");
            String v = i + 1 < args.size() ? args.get(i + 1) : null;
            switch (a) {
                case "--json" -> json = true;
                case "--force" -> force = true;
                case "--from" -> { from = v; i++; }
                case "--out" -> { out = v; i++; }
                case "--mode" -> { mode = v; i++; }
                case "--upstream" -> { upstream = v; i++; }
                case "--direction" -> { direction = v; i++; }
                case "--config" -> { config = v; i++; }
                default -> { if (config == null) config = args.get(i); }
            }
        }
        switch (cmd) {
            case "init" -> {
                try {
                    InitResult r = init(from, out, mode, upstream, force, direction);
                    print(json, r.json(), "wrote " + r.written() + "\nnext:\n  " + String.join("\n  ", r.next()) + "\n");
                    return 0;
                } catch (Exception e) {
                    print(json, Map.of("error", String.valueOf(e.getMessage())), "line init: " + e.getMessage() + "\n");
                    return 1;
                }
            }
            case "check" -> {
                if (config == null) return usage();
                List<Issue> issues = check(Path.of(config));
                if (issues.isEmpty()) {
                    Map<String, Object> ok = new LinkedHashMap<>();
                    ok.put("valid", true);
                    ok.put("errors", List.of());
                    print(json, ok, config + ": this line would start\n");
                    return 0;
                }
                StringBuilder t = new StringBuilder(config + ": this line would refuse to start\n");
                List<Object> errs = new ArrayList<>();
                for (Issue i : issues) {
                    t.append("  ").append(i.path()).append(": ").append(i.message()).append("\n    fix: ").append(i.fix()).append('\n');
                    errs.add(i.json());
                }
                Map<String, Object> bad = new LinkedHashMap<>();
                bad.put("valid", false);
                bad.put("errors", errs);
                print(json, bad, t.toString());
                return 1;
            }
            default -> {
                if (config == null) return usage();
                try {
                    Map<String, Object> e = explain(Config.load(Path.of(config)));
                    print(json, e, explainText(e));
                    return 0;
                } catch (Exception e) {
                    System.err.println("line explain: " + e.getMessage() + " (run line check for how to fix it)");
                    return 1;
                }
            }
        }
    }

    private static int usage() {
        System.err.println("usage: line [run|check|explain] <config> | line init --from <source>");
        return 2;
    }

    private static void print(boolean json, Object v, String text) {
        System.out.print(json ? Json.write(v) + "\n" : text);
        System.out.flush();
    }
}
