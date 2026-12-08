package org.apicommons.line;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

/** Reading a line's configuration, and refusing anything it cannot honor. */
public final class Config {
    public static final String SPEC_VERSION = "0.1";
    private static final Set<String> KEYS = Set.of("line", "name", "mode", "listen", "upstream", "health", "boundary", "hub", "modules");

    private Config() {}

    /** Parse YAML or JSON (JSON is YAML). */
    public static Object parse(String text) {
        return new Yaml(new SafeConstructor(new LoaderOptions())).load(text);
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> load(Path path) throws IOException, ConfigError {
        Object doc = parse(Files.readString(path));
        if (!(doc instanceof Map)) throw new ConfigError("config: must be a mapping");
        Map<String, Object> c = (Map<String, Object>) doc;
        validate(c);
        return c;
    }

    @SuppressWarnings("unchecked")
    public static void validate(Map<String, Object> c) throws ConfigError {
        List<String> errs = new ArrayList<>();
        for (String k : c.keySet()) if (!KEYS.contains(k)) errs.add(k + ": unknown key");
        if (!SPEC_VERSION.equals(String.valueOf(c.get("line"))) || !(c.get("line") instanceof String))
            errs.add("line: " + c.get("line") + " is not a supported version (this install speaks " + SPEC_VERSION + ")");
        if (c.containsKey("health") && !(c.get("health") instanceof String h && h.startsWith("/")))
            errs.add("health: " + c.get("health") + " must be a path starting with /");
        Object mode = c.get("mode");
        Object modulesBlock = c.get("modules");
        if ("reverse".equals(mode)) {
            if (!c.containsKey("upstream")) errs.add("upstream: required in reverse mode");
            else if (!isHttpUrl(c.get("upstream"))) errs.add("upstream: " + c.get("upstream") + " is not an http(s) URL");
        } else if ("forward".equals(mode)) {
            if (c.containsKey("upstream")) errs.add("upstream: not allowed in forward mode");
            if (modulesBlock instanceof Map<?, ?> m && m.containsKey("routes")) errs.add("modules.routes: reverse mode only");
        } else {
            errs.add("mode: " + mode + " must be reverse or forward");
        }
        if (!(c.get("listen") instanceof String l) || !l.matches("([^:]*):([0-9]{1,5})"))
            errs.add("listen: " + c.get("listen") + " must be host:port");
        if (c.containsKey("hub")) {
            List<String> hubErrs = new ArrayList<>();
            Hub.validate(c.get("hub"), hubErrs);
            if (hubErrs.isEmpty()) Hub.expand(c);
            errs.addAll(hubErrs);
            modulesBlock = c.get("modules");
        }
        if (c.containsKey("boundary")) {
            if (!(c.get("boundary") instanceof Map<?, ?> b) || !(b.get("url") instanceof String)) errs.add("boundary: {url, key} with url required");
            else for (Object k : b.keySet()) if (!"url".equals(k) && !"key".equals(k)) errs.add("boundary." + k + ": unknown key");
        }
        if (modulesBlock != null && !(modulesBlock instanceof Map)) {
            errs.add("modules: must be a mapping");
        } else if (modulesBlock != null) {
            Set<String> missing = new TreeSet<>();
            for (String name : ((Map<String, Object>) modulesBlock).keySet()) if (!Modules.provides(name)) missing.add(name);
            if (!missing.isEmpty()) errs.add("modules: not provided by this install: " + String.join(", ", missing));
        }
        if (!errs.isEmpty()) throw new ConfigError(String.join("; ", errs));
    }

    static boolean isHttpUrl(Object o) {
        try {
            URI u = URI.create(String.valueOf(o));
            return ("http".equals(u.getScheme()) || "https".equals(u.getScheme())) && u.getHost() != null;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
