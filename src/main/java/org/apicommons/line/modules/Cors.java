package org.apicommons.line.modules;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.apicommons.line.ConfigError;
import org.apicommons.line.Exchange;
import org.apicommons.line.Modules;

/** cors: cross-origin access, answered at the line. */
public final class Cors implements Modules.Factory {
    @Override
    @SuppressWarnings("unchecked")
    public Modules.Middleware build(Map<String, Object> block, Modules.Setup setup) throws Exception {
        Modules.strict(block, Set.of("origins", "methods", "headers", "credentials", "maxAge"), "modules.cors");
        if (!(block.get("origins") instanceof List<?> o) || o.isEmpty()) throw new ConfigError("modules.cors.origins: at least one is required");
        List<String> origins = (List<String>) block.get("origins");
        long maxAge = Modules.duration(block.get("maxAge"), "modules.cors.maxAge");
        List<String> methods = block.get("methods") instanceof List<?> m ? (List<String>) m : List.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE");
        List<String> headers = block.get("headers") instanceof List<?> h ? (List<String>) h : List.of();
        boolean credentials = Boolean.TRUE.equals(block.get("credentials"));
        boolean wildcard = origins.contains("*");
        return (ex, next) -> {
            String origin = ex.header("origin");
            if (origin == null) {
                next.run();
                return;
            }
            boolean allowed = wildcard || origins.contains(origin);
            if (ex.method.equals("OPTIONS") && ex.header("access-control-request-method") != null) {
                if (!allowed) {
                    ex.problem(403, "Forbidden", "origin " + origin + " is not allowed");
                    return;
                }
                allowOrigin(ex, origin, wildcard, credentials);
                ex.addResponseHeader("Access-Control-Allow-Methods", String.join(", ", methods));
                String allowHeaders = !headers.isEmpty() ? String.join(", ", headers) : ex.header("access-control-request-headers");
                if (allowHeaders != null) ex.addResponseHeader("Access-Control-Allow-Headers", allowHeaders);
                if (maxAge > 0) ex.addResponseHeader("Access-Control-Max-Age", String.valueOf(maxAge / 1000));
                ex.respond(204, List.of(), new byte[0]);
                return;
            }
            if (allowed) allowOrigin(ex, origin, wildcard, credentials);
            next.run();
        };
    }

    private static void allowOrigin(Exchange ex, String origin, boolean wildcard, boolean credentials) {
        ex.addResponseHeader("Access-Control-Allow-Origin", wildcard && !credentials ? "*" : origin);
        if (credentials) ex.addResponseHeader("Access-Control-Allow-Credentials", "true");
        ex.addResponseHeader("Vary", "Origin");
    }
}
