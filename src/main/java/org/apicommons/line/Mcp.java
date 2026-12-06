package org.apicommons.line;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** line mcp: init, check, explain, module and usage as MCP tools over stdio (newline-delimited JSON-RPC 2.0). */
public final class Mcp {
    private Mcp() {}

    static final Map<String, String> EXAMPLES = Map.of(
            "timeouts", "timeouts:\n  connect: 2s     # to reach the upstream\n  upstream: 30s   # for its answer (504 after)\n",
            "cors", "cors:\n  origins: [https://app.example.com]\n  credentials: false\n",
            "auth", "auth:\n  apiKey:\n    in: header\n    name: x-api-key\n    keys: file:./keys.json   # {\"keys\": [{\"consumer\": \"acme\", \"key\": \"...\"}]}\n",
            "rateLimit", "rateLimit:\n  limit: 100\n  window: 60s\n  key: consumer   # ip, consumer or global\n",
            "routes", "routes:\n  openapi: file:./openapi.yaml   # only its operations pass\n",
            "meter", "meter:\n  expose: /_line/usage\n  prices:                # first match wins; errors are never priced\n    - operation: createOrder\n      call: 0.01\n  plans:                 # or price AI calls from published plans, by model\n    url: https://raw.githubusercontent.com/api-evangelist/openai/main/plans/openai-plans-pricing.yml\n  budget: { limit: 50, window: 24h }   # 429 once spent\n",
            "telemetry", "telemetry:\n  otlp: http://127.0.0.1:4318   # an OpenTelemetry collector\n");

    static final class ToolError extends Exception {
        ToolError(String m) { super(m); }
    }

    private static Map<String, Object> m(Object... kv) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) out.put((String) kv[i], kv[i + 1]);
        return out;
    }

    private static Map<String, Object> props(List<String> required, Map<String, Object> properties) {
        Map<String, Object> s = m("type", "object", "properties", properties);
        if (!required.isEmpty()) s.put("required", required);
        return s;
    }

    private static final Map<String, Object> STR = m("type", "string");

    static final List<Object> TOOLS = List.of(
            m("name", "line_init", "description", "Write a commented Line configuration that starts as it is, from an OpenAPI, an APIs.json or the URL of an API (or for outbound calls, mode forward). Never overwrites without force.",
                    "inputSchema", props(List.of("out"), m("from", STR, "out", STR, "mode", m("enum", List.of("reverse", "forward")), "upstream", STR, "direction", m("enum", List.of("produced", "consumed"), "description", "consumed: a reverse line in front of a provider your application calls"), "force", m("type", "boolean")))),
            m("name", "line_check", "description", "Would this line start? If not, every reason, with the setting it concerns and a fix to apply.",
                    "inputSchema", props(List.of("config"), m("config", STR))),
            m("name", "line_explain", "description", "What this line does, module by module, in plain language.",
                    "inputSchema", props(List.of("config"), m("config", STR))),
            m("name", "line_module", "description", "What a module does, a YAML block that turns it on, and where it is specified. Omit module for all of them.",
                    "inputSchema", props(List.of(), m("module", STR))),
            m("name", "line_usage", "description", "The economics a running line's meter reports: calls, errors, bytes, AI tokens and cost, by operation and consumer.",
                    "inputSchema", props(List.of(), m("url", STR))));

    private static String str(Map<?, ?> a, String k) {
        Object v = a.get(k);
        return v instanceof String s ? s : "";
    }

    static Object callTool(String name, Map<?, ?> a) throws ToolError {
        switch (name == null ? "" : name) {
            case "line_init" -> {
                try {
                    String mode = str(a, "mode");
                    String out = str(a, "out");
                    return Cli.init(str(a, "from"), out.isEmpty() ? "line.yaml" : out, mode.isEmpty() ? "reverse" : mode,
                            str(a, "upstream"), Boolean.TRUE.equals(a.get("force")), str(a, "direction")).json();
                } catch (Exception e) {
                    throw new ToolError(String.valueOf(e.getMessage()));
                }
            }
            case "line_check" -> {
                if (str(a, "config").isEmpty()) throw new ToolError("config is required: the path of a line configuration");
                List<Cli.Issue> issues = Cli.check(Path.of(str(a, "config")));
                List<Object> errs = new ArrayList<>();
                for (Cli.Issue i : issues) errs.add(i.json());
                return m("valid", issues.isEmpty(), "errors", errs);
            }
            case "line_explain" -> {
                try {
                    return Cli.explain(Config.load(Path.of(str(a, "config"))));
                } catch (Exception e) {
                    throw new ToolError(e.getMessage() + " (line_check says how to fix it)");
                }
            }
            case "line_module" -> {
                String want = str(a, "module");
                List<Object> list = new ArrayList<>();
                for (String n : Modules.ORDER) {
                    if (!Modules.provided().contains(n) || (!want.isEmpty() && !want.equalsIgnoreCase(n))) continue;
                    list.add(m("module", n, "does", Cli.DOES.get(n), "example", EXAMPLES.get(n),
                            "docs", "https://github.com/api-commons/line-spec/blob/main/MODULES.md#" + n.toLowerCase()));
                }
                if (list.isEmpty()) throw new ToolError(Json.write(want) + " is not a module this build provides: " + String.join(", ", Modules.ORDER));
                return m("modules", list);
            }
            case "line_usage" -> {
                String u = str(a, "url");
                if (u.isEmpty()) u = "http://127.0.0.1:8080/_line/usage";
                HttpResponse<String> res;
                try {
                    HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
                    res = client.send(HttpRequest.newBuilder(URI.create(u)).timeout(Duration.ofSeconds(5)).GET().build(), HttpResponse.BodyHandlers.ofString());
                } catch (Exception e) {
                    throw new ToolError("no line answered at " + u + ": start it with `line <config>`, and give its meter an expose path (" + e + ")");
                }
                Object v = null;
                try { v = Config.parse(res.body()); } catch (Exception ignored) {}
                if (res.statusCode() != 200 || !(v instanceof Map)) {
                    throw new ToolError(u + " did not answer with usage (HTTP " + res.statusCode() + "): is meter.expose set to this path?");
                }
                return v;
            }
            default -> throw new ToolError("unknown tool " + Json.write(String.valueOf(name)));
        }
    }

    /** Answer MCP requests on stdin until it closes. */
    public static void serve() throws Exception {
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line;
        while ((line = in.readLine()) != null) {
            if (line.isBlank()) continue;
            Map<?, ?> msg;
            try {
                msg = (Map<?, ?>) Config.parse(line);
            } catch (Exception e) {
                out.println(Json.write(m("jsonrpc", "2.0", "id", null, "error", m("code", -32700, "message", "parse error"))));
                continue;
            }
            Object id = msg.get("id");
            if (id == null) continue; // a notification
            String method = String.valueOf(msg.get("method"));
            Map<String, Object> reply = m("jsonrpc", "2.0", "id", id);
            switch (method) {
                case "initialize" -> reply.put("result", m(
                        "protocolVersion", "2025-06-18", "capabilities", m("tools", m()),
                        "serverInfo", m("name", "line", "version", Config.SPEC_VERSION),
                        "instructions", "Line is a gateway made of only the modules you declare. Start with line_init, make line_check pass (line_module explains each module), run `line <config>`, then read the economics with line_usage."));
                case "ping" -> reply.put("result", m());
                case "tools/list" -> reply.put("result", m("tools", TOOLS));
                case "tools/call" -> {
                    Map<?, ?> p = msg.get("params") instanceof Map<?, ?> pm ? pm : Map.of();
                    Map<?, ?> args = p.get("arguments") instanceof Map<?, ?> am ? am : Map.of();
                    try {
                        Object result = callTool((String) p.get("name"), args);
                        reply.put("result", m("structuredContent", result, "content", List.of(m("type", "text", "text", Json.write(result)))));
                    } catch (ToolError e) {
                        reply.put("result", m("isError", true, "content", List.of(m("type", "text", "text", e.getMessage()))));
                    } catch (Exception e) { // a tool failing is the tool's error, never the protocol's
                        reply.put("result", m("isError", true, "content", List.of(m("type", "text", "text", e.toString()))));
                    }
                }
                default -> reply.put("error", m("code", -32601, "message", "method not found: " + method));
            }
            out.println(Json.write(reply));
        }
    }
}
