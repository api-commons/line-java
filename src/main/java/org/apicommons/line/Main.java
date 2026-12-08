package org.apicommons.line;

import java.nio.file.Path;
import java.util.Map;

/**
 * The line command:
 *   line <config>                  run a line (also: line run <config>)
 *   line init --from <source>      write a commented configuration
 *   line check <config> [--json]   would it start? if not, why, and how to fix it
 *   line explain <config> [--json]
 *   line mcp                       the same, as an MCP server over stdio
 */
public final class Main {
    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0].equals("mcp")) {
            Mcp.serve();
            return;
        }
        if (args.length > 0 && java.util.Set.of("init", "check", "explain").contains(args[0])) {
            int code = Cli.run(args[0], java.util.List.of(args).subList(1, args.length));
            System.exit(code);
        }
        if (args.length > 0 && args[0].equals("run")) args = java.util.Arrays.copyOfRange(args, 1, args.length);
        String path = null;
        for (int i = 0; i < args.length; i++) {
            if (args[i].equals("--version")) {
                System.out.println("line-java, Line specification " + Config.SPEC_VERSION);
                return;
            }
            if (args[i].equals("--config") && i + 1 < args.length) path = args[++i];
            else if (path == null) path = args[i];
        }
        if (path == null) {
            System.err.println("usage: line <config.yaml>");
            System.exit(2);
        }
        Line line;
        Map<String, Object> config;
        try {
            config = Config.load(Path.of(path));
            Hub.start(config);
            line = new Line(config);
        } catch (Exception e) {
            System.err.println("line: refusing to start: " + e.getMessage());
            System.exit(1);
            return;
        }
        System.err.println("line: " + config.get("mode") + " mode on " + config.get("listen"));
        try {
            line.serve();
        } catch (Exception e) {
            System.err.println("line: " + e.getMessage());
            System.exit(1);
        }
    }
}
