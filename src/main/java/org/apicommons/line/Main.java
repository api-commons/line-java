package org.apicommons.line;

import java.nio.file.Path;
import java.util.Map;

/** Run one line from a configuration file:  java -jar line.jar <config.yaml> */
public final class Main {
    public static void main(String[] args) {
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
