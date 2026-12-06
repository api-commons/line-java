package org.apicommons.line.modules;

import java.util.Map;
import java.util.Set;

import org.apicommons.line.Modules;

/** timeouts: bounds on how long the line waits. */
public final class Timeouts implements Modules.Factory {
    @Override
    public Modules.Middleware build(Map<String, Object> block, Modules.Setup setup) throws Exception {
        Modules.strict(block, Set.of("connect", "upstream", "idle"), "modules.timeouts");
        setup.options().connectTimeoutMs = Modules.duration(block.get("connect"), "modules.timeouts.connect");
        setup.options().upstreamTimeoutMs = Modules.duration(block.get("upstream"), "modules.timeouts.upstream");
        setup.options().idleTimeoutMs = Modules.duration(block.get("idle"), "modules.timeouts.idle");
        return null;
    }
}
