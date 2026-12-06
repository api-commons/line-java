package org.apicommons.line.modules;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.apicommons.line.Boundary;
import org.junit.jupiter.api.Test;

class RateLimitSweepTest {
    // A line that sees many clients keeps only the windows still open.
    @Test
    void sweepDropsWindowsThatAreOver() {
        RateLimit.Counter c = new RateLimit.Counter(new Boundary.Limit("default", 10, 60_000, "ip"));
        long t0 = System.currentTimeMillis();
        for (int i = 0; i < 1000; i++) c.hit("ip:10.0." + i / 250 + "." + i % 250, t0);
        assertEquals(1000, c.windows.size());
        assertEquals(1, c.hit("ip:192.0.2.1", t0 + 30_000)[0]);
        assertEquals(1001, c.windows.size(), "mid-window");
        c.hit("ip:192.0.2.1", t0 + 61_000);
        assertEquals(1, c.windows.size(), "after the window");
    }
}
