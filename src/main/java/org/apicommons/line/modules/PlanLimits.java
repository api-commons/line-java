package org.apicommons.line.modules;

import org.apicommons.line.Boundary;

/** The limits a consumer's plan sets (MODULES.md#auth, plan limits), rates named "plan" (or "plan-&lt;window&gt;" when several), each counted per consumer; id changes with the settings. */
public record PlanLimits(String plan, java.util.List<Boundary.Limit> rates, Boundary.Budget budget, String id) {}
