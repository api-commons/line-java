package org.apicommons.line.modules;

import org.apicommons.line.Boundary;

/** The limits a consumer's plan sets (MODULES.md#auth, plan limits), each counted per consumer; id changes with the settings. */
public record PlanLimits(String plan, Boundary.Limit rate, Boundary.Budget budget, String id) {}
