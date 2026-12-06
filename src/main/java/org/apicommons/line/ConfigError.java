package org.apicommons.line;

/** A configuration this line cannot honor exactly. The line refuses to start. */
public class ConfigError extends Exception {
    public ConfigError(String message) { super(message); }
}
