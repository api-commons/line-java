# line-java

The Java implementation of **[Line](https://github.com/api-commons/line-spec)**, a composable edge: a proxy with one setting, `reverse` or `forward`, and nothing else until you declare a module.

```sh
mvn package
java -jar target/line-0.1.0.jar line.yaml
```

```yaml
line: "0.1"
mode: reverse
listen: ":8080"
upstream: https://api.example.com
```

Java 21. A small HTTP/1.1 server and client on plain sockets, one virtual thread per connection, so the line passes bytes through exactly and can open `CONNECT` tunnels. The JDK's own HTTP server and client cannot do either: they rewrite restricted headers and do not hand over the connection. The only dependency is SnakeYAML, which also reads JSON. JWT signatures are checked with the JDK's own `java.security`.

## Status

Passes the full Line 0.1 conformance suite: 10 core cases and 44 module cases (54 of 54). Modules: `timeouts`, `cors`, `auth` (API key, JWT with RS256/ES256 from the issuer's published keys), `rateLimit` (IETF RateLimit headers), `routes` (prefix rules, OpenAPI operation matching), `telemetry` (OpenTelemetry traces, logs and metrics over OTLP/HTTP JSON, W3C Trace Context). `routes.overlay` and `boundary` are not provided yet, so declaring them is a refusal to start, as the specification requires.

Each module is a class under `org.apicommons.line.modules`, loaded only when a configuration declares it. Others can be added with `Modules.register(name, className)`.

Request bodies are read in full before they are forwarded; response bodies stream.

```sh
mvn package
node ../line-spec/conformance/run.mjs --cmd "java -jar target/line-0.1.0.jar {config}"
```

## License

Apache-2.0. The specification is in [line-spec](https://github.com/api-commons/line-spec).
