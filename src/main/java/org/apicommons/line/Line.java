package org.apicommons.line;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** A running line: the core proxy plus the modules its configuration declares. */
public final class Line {
    private final Map<String, Object> config;
    private final boolean reverse;

    /** Everything a refresh can replace: the proxy options and the module chain. */
    record State(Modules.Options options, List<Modules.Middleware> chain, Map<String, Modules.Endpoint> endpoints) {}

    private final AtomicReference<State> state = new AtomicReference<>();
    private static final ThreadLocal<State> CURRENT = new ThreadLocal<>();

    public Line(Map<String, Object> config) throws Exception {
        this.config = config;
        this.reverse = "reverse".equals(config.get("mode"));
        if (config.get("boundary") == null) state.set(build(config, Boundary.modulesOf(config), null));
        else Boundary.start(this, config);
    }

    void swap(State s) {
        State old = state.getAndSet(s);
        if (old != null && old != s) old.options().stop();
    }

    /** Whether a module the line did not declare runs anyway: rateLimit, when a boundary sets limits or API keys may carry plan limits. */
    private static boolean implied(String name, Map<String, Object> modules, Boundary.Floor floor) {
        if (!name.equals("rateLimit")) return false;
        if (floor != null && !floor.limits().isEmpty()) return true;
        return modules.get("auth") instanceof Map<?, ?> a && a.get("apiKey") != null;
    }

    @SuppressWarnings("unchecked")
    static State build(Map<String, Object> config, Map<String, Object> modules, Boundary.Floor floor) throws Exception {
        Modules.Options options = new Modules.Options();
        List<Modules.Middleware> chain = new ArrayList<>();
        Modules.Setup setup = new Modules.Setup(config, options, floor);
        if (floor != null && floor.shared() != null) for (Shared sh : floor.shared()) options.onStop.add(sh.start());
        for (String name : Modules.ORDER) {
            if (modules.containsKey(name) || implied(name, modules, floor)) setup.inForce().add(name);
        }
        for (String name : Modules.ORDER) {
            if (!modules.containsKey(name) && !implied(name, modules, floor)) continue;
            Object block = modules.containsKey(name) ? modules.get(name) : null;
            if (block != null && !(block instanceof Map)) throw new ConfigError("modules." + name + ": must be a mapping");
            Modules.Middleware mw;
            try {
                mw = Modules.factory(name).build((Map<String, Object>) block, setup);
            } catch (Exception e) {
                options.stop();
                throw e;
            }
            if (mw != null) chain.add(mw);
        }
        return new State(options, chain, setup.endpoints());
    }

    private static Modules.Options options() { return CURRENT.get().options(); }

    public void serve() throws IOException {
        String listen = (String) config.get("listen");
        int colon = listen.lastIndexOf(':');
        String host = listen.substring(0, colon);
        ServerSocket server = new ServerSocket();
        server.bind(host.isEmpty() ? new InetSocketAddress(Integer.parseInt(listen.substring(colon + 1)))
                : new InetSocketAddress(host, Integer.parseInt(listen.substring(colon + 1))));
        try (ExecutorService threads = Executors.newVirtualThreadPerTaskExecutor()) {
            while (true) {
                Socket client = server.accept();
                threads.submit(() -> connection(client));
            }
        }
    }

    private void connection(Socket client) {
        try (client) {
            if (state.get().options().idleTimeoutMs > 0) client.setSoTimeout((int) options().idleTimeoutMs);
            InputStream in = new BufferedInputStream(client.getInputStream());
            OutputStream out = new BufferedOutputStream(client.getOutputStream());
            while (true) {
                String requestLine = Http.readLine(in);
                if (requestLine == null) return;
                if (requestLine.isEmpty()) continue;
                CURRENT.set(state.get());
                String[] parts = requestLine.split(" ");
                if (parts.length != 3) return;
                List<Http.Header> headers = Http.readHeaders(in);
                if (parts[0].equals("CONNECT")) {
                    tunnel(parts[1], in, out, client);
                    return;
                }
                Exchange ex = new Exchange(parts[0], parts[1], headers, client, in, out);
                if (config.get("health") instanceof String health && (parts[0].equals("GET") || parts[0].equals("HEAD"))
                        && parts[1].startsWith("/") && ex.path().equals(health)) {
                    ex.respond(200, List.of(new Http.Header("Content-Type", "application/json")), "{\"status\":\"ok\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    String conn = Http.get(headers, "connection");
                    if (parts[2].equals("HTTP/1.0") || (conn != null && conn.equalsIgnoreCase("close"))) return;
                    continue;
                }
                Modules.Endpoint endpoint = parts[0].equals("GET") && parts[1].startsWith("/") && loopback(ex.clientIp)
                        ? CURRENT.get().endpoints().get(ex.path()) : null;
                try {
                    if (endpoint != null) endpoint.handle(ex);
                    else handle(ex, 0);
                } catch (Exception e) {
                    if (ex.status == 0) ex.problem(500, "Internal Server Error", String.valueOf(e.getMessage()));
                    else return;
                } finally {
                    for (Runnable r : ex.onFinish) r.run();
                }
                out.flush();
                String conn = Http.get(headers, "connection");
                if (parts[2].equals("HTTP/1.0") || (conn != null && conn.equalsIgnoreCase("close"))) return;
            }
        } catch (IOException e) {
            // the client went away
        }
    }

    private static boolean loopback(String ip) { return ip.startsWith("127.") || ip.equals("0:0:0:0:0:0:0:1") || ip.equals("::1"); }

    private void handle(Exchange ex, int i) throws Exception {
        List<Modules.Middleware> chain = CURRENT.get().chain();
        if (i == chain.size()) {
            core(ex);
            return;
        }
        chain.get(i).handle(ex, () -> handle(ex, i + 1));
    }

    private void core(Exchange ex) throws IOException {
        if (reverse) {
            String path = ex.path();
            String[] routed = options().target != null ? options().target.apply(path) : null;
            URI base = URI.create(routed != null ? routed[0] : (String) config.get("upstream"));
            String basePath = base.getRawPath() == null ? "" : base.getRawPath().replaceAll("/$", "");
            String full = basePath + (routed != null ? routed[1] : path) + (ex.query().isEmpty() ? "" : "?" + ex.query());
            send(ex, base, full.isEmpty() ? "/" : full);
            return;
        }
        URI u;
        try {
            u = URI.create(ex.target);
        } catch (IllegalArgumentException e) {
            u = null;
        }
        if (u == null || !("http".equals(u.getScheme()) || "https".equals(u.getScheme()))) {
            ex.problem(400, "Bad Request", "forward mode needs an absolute-form request or CONNECT");
            return;
        }
        String path = (u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath()) + (u.getRawQuery() == null ? "" : "?" + u.getRawQuery());
        send(ex, u, path);
    }

    /** Append an RFC 7239 Forwarded element: the only header the baseline adds. */
    private static String forwarded(Exchange ex) {
        String ip = ex.clientIp.contains(":") ? "[" + ex.clientIp + "]" : ex.clientIp;
        String host = ex.header("host");
        String el = "for=\"" + ip + "\";proto=http;host=\"" + (host == null ? "" : host) + "\"";
        String prior = ex.header("forwarded");
        return prior == null ? el : prior + ", " + el;
    }

    private void send(Exchange ex, URI origin, String path) throws IOException {
        boolean tls = "https".equals(origin.getScheme());
        int port = origin.getPort() > 0 ? origin.getPort() : (tls ? 443 : 80);
        String host = origin.getHost();
        byte[] body = ex.body();
        Socket up = new Socket();
        try {
            try {
                up.connect(new InetSocketAddress(host, port), (int) (options().connectTimeoutMs > 0 ? options().connectTimeoutMs : 30_000));
            } catch (SocketTimeoutException e) {
                ex.problem(504, "Gateway Timeout", "no connection within " + options().connectTimeoutMs + " ms");
                return;
            }
            Socket s = up;
            if (tls) {
                SSLSocket ssl = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(up, host, port, true);
                ssl.startHandshake();
                s = ssl;
            }
            StringBuilder req = new StringBuilder(ex.method).append(' ').append(path).append(" HTTP/1.1\r\n");
            req.append("Host: ").append(port == 80 || port == 443 ? host : host + ":" + port).append("\r\n");
            for (Http.Header h : Http.endToEnd(ex.headers)) {
                String n = h.name().toLowerCase();
                if (n.equals("host") || n.equals("forwarded") || n.equals("content-length")) continue;
                req.append(h.name()).append(": ").append(h.value()).append("\r\n");
            }
            req.append("Forwarded: ").append(forwarded(ex)).append("\r\n");
            if (body.length > 0 || List.of("POST", "PUT", "PATCH").contains(ex.method)) req.append("Content-Length: ").append(body.length).append("\r\n");
            req.append("Connection: close\r\n\r\n");
            OutputStream upOut = new BufferedOutputStream(s.getOutputStream());
            upOut.write(req.toString().getBytes(StandardCharsets.ISO_8859_1));
            upOut.write(body);
            upOut.flush();
            InputStream upIn = new BufferedInputStream(s.getInputStream());
            s.setSoTimeout((int) options().upstreamTimeoutMs);
            String statusLine;
            List<Http.Header> respHeaders;
            try {
                statusLine = Http.readLine(upIn);
                if (statusLine == null) throw new IOException("the upstream closed the connection");
                respHeaders = Http.readHeaders(upIn);
            } catch (SocketTimeoutException e) {
                ex.problem(504, "Gateway Timeout", "no response within " + options().upstreamTimeoutMs + " ms");
                return;
            }
            s.setSoTimeout(0);
            relay(ex, statusLine, respHeaders, upIn);
        } catch (IOException e) {
            if (ex.status == 0) ex.problem(502, "Bad Gateway", String.valueOf(e.getMessage()));
        } finally {
            up.close();
        }
    }

    private void relay(Exchange ex, String statusLine, List<Http.Header> respHeaders, InputStream upIn) throws IOException {
        String[] sp = statusLine.split(" ", 3);
        int status = Integer.parseInt(sp[1]);
        ex.status = status;
        boolean noBody = ex.method.equals("HEAD") || status == 204 || status == 304 || (status >= 100 && status < 200);
        boolean upChunked = Http.chunked(respHeaders);
        String length = Http.get(respHeaders, "content-length");
        boolean chunkOut = !noBody && (upChunked || length == null);
        StringBuilder sb = new StringBuilder("HTTP/1.1 ").append(status).append(' ').append(sp.length > 2 ? sp[2] : Http.reason(status)).append("\r\n");
        List<Http.Header> all = new ArrayList<>(Http.endToEnd(respHeaders));
        all.addAll(ex.responseHeaders);
        for (Http.Header h : all) sb.append(h.name()).append(": ").append(h.value()).append("\r\n");
        if (chunkOut) sb.append("Transfer-Encoding: chunked\r\n");
        sb.append("\r\n");
        OutputStream out = ex.out;
        out.write(sb.toString().getBytes(StandardCharsets.ISO_8859_1));
        Exchange.Tap tap = ex.tap;
        if (tap != null) tap.start(status, all);
        if (noBody && tap != null) tap.end();
        if (!noBody) {
            if (upChunked) {
                Http.copyChunked(upIn, out, true, tap);
                if (tap != null) tap.end();
            }
            else if (length != null) {
                long left = Long.parseLong(length.trim());
                byte[] buf = new byte[65536];
                while (left > 0) {
                    int n = upIn.read(buf, 0, (int) Math.min(buf.length, left));
                    if (n < 0) throw new IOException("the upstream body ended early");
                    if (tap != null) {
                        tap.data(buf, 0, n);
                        if (left - n == 0) tap.end();
                    }
                    out.write(buf, 0, n);
                    left -= n;
                }
            }
            else {
                byte[] buf = new byte[65536];
                int n;
                while ((n = upIn.read(buf)) > 0) {
                    Http.writeChunk(out, buf, n);
                    out.flush();
                    if (tap != null) tap.data(buf, 0, n);
                }
                if (tap != null) tap.end();
                out.write("0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            }
        }
        out.flush();
    }

    private void tunnel(String authority, InputStream in, OutputStream out, Socket client) throws IOException {
        if (reverse) {
            out.write("HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            return;
        }
        int colon = authority.lastIndexOf(':');
        Socket up = new Socket();
        try {
            up.connect(new InetSocketAddress(authority.substring(0, colon).replaceAll("[\\[\\]]", ""), Integer.parseInt(authority.substring(colon + 1))),
                    (int) (options().connectTimeoutMs > 0 ? options().connectTimeoutMs : 30_000));
        } catch (IOException | RuntimeException e) {
            out.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            up.close();
            return;
        }
        out.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
        client.setSoTimeout(0);
        try (up) {
            Thread toUpstream = Thread.ofVirtual().start(() -> {
                try { in.transferTo(up.getOutputStream()); up.shutdownOutput(); } catch (IOException ignored) { }
            });
            up.getInputStream().transferTo(client.getOutputStream());
            toUpstream.join(1000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
