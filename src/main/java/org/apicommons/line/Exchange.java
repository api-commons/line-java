package org.apicommons.line;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** One request crossing the line, as modules see it. */
public final class Exchange {
    public final String method;
    public final String target;
    public final List<Http.Header> headers;
    public final String clientIp;
    /** Shared between modules, e.g. "consumer" set by auth. */
    public final Map<String, Object> state = new HashMap<>();
    /** Added by modules; sent with whatever response follows. */
    public final List<Http.Header> responseHeaders = new ArrayList<>();
    public final List<Runnable> onFinish = new ArrayList<>();
    public int status;

    /** Sees the response as it is sent: status and headers, then the body's payload bytes. */
    public interface Tap {
        void start(int status, List<Http.Header> headers);
        void data(byte[] b, int off, int n);
        /** Called once the whole body has been seen, before its last bytes are flushed to the client. */
        default void end() {}
    }

    /** Set by a module that watches responses (meter). */
    public Tap tap;

    final Socket socket;
    final InputStream in;
    final OutputStream out;
    private byte[] body;

    Exchange(String method, String target, List<Http.Header> headers, Socket socket, InputStream in, OutputStream out) {
        this.method = method;
        this.target = target;
        this.headers = headers;
        this.socket = socket;
        this.in = in;
        this.out = out;
        String ip = socket.getInetAddress().getHostAddress();
        this.clientIp = ip.startsWith("::ffff:") ? ip.substring(7) : ip;
    }

    public String path() {
        try {
            String p = URI.create(target).getRawPath();
            return p == null || p.isEmpty() ? "/" : p;
        } catch (IllegalArgumentException e) {
            int q = target.indexOf('?');
            return q < 0 ? target : target.substring(0, q);
        }
    }

    public String query() {
        int q = target.indexOf('?');
        return q < 0 ? "" : target.substring(q + 1);
    }

    public String header(String name) { return Http.get(headers, name); }

    public void setHeader(String name, String value) {
        headers.removeIf(h -> h.name().equalsIgnoreCase(name));
        headers.add(new Http.Header(name, value));
    }

    public void addResponseHeader(String name, String value) {
        if (!name.equalsIgnoreCase("vary")) responseHeaders.removeIf(h -> h.name().equalsIgnoreCase(name));
        responseHeaders.add(new Http.Header(name, value));
    }

    /** Bytes in the request body (reading it if no one has yet). */
    public int requestBytes() throws IOException { return body().length; }

    /** The request body (reading it if no one has yet); it reaches the upstream unchanged. */
    public byte[] requestBody() throws IOException { return body(); }

    byte[] body() throws IOException {
        if (body == null) body = Http.readBody(in, headers);
        return body;
    }

    public void respond(int status, List<Http.Header> extra, byte[] payload) throws IOException {
        this.status = status;
        body(); // drain the request so the connection stays usable
        StringBuilder sb = new StringBuilder("HTTP/1.1 ").append(status).append(' ').append(Http.reason(status)).append("\r\n");
        boolean hasLength = false;
        List<Http.Header> all = new ArrayList<>(extra);
        all.addAll(responseHeaders);
        for (Http.Header h : all) {
            sb.append(h.name()).append(": ").append(h.value()).append("\r\n");
            hasLength |= h.name().equalsIgnoreCase("content-length");
        }
        if (!hasLength) sb.append("Content-Length: ").append(payload.length).append("\r\n");
        sb.append("\r\n");
        out.write(sb.toString().getBytes(StandardCharsets.ISO_8859_1));
        if (tap != null) tap.start(status, all);
        if (!method.equals("HEAD")) {
            if (tap != null) tap.data(payload, 0, payload.length);
        }
        if (tap != null) tap.end();
        if (!method.equals("HEAD")) out.write(payload);
        out.flush();
    }

    /** An RFC 9457 Problem Details response. */
    public void problem(int status, String title, String detail) throws IOException {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("type", "about:blank");
        p.put("title", title);
        p.put("status", status);
        p.put("detail", detail);
        respond(status, List.of(new Http.Header("Content-Type", "application/problem+json")), Json.write(p).getBytes(StandardCharsets.UTF_8));
    }
}
