package org.apicommons.line;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Just enough HTTP/1.1 for a proxy: lines, headers, bodies, chunked framing. */
public final class Http {
    private Http() {}

    static final Set<String> HOP = Set.of("connection", "keep-alive", "proxy-connection", "proxy-authenticate",
            "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade");

    /** One header line, in order, with its original case. */
    public record Header(String name, String value) {}

    /** A line without its CRLF, or null at end of stream. */
    static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') break;
            buf.write(b);
            if (buf.size() > 65536) throw new IOException("line too long");
        }
        if (b == -1 && buf.size() == 0) return null;
        String s = buf.toString(StandardCharsets.ISO_8859_1);
        return s.endsWith("\r") ? s.substring(0, s.length() - 1) : s;
    }

    static List<Header> readHeaders(InputStream in) throws IOException {
        List<Header> headers = new ArrayList<>();
        String line;
        while ((line = readLine(in)) != null && !line.isEmpty()) {
            int i = line.indexOf(':');
            if (i > 0) headers.add(new Header(line.substring(0, i).trim(), line.substring(i + 1).trim()));
        }
        return headers;
    }

    static String get(List<Header> headers, String name) {
        for (Header h : headers) if (h.name().equalsIgnoreCase(name)) return h.value();
        return null;
    }

    /** Headers that are not hop-by-hop, including any the Connection header names (RFC 9110 7.6.1). */
    static List<Header> endToEnd(List<Header> headers) {
        Set<String> named = new HashSet<>();
        for (Header h : headers)
            if (h.name().equalsIgnoreCase("connection"))
                for (String s : h.value().split(",")) named.add(s.trim().toLowerCase(Locale.ROOT));
        List<Header> out = new ArrayList<>();
        for (Header h : headers) {
            String n = h.name().toLowerCase(Locale.ROOT);
            if (!HOP.contains(n) && !named.contains(n)) out.add(h);
        }
        return out;
    }

    static boolean chunked(List<Header> headers) {
        String te = get(headers, "transfer-encoding");
        return te != null && te.toLowerCase(Locale.ROOT).contains("chunked");
    }

    /** A request body framed by Content-Length or chunked encoding. */
    static byte[] readBody(InputStream in, List<Header> headers) throws IOException {
        if (chunked(headers)) {
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            copyChunked(in, body, false);
            return body.toByteArray();
        }
        String cl = get(headers, "content-length");
        if (cl == null) return new byte[0];
        return in.readNBytes(Integer.parseInt(cl.trim()));
    }

    /** Copy a chunked body's payload to out, re-chunking it when rechunk is true. */
    static void copyChunked(InputStream in, OutputStream out, boolean rechunk) throws IOException { copyChunked(in, out, rechunk, null); }

    static void copyChunked(InputStream in, OutputStream out, boolean rechunk, Exchange.Tap tap) throws IOException {
        while (true) {
            String sizeLine = readLine(in);
            if (sizeLine == null) throw new EOFException("truncated chunked body");
            int size = Integer.parseInt(sizeLine.split(";")[0].trim(), 16);
            if (size == 0) {
                String l;
                while ((l = readLine(in)) != null && !l.isEmpty()) { /* trailers */ }
                if (rechunk) out.write("0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                return;
            }
            byte[] chunk = in.readNBytes(size);
            if (rechunk) {
                writeChunk(out, chunk, chunk.length);
                out.flush();
            } else out.write(chunk);
            if (tap != null) tap.data(chunk, 0, chunk.length);
            readLine(in);
        }
    }

    static void writeChunk(OutputStream out, byte[] buf, int n) throws IOException {
        if (n == 0) return;
        out.write((Integer.toHexString(n) + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
        out.write(buf, 0, n);
        out.write("\r\n".getBytes(StandardCharsets.ISO_8859_1));
    }

    static String reason(int status) {
        return switch (status) {
            case 200 -> "OK"; case 204 -> "No Content"; case 400 -> "Bad Request"; case 401 -> "Unauthorized";
            case 403 -> "Forbidden"; case 404 -> "Not Found"; case 405 -> "Method Not Allowed";
            case 429 -> "Too Many Requests"; case 500 -> "Internal Server Error"; case 502 -> "Bad Gateway";
            case 504 -> "Gateway Timeout"; default -> "Status";
        };
    }
}
