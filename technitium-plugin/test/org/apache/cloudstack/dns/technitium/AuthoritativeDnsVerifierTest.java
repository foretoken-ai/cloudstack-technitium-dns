/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Local UDP wire tests for {@link AuthoritativeDnsVerifier}. */
public final class AuthoritativeDnsVerifierTest {

    private static final String ZONE = "tenant.example.internal";
    private static final String MARKER = "owner=cloudstack;v=2;kid=AAAAAAAAAAAAAAAAAAAAAA;mac=marker-secret-value";
    private static final String FIRST = "ns1.example.internal";
    private static final String SECOND = "ns2.example.internal";

    private static int passed;
    private static int failed;

    public static void main(final String[] args) throws Exception {
        verifiesEveryAuthorityOverDirectUdp();
        retriesMalformedReplyThenSucceeds();
        boundsTimeoutAcrossAllAuthorities();
        boundsBlockingResolutionByDeadline();
        rejectsMarkerMismatchWithoutLeakingIt();
        rejectsMalformedReplyWithoutLeakingIt();
        result();
    }

    private static void verifiesEveryAuthorityOverDirectUdp() throws Exception {
        try (FakeDnsServer first = new FakeDnsServer(Reply.SUCCESS, MARKER);
                FakeDnsServer second = new FakeDnsServer(Reply.SUCCESS, MARKER)) {
            verifier(first, second).verify(ZONE, Arrays.asList(FIRST, SECOND), MARKER, 1);
            check("D-01", "first authority received direct SOA and TXT queries",
                    first.soaQueries() >= 1 && first.txtQueries() >= 1);
            check("D-01", "second authority received direct SOA and TXT queries",
                    second.soaQueries() >= 1 && second.txtQueries() >= 1);
            check("D-01", "queries use the requested names", ZONE.equals(first.lastSoaName())
                    && OwnershipMarker.recordName(ZONE).equals(first.lastTxtName()));
        }
    }

    private static void retriesMalformedReplyThenSucceeds() throws Exception {
        try (FakeDnsServer first = new FakeDnsServer(Reply.MALFORMED_ONCE, MARKER);
                FakeDnsServer second = new FakeDnsServer(Reply.SUCCESS, MARKER)) {
            verifier(first, second).verify(ZONE, Arrays.asList(FIRST, SECOND), MARKER, 2);
            check("D-02", "malformed TXT reply is retried", first.txtQueries() >= 2);
            check("D-02", "retry still queries the second authority", second.soaQueries() >= 1
                    && second.txtQueries() >= 1);
        }
    }

    private static void boundsTimeoutAcrossAllAuthorities() throws Exception {
        try (FakeDnsServer first = new FakeDnsServer(Reply.DROP, MARKER);
                FakeDnsServer second = new FakeDnsServer(Reply.DROP, MARKER)) {
            final long started = System.nanoTime();
            final AuthoritativeDnsVerifier.VerificationException failure = verificationFailure(
                    verifier(first, second), 1);
            final long elapsedMillis = (System.nanoTime() - started) / 1_000_000L;
            check("D-03", "timeout returns within the one-second deadline budget", elapsedMillis < 1800L);
            check("D-03", "timeout polls every configured authority", first.soaQueries() >= 1
                    && second.soaQueries() >= 1);
            check("D-03", "timeout error does not expose the expected marker",
                    !failure.getMessage().contains("marker-secret-value"));
        }
    }

    private static void boundsBlockingResolutionByDeadline() throws Exception {
        final BlockingResolver resolver = new BlockingResolver();
        final AuthoritativeDnsVerifier verifier = new AuthoritativeDnsVerifier(resolver,
                new UnexpectedTransport(), new WallClock());
        final long started = System.nanoTime();
        final AuthoritativeDnsVerifier.VerificationException failure = verificationFailure(verifier, 1);
        final long elapsedMillis = (System.nanoTime() - started) / 1_000_000L;
        check("D-06", "blocking authority resolution returns within the shared deadline budget",
                elapsedMillis < 1800L && failure != null);
        check("D-06", "blocking authority resolution is cancelled", resolver.wasInterrupted());
    }

    private static void rejectsMarkerMismatchWithoutLeakingIt() throws Exception {
        try (FakeDnsServer first = new FakeDnsServer(Reply.MISMATCH, MARKER);
                FakeDnsServer second = new FakeDnsServer(Reply.SUCCESS, MARKER)) {
            final AuthoritativeDnsVerifier.VerificationException failure = verificationFailure(
                    verifier(first, second), 1);
            check("D-04", "marker mismatch is refused", failure != null);
            check("D-04", "marker mismatch error is redacted",
                    !failure.getMessage().contains(MARKER) && !failure.getMessage().contains("marker-secret-value"));
        }
    }

    private static void rejectsMalformedReplyWithoutLeakingIt() throws Exception {
        try (FakeDnsServer first = new FakeDnsServer(Reply.MALFORMED, MARKER);
                FakeDnsServer second = new FakeDnsServer(Reply.SUCCESS, MARKER)) {
            final AuthoritativeDnsVerifier.VerificationException failure = verificationFailure(
                    verifier(first, second), 1);
            check("D-05", "malformed DNS reply is refused", failure != null);
            check("D-05", "malformed-reply error is redacted",
                    !failure.getMessage().contains(MARKER) && !failure.getMessage().contains("marker-secret-value"));
        }
    }

    private static AuthoritativeDnsVerifier verifier(final FakeDnsServer first, final FakeDnsServer second) {
        final Map<String, InetSocketAddress> endpoints = new HashMap<>();
        endpoints.put(FIRST, first.endpoint());
        endpoints.put(SECOND, second.endpoint());
        return new AuthoritativeDnsVerifier(new MapResolver(endpoints), new DirectUdpTransport(), new WallClock());
    }

    private static AuthoritativeDnsVerifier.VerificationException verificationFailure(
            final AuthoritativeDnsVerifier verifier, final int timeoutSeconds) throws Exception {
        try {
            verifier.verify(ZONE, Arrays.asList(FIRST, SECOND), MARKER, timeoutSeconds);
        } catch (final AuthoritativeDnsVerifier.VerificationException e) {
            return e;
        }
        throw new AssertionError("expected verification failure");
    }

    private static void check(final String id, final String description, final boolean condition) {
        if (condition) {
            passed++;
            System.out.println("  ok   " + id + "  " + description);
        } else {
            failed++;
            System.out.println("  FAIL " + id + "  " + description);
        }
    }

    private static void result() {
        System.out.println();
        System.out.println("passed: " + passed + "   failed: " + failed);
        if (failed > 0) {
            System.exit(1);
        }
    }

    private enum Reply {
        SUCCESS,
        DROP,
        MISMATCH,
        MALFORMED,
        MALFORMED_ONCE
    }

    private static final class BlockingResolver implements AuthoritativeDnsVerifier.AuthorityResolver {
        private volatile boolean interrupted;

        @Override
        public InetSocketAddress resolve(final String authority, final int timeoutMillis) throws IOException {
            try {
                Thread.sleep(5_000L);
            } catch (final InterruptedException e) {
                interrupted = true;
                Thread.currentThread().interrupt();
                throw new IOException("test resolver cancelled");
            }
            return new InetSocketAddress("127.0.0.1", 5300);
        }

        boolean wasInterrupted() {
            return interrupted;
        }
    }

    private static final class UnexpectedTransport implements AuthoritativeDnsVerifier.UdpTransport {
        @Override
        public byte[] exchange(final InetSocketAddress authority, final byte[] query, final int timeoutMillis)
                throws IOException {
            throw new IOException("blocking resolver must not reach UDP transport");
        }
    }

    private static final class MapResolver implements AuthoritativeDnsVerifier.AuthorityResolver {
        private final Map<String, InetSocketAddress> endpoints;

        MapResolver(final Map<String, InetSocketAddress> endpoints) {
            this.endpoints = endpoints;
        }

        @Override
        public InetSocketAddress resolve(final String authority, final int timeoutMillis) throws IOException {
            final InetSocketAddress endpoint = endpoints.get(authority);
            if (endpoint == null) {
                throw new IOException("unknown local authority");
            }
            return endpoint;
        }
    }

    private static final class DirectUdpTransport implements AuthoritativeDnsVerifier.UdpTransport {
        @Override
        public byte[] exchange(final InetSocketAddress authority, final byte[] query, final int timeoutMillis)
                throws IOException {
            try (DatagramSocket socket = new DatagramSocket()) {
                socket.connect(authority);
                socket.setSoTimeout(timeoutMillis);
                socket.send(new DatagramPacket(query, query.length));
                final byte[] buffer = new byte[4096];
                final DatagramPacket reply = new DatagramPacket(buffer, buffer.length);
                socket.receive(reply);
                return Arrays.copyOfRange(reply.getData(), reply.getOffset(), reply.getOffset() + reply.getLength());
            }
        }
    }

    private static final class WallClock implements AuthoritativeDnsVerifier.TimeSource {
        @Override
        public long currentTimeMillis() {
            return System.currentTimeMillis();
        }

        @Override
        public void sleep(final long millis) throws InterruptedException {
            Thread.sleep(millis);
        }
    }

    private static final class FakeDnsServer implements AutoCloseable {
        private final DatagramSocket socket;
        private final Reply reply;
        private final String marker;
        private final Thread worker;
        private volatile boolean running = true;
        private volatile int soaQueries;
        private volatile int txtQueries;
        private volatile String lastSoaName;
        private volatile String lastTxtName;

        FakeDnsServer(final Reply reply, final String marker) throws IOException {
            this.socket = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"));
            this.socket.setSoTimeout(100);
            this.reply = reply;
            this.marker = marker;
            this.worker = new Thread(this::serve, "authoritative-dns-verifier-test");
            this.worker.setDaemon(true);
            this.worker.start();
        }

        InetSocketAddress endpoint() {
            return new InetSocketAddress("127.0.0.1", socket.getLocalPort());
        }

        int soaQueries() {
            return soaQueries;
        }

        int txtQueries() {
            return txtQueries;
        }

        String lastSoaName() {
            return lastSoaName;
        }

        String lastTxtName() {
            return lastTxtName;
        }

        private void serve() {
            final byte[] buffer = new byte[4096];
            while (running) {
                final DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                try {
                    socket.receive(packet);
                    final byte[] request = Arrays.copyOfRange(packet.getData(), packet.getOffset(),
                            packet.getOffset() + packet.getLength());
                    final DnsRequest dnsRequest = DnsRequest.parse(request);
                    if (dnsRequest.type == 6) {
                        soaQueries++;
                        lastSoaName = dnsRequest.name;
                    } else if (dnsRequest.type == 16) {
                        txtQueries++;
                        lastTxtName = dnsRequest.name;
                    }
                    final byte[] response = response(dnsRequest);
                    if (response != null) {
                        socket.send(new DatagramPacket(response, response.length, packet.getSocketAddress()));
                    }
                } catch (final java.net.SocketTimeoutException e) {
                    // Poll running so close() does not leave a test thread behind.
                } catch (final SocketException e) {
                    if (running) {
                        throw new IllegalStateException("local UDP test server failed", e);
                    }
                } catch (final IOException | IllegalArgumentException e) {
                    if (running) {
                        throw new IllegalStateException("local UDP test server failed", e);
                    }
                }
            }
        }

        private byte[] response(final DnsRequest request) {
            if (reply == Reply.DROP) {
                return null;
            }
            if (request.type == 16 && reply == Reply.MALFORMED) {
                return new byte[] { (byte) (request.id >>> 8), (byte) request.id };
            }
            if (request.type == 16 && reply == Reply.MALFORMED_ONCE && txtQueries == 1) {
                return new byte[] { (byte) (request.id >>> 8), (byte) request.id };
            }
            if (request.type == 16 && reply == Reply.MISMATCH) {
                return dnsResponse(request, marker + "-different");
            }
            return dnsResponse(request, marker);
        }

        private static byte[] dnsResponse(final DnsRequest request, final String marker) {
            final ByteArrayOutputStream response = new ByteArrayOutputStream();
            writeShort(response, request.id);
            writeShort(response, 0x8400);
            writeShort(response, 1);
            writeShort(response, 1);
            writeShort(response, 0);
            writeShort(response, 0);
            response.write(request.question, 0, request.question.length);
            response.write(0xc0);
            response.write(0x0c);
            writeShort(response, request.type);
            writeShort(response, 1);
            writeInt(response, 60);
            if (request.type == 6) {
                writeShort(response, 24);
                response.write(0xc0);
                response.write(0x0c);
                response.write(0xc0);
                response.write(0x0c);
                for (int i = 0; i < 5; i++) {
                    writeInt(response, 0);
                }
            } else if (request.type == 16) {
                final byte[] value = marker.getBytes(StandardCharsets.US_ASCII);
                writeShort(response, value.length + 1);
                response.write(value.length);
                response.write(value, 0, value.length);
            } else {
                throw new IllegalArgumentException("unexpected DNS query type");
            }
            return response.toByteArray();
        }

        @Override
        public void close() {
            running = false;
            socket.close();
            boolean interrupted = false;
            while (worker.isAlive()) {
                try {
                    worker.join();
                } catch (final InterruptedException e) {
                    interrupted = true;
                }
            }
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static final class DnsRequest {
        private final int id;
        private final String name;
        private final int type;
        private final byte[] question;

        DnsRequest(final int id, final String name, final int type, final byte[] question) {
            this.id = id;
            this.name = name;
            this.type = type;
            this.question = question;
        }

        private static DnsRequest parse(final byte[] request) {
            if (request.length < 17) {
                throw new IllegalArgumentException("short query");
            }
            final int id = unsignedShort(request, 0);
            int offset = 12;
            final StringBuilder name = new StringBuilder();
            while (true) {
                if (offset >= request.length) {
                    throw new IllegalArgumentException("invalid query name");
                }
                final int length = request[offset++] & 0xff;
                if (length == 0) {
                    break;
                }
                if (length > 63 || offset + length > request.length) {
                    throw new IllegalArgumentException("invalid query label");
                }
                if (name.length() > 0) {
                    name.append('.');
                }
                name.append(new String(request, offset, length, StandardCharsets.US_ASCII));
                offset += length;
            }
            if (offset + 4 != request.length) {
                throw new IllegalArgumentException("invalid query tail");
            }
            final int type = unsignedShort(request, offset);
            return new DnsRequest(id, name.toString(), type, Arrays.copyOfRange(request, 12, request.length));
        }
    }

    private static int unsignedShort(final byte[] data, final int offset) {
        return ((data[offset] & 0xff) << 8) | (data[offset + 1] & 0xff);
    }

    private static void writeShort(final ByteArrayOutputStream output, final int value) {
        output.write((value >>> 8) & 0xff);
        output.write(value & 0xff);
    }

    private static void writeInt(final ByteArrayOutputStream output, final int value) {
        output.write((value >>> 24) & 0xff);
        output.write((value >>> 16) & 0xff);
        output.write((value >>> 8) & 0xff);
        output.write(value & 0xff);
    }
}
