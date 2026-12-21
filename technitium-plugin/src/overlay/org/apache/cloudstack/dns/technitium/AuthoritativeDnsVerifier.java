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
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Bounded direct-authority evidence for a catalog-provisioned zone.
 *
 * <p>This verifier queries every configured authority directly over UDP. It neither relies on
 * the management server's recursive resolver nor publishes its expected TXT value in an error.
 * Resolver, UDP transport, and time are small injected seams so the wire protocol can be tested
 * locally without a CloudStack classpath, a credential, or a live DNS server.
 */
public final class AuthoritativeDnsVerifier {

    private static final int DNS_PORT = 53;
    private static final int DNS_HEADER_BYTES = 12;
    private static final int DNS_CLASS_IN = 1;
    private static final int DNS_TYPE_SOA = 6;
    private static final int DNS_TYPE_TXT = 16;
    private static final int MAX_DNS_MESSAGE_BYTES = 4096;
    private static final int MAX_RECORDS = 64;
    private static final int MAX_QUERY_TIMEOUT_MILLIS = 1000;
    private static final long RETRY_INTERVAL_MILLIS = 250L;
    /*
     * Native DNS lookups do not expose a timeout. This bounded daemon pool lets the verifier
     * cancel a lookup that consumes its query budget without letting stuck resolver threads block
     * catalog completion or accumulate without limit.
     */
    private static final ExecutorService AUTHORITY_RESOLUTION_EXECUTOR = new ThreadPoolExecutor(
            0, TechnitiumProvisioningProfile.MAX_AUTHORITIES, 30L, TimeUnit.SECONDS,
            new ArrayBlockingQueue<Runnable>(TechnitiumProvisioningProfile.MAX_AUTHORITIES),
            new ResolutionThreadFactory(), new ThreadPoolExecutor.AbortPolicy());

    /** Resolves one configured authoritative FQDN to its direct UDP endpoint. */
    public interface AuthorityResolver {
        InetSocketAddress resolve(String authority, int timeoutMillis) throws IOException;
    }

    /** Sends one DNS datagram and returns exactly one received datagram. */
    public interface UdpTransport {
        byte[] exchange(InetSocketAddress authority, byte[] query, int timeoutMillis) throws IOException;
    }

    /** Injectable clock and sleeper used to enforce one deadline across all authorities. */
    public interface TimeSource {
        long currentTimeMillis();

        void sleep(long millis) throws InterruptedException;
    }

    /** A deliberately redacted verification failure. */
    public static final class VerificationException extends Exception {
        private static final long serialVersionUID = 1L;

        private VerificationException() {
            super("authoritative DNS verification did not converge before its deadline");
        }
    }

    private final AuthorityResolver resolver;
    private final UdpTransport transport;
    private final TimeSource time;

    /** Construct a production verifier using the JDK DNS resolver and direct UDP transport. */
    public AuthoritativeDnsVerifier() {
        this(new SystemAuthorityResolver(), new DatagramUdpTransport(), new SystemTimeSource());
    }

    /** Construct a verifier with local-test seams. */
    public AuthoritativeDnsVerifier(final AuthorityResolver resolver, final UdpTransport transport,
            final TimeSource time) {
        if (resolver == null || transport == null || time == null) {
            throw new IllegalArgumentException("authoritative DNS verifier dependencies are required");
        }
        this.resolver = resolver;
        this.transport = transport;
        this.time = time;
    }

    /**
     * Require each configured authority to answer an SOA for {@code zoneName} and the exact
     * ownership TXT at its reserved name before one shared deadline expires.
     *
     * @throws VerificationException when an authority lags, disagrees, or returns an unsafe reply
     */
    public void verify(final String zoneName, final List<String> authorities,
            final String expectedOwnershipMarker, final int timeoutSeconds) throws VerificationException {
        final String zone = ZoneOwnership.canonicalZone(zoneName);
        final byte[] expectedMarker = asciiMarker(expectedOwnershipMarker);
        if (timeoutSeconds < TechnitiumProvisioningProfile.MIN_REPLICATION_TIMEOUT_SECONDS
                || timeoutSeconds > TechnitiumProvisioningProfile.MAX_REPLICATION_TIMEOUT_SECONDS) {
            throw new IllegalArgumentException("authoritative DNS verification timeout is invalid");
        }
        final List<AuthorityProgress> progress = progress(authorities);
        final long started = time.currentTimeMillis();
        final long deadline = deadline(started, timeoutSeconds);
        final String markerName = OwnershipMarker.recordName(zone);

        while (remainingMillis(deadline) > 0L) {
            for (final AuthorityProgress authority : progress) {
                if (!authority.soa) {
                    authority.soa = query(authority, zone, DNS_TYPE_SOA, null, deadline,
                            pendingQueries(progress));
                }
                if (remainingMillis(deadline) <= 0L) {
                    break;
                }
                if (authority.soa && !authority.marker) {
                    authority.marker = query(authority, markerName, DNS_TYPE_TXT, expectedMarker,
                            deadline, pendingQueries(progress));
                }
                if (remainingMillis(deadline) <= 0L) {
                    break;
                }
            }
            if (complete(progress)) {
                return;
            }
            final long remaining = remainingMillis(deadline);
            if (remaining <= 0L) {
                break;
            }
            try {
                time.sleep(Math.min(RETRY_INTERVAL_MILLIS, remaining));
            } catch (final InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        throw new VerificationException();
    }

    private boolean query(final AuthorityProgress authority, final String name, final int type,
            final byte[] expectedMarker, final long deadline, final int pendingQueries) {
        final long remaining = remainingMillis(deadline);
        if (remaining <= 0L) {
            return false;
        }
        try {
            if (authority.endpoint == null) {
                authority.endpoint = resolveEndpointWithinDeadline(authority.name,
                        queryTimeout(remaining, pendingQueries));
            }
            if (authority.endpoint == null || authority.endpoint.isUnresolved()
                    || authority.endpoint.getPort() <= 0 || remainingMillis(deadline) <= 0L) {
                return false;
            }
            final Query query = query(name, type);
            final long transportRemaining = remainingMillis(deadline);
            if (transportRemaining <= 0L) {
                return false;
            }
            final int timeout = queryTimeout(transportRemaining, pendingQueries);
            final byte[] response = transport.exchange(authority.endpoint, query.message, timeout);
            return parseResponse(response, query, name, type, expectedMarker);
        } catch (final IOException | ProtocolException | RuntimeException e) {
            // Resolver and packet failures are evidence failures, not loggable remote input.
            return false;
        }
    }

    /**
     * Bound any resolver implementation, including the JDK resolver, by this query's remaining
     * shared-deadline budget. Cancellation is best-effort for native lookup code, so the executor
     * uses daemon threads and has a fixed active and queued-task limit.
     */
    private InetSocketAddress resolveEndpointWithinDeadline(final String authority, final int timeoutMillis)
            throws IOException {
        final Future<InetSocketAddress> resolution;
        try {
            resolution = AUTHORITY_RESOLUTION_EXECUTOR.submit(new Callable<InetSocketAddress>() {
                @Override
                public InetSocketAddress call() throws IOException {
                    return resolver.resolve(authority, timeoutMillis);
                }
            });
        } catch (final RejectedExecutionException e) {
            throw new IOException("authority endpoint resolution is unavailable");
        }
        try {
            return resolution.get(timeoutMillis, TimeUnit.MILLISECONDS);
        } catch (final TimeoutException e) {
            resolution.cancel(true);
            throw new IOException("authority endpoint resolution timed out");
        } catch (final InterruptedException e) {
            resolution.cancel(true);
            Thread.currentThread().interrupt();
            throw new IOException("authority endpoint resolution was interrupted");
        } catch (final ExecutionException e) {
            final Throwable cause = e.getCause();
            if (cause instanceof IOException) {
                throw (IOException) cause;
            }
            throw new IOException("authority endpoint resolution failed");
        }
    }

    private static List<AuthorityProgress> progress(final List<String> authorities) {
        if (authorities == null || authorities.isEmpty()
                || authorities.size() > TechnitiumProvisioningProfile.MAX_AUTHORITIES) {
            throw new IllegalArgumentException("authoritative DNS verification authorities are invalid");
        }
        final List<AuthorityProgress> result = new ArrayList<>();
        final Set<String> seen = new HashSet<>();
        for (final String authority : authorities) {
            if (authority == null || !authority.equals(ZoneOwnership.canonicalZone(authority))
                    || !seen.add(authority)) {
                throw new IllegalArgumentException("authoritative DNS verification authorities are invalid");
            }
            result.add(new AuthorityProgress(authority));
        }
        return result;
    }

    private static byte[] asciiMarker(final String marker) {
        if (marker == null || marker.isEmpty() || marker.length() > OwnershipMarker.MAX_CHARACTER_STRING) {
            throw new IllegalArgumentException("expected ownership marker is invalid");
        }
        for (int i = 0; i < marker.length(); i++) {
            if (marker.charAt(i) > 0x7f) {
                throw new IllegalArgumentException("expected ownership marker is invalid");
            }
        }
        return marker.getBytes(StandardCharsets.US_ASCII);
    }

    private static long deadline(final long started, final int timeoutSeconds) {
        final long duration = timeoutSeconds * 1000L;
        return started > Long.MAX_VALUE - duration ? Long.MAX_VALUE : started + duration;
    }

    private long remainingMillis(final long deadline) {
        final long now = time.currentTimeMillis();
        return now >= deadline ? 0L : deadline - now;
    }

    private static int queryTimeout(final long remaining, final int pendingQueries) {
        final long fairShare = Math.max(1L, remaining / Math.max(1, pendingQueries));
        return (int) Math.min(MAX_QUERY_TIMEOUT_MILLIS, fairShare);
    }

    private static int pendingQueries(final List<AuthorityProgress> progress) {
        int pending = 0;
        for (final AuthorityProgress authority : progress) {
            if (!authority.soa) {
                pending++;
            }
            if (!authority.marker) {
                pending++;
            }
        }
        return pending;
    }

    private static boolean complete(final List<AuthorityProgress> progress) {
        for (final AuthorityProgress authority : progress) {
            if (!authority.soa || !authority.marker) {
                return false;
            }
        }
        return true;
    }

    private static Query query(final String name, final int type) throws ProtocolException {
        final byte[] qname = encodedName(name);
        final int id = ThreadLocalRandom.current().nextInt(0x10000);
        final ByteArrayOutputStream output = new ByteArrayOutputStream(DNS_HEADER_BYTES + qname.length + 4);
        writeUnsignedShort(output, id);
        writeUnsignedShort(output, 0);
        writeUnsignedShort(output, 1);
        writeUnsignedShort(output, 0);
        writeUnsignedShort(output, 0);
        writeUnsignedShort(output, 0);
        output.write(qname, 0, qname.length);
        writeUnsignedShort(output, type);
        writeUnsignedShort(output, DNS_CLASS_IN);
        return new Query(id, output.toByteArray());
    }

    private static byte[] encodedName(final String name) throws ProtocolException {
        final String canonical;
        try {
            canonical = ZoneOwnership.canonicalZone(name);
        } catch (final IllegalArgumentException e) {
            throw new ProtocolException();
        }
        final ByteArrayOutputStream output = new ByteArrayOutputStream(canonical.length() + 2);
        for (final String label : canonical.split("\\.")) {
            final byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            if (bytes.length == 0 || bytes.length > 63) {
                throw new ProtocolException();
            }
            output.write(bytes.length);
            output.write(bytes, 0, bytes.length);
        }
        output.write(0);
        return output.toByteArray();
    }

    private static void writeUnsignedShort(final ByteArrayOutputStream output, final int value) {
        output.write((value >>> 8) & 0xff);
        output.write(value & 0xff);
    }

    private static boolean parseResponse(final byte[] message, final Query query, final String expectedName,
            final int expectedType, final byte[] expectedMarker) throws ProtocolException {
        if (message == null || message.length < DNS_HEADER_BYTES || message.length > MAX_DNS_MESSAGE_BYTES) {
            throw new ProtocolException();
        }
        final int id = unsignedShort(message, 0);
        final int flags = unsignedShort(message, 2);
        final int questions = unsignedShort(message, 4);
        final int answers = unsignedShort(message, 6);
        final int authorities = unsignedShort(message, 8);
        final int additionals = unsignedShort(message, 10);
        if (id != query.id || (flags & 0x8000) == 0 || (flags & 0x7800) != 0
                || (flags & 0x0400) == 0 || (flags & 0x0200) != 0 || (flags & 0x000f) != 0
                || questions != 1 || answers > MAX_RECORDS || authorities > MAX_RECORDS
                || additionals > MAX_RECORDS) {
            throw new ProtocolException();
        }

        int offset = DNS_HEADER_BYTES;
        final Name questionName = readName(message, offset);
        offset = questionName.nextOffset;
        if (offset + 4 > message.length || !expectedName.equals(questionName.value)
                || unsignedShort(message, offset) != expectedType
                || unsignedShort(message, offset + 2) != DNS_CLASS_IN) {
            throw new ProtocolException();
        }
        offset += 4;

        boolean found = false;
        for (int i = 0; i < answers; i++) {
            final Name answerName = readName(message, offset);
            offset = answerName.nextOffset;
            if (offset + 10 > message.length) {
                throw new ProtocolException();
            }
            final int type = unsignedShort(message, offset);
            final int recordClass = unsignedShort(message, offset + 2);
            final int length = unsignedShort(message, offset + 8);
            final int rdata = offset + 10;
            final int end = rdata + length;
            if (end < rdata || end > message.length) {
                throw new ProtocolException();
            }
            if (answerName.value.equals(expectedName) && type == expectedType
                    && recordClass == DNS_CLASS_IN) {
                if (expectedType == DNS_TYPE_SOA) {
                    validSoa(message, rdata, end);
                    found = true;
                } else if (expectedType == DNS_TYPE_TXT && matchesTxt(message, rdata, end, expectedMarker)) {
                    found = true;
                }
            }
            offset = end;
        }
        return found;
    }

    private static void validSoa(final byte[] message, final int start, final int end)
            throws ProtocolException {
        final Name mname = readName(message, start);
        if (mname.nextOffset > end) {
            throw new ProtocolException();
        }
        final Name rname = readName(message, mname.nextOffset);
        if (rname.nextOffset > end || rname.nextOffset + 20 != end) {
            throw new ProtocolException();
        }
    }

    private static boolean matchesTxt(final byte[] message, final int start, final int end,
            final byte[] expectedMarker) {
        if (expectedMarker == null || start >= end) {
            return false;
        }
        final int length = message[start] & 0xff;
        if (start + 1 + length != end || length != expectedMarker.length) {
            return false;
        }
        return MessageDigest.isEqual(expectedMarker, Arrays.copyOfRange(message, start + 1, end));
    }

    private static Name readName(final byte[] message, final int offset) throws ProtocolException {
        if (offset < 0 || offset >= message.length) {
            throw new ProtocolException();
        }
        final StringBuilder value = new StringBuilder();
        int position = offset;
        int nextOffset = -1;
        int pointers = 0;
        int labels = 0;
        while (true) {
            if (position >= message.length) {
                throw new ProtocolException();
            }
            final int length = message[position] & 0xff;
            if (length == 0) {
                position++;
                return new Name(value.toString(), nextOffset < 0 ? position : nextOffset);
            }
            if ((length & 0xc0) == 0xc0) {
                if (position + 1 >= message.length || ++pointers > 16) {
                    throw new ProtocolException();
                }
                if (nextOffset < 0) {
                    nextOffset = position + 2;
                }
                position = ((length & 0x3f) << 8) | (message[position + 1] & 0xff);
                continue;
            }
            if ((length & 0xc0) != 0 || length > 63 || position + 1 + length > message.length
                    || ++labels > 127) {
                throw new ProtocolException();
            }
            if (value.length() > 0) {
                value.append('.');
            }
            for (int i = 0; i < length; i++) {
                final int octet = message[position + 1 + i] & 0xff;
                if (octet > 0x7f) {
                    throw new ProtocolException();
                }
                value.append(Character.toLowerCase((char) octet));
            }
            if (value.length() > 253) {
                throw new ProtocolException();
            }
            position += length + 1;
        }
    }

    private static int unsignedShort(final byte[] message, final int offset) {
        return ((message[offset] & 0xff) << 8) | (message[offset + 1] & 0xff);
    }

    private static final class Query {
        private final int id;
        private final byte[] message;

        Query(final int id, final byte[] message) {
            this.id = id;
            this.message = message;
        }
    }

    private static final class Name {
        private final String value;
        private final int nextOffset;

        Name(final String value, final int nextOffset) {
            this.value = value;
            this.nextOffset = nextOffset;
        }
    }

    private static final class AuthorityProgress {
        private final String name;
        private InetSocketAddress endpoint;
        private boolean soa;
        private boolean marker;

        AuthorityProgress(final String name) {
            this.name = name;
        }
    }

    private static final class ProtocolException extends Exception {
        private static final long serialVersionUID = 1L;
    }

    private static final class ResolutionThreadFactory implements ThreadFactory {
        private final AtomicInteger sequence = new AtomicInteger();

        @Override
        public Thread newThread(final Runnable runnable) {
            final Thread thread = new Thread(runnable,
                    "technitium-authority-resolver-" + sequence.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        }
    }

    private static final class SystemAuthorityResolver implements AuthorityResolver {
        @Override
        public InetSocketAddress resolve(final String authority, final int timeoutMillis) throws IOException {
            if (timeoutMillis <= 0) {
                throw new IOException("authority endpoint resolution timed out");
            }
            return new InetSocketAddress(InetAddress.getByName(authority), DNS_PORT);
        }
    }

    private static final class DatagramUdpTransport implements UdpTransport {
        @Override
        public byte[] exchange(final InetSocketAddress authority, final byte[] query, final int timeoutMillis)
                throws IOException {
            try (DatagramSocket socket = new DatagramSocket()) {
                socket.connect(authority);
                socket.setSoTimeout(timeoutMillis);
                socket.send(new DatagramPacket(query, query.length));
                final byte[] buffer = new byte[MAX_DNS_MESSAGE_BYTES];
                final DatagramPacket response = new DatagramPacket(buffer, buffer.length);
                socket.receive(response);
                return Arrays.copyOfRange(response.getData(), response.getOffset(),
                        response.getOffset() + response.getLength());
            }
        }
    }

    private static final class SystemTimeSource implements TimeSource {
        @Override
        public long currentTimeMillis() {
            return System.currentTimeMillis();
        }

        @Override
        public void sleep(final long millis) throws InterruptedException {
            Thread.sleep(millis);
        }
    }
}
