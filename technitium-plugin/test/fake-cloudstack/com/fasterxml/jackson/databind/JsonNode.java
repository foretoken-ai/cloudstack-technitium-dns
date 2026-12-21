/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */

package com.fasterxml.jackson.databind;

import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/** Minimal test-only Jackson tree surface consumed by TechnitiumProvider. */
public final class JsonNode implements Iterable<JsonNode> {
    private static final JsonNode MISSING = new JsonNode(null, true);
    private final Object value;
    private final boolean missing;

    JsonNode(final Object value) {
        this(value, false);
    }

    private JsonNode(final Object value, final boolean missing) {
        this.value = value;
        this.missing = missing;
    }

    public JsonNode path(final String name) {
        final JsonNode node = get(name);
        return node == null ? MISSING : node;
    }

    @SuppressWarnings("unchecked")
    public JsonNode get(final String name) {
        if (!(value instanceof Map)) {
            return null;
        }
        final Object child = ((Map<String, Object>) value).get(name);
        return child == null ? null : new JsonNode(child);
    }

    @SuppressWarnings("unchecked")
    public boolean has(final String name) {
        return value instanceof Map && ((Map<String, Object>) value).containsKey(name);
    }

    public boolean isArray() {
        return value instanceof List;
    }

    public int size() {
        return value instanceof List ? ((List<?>) value).size() : 0;
    }

    public String asText() {
        return asText("");
    }

    public String asText(final String fallback) {
        if (missing || value == null || value instanceof Map || value instanceof List) {
            return fallback;
        }
        return String.valueOf(value);
    }

    public int asInt(final int fallback) {
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        try {
            return Integer.parseInt(asText());
        } catch (final NumberFormatException e) {
            return fallback;
        }
    }

    @Override
    @SuppressWarnings("unchecked")
    public Iterator<JsonNode> iterator() {
        if (!(value instanceof List)) {
            return Collections.<JsonNode>emptyList().iterator();
        }
        final java.util.ArrayList<JsonNode> nodes = new java.util.ArrayList<>();
        for (final Object item : (List<Object>) value) {
            nodes.add(new JsonNode(item));
        }
        return nodes.iterator();
    }
}
