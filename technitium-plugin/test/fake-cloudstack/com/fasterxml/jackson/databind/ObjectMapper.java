/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */

package com.fasterxml.jackson.databind;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Minimal bounded test-only JSON reader for deterministic fake-provider replies. */
public final class ObjectMapper {
    public JsonNode readTree(final String json) {
        return new JsonNode(new Parser(json).parse());
    }

    private static final class Parser {
        private final String input;
        private int offset;

        Parser(final String input) {
            this.input = input == null ? "" : input;
        }

        Object parse() {
            final Object value = value();
            whitespace();
            if (offset != input.length()) {
                throw new IllegalArgumentException("invalid test JSON");
            }
            return value;
        }

        private Object value() {
            whitespace();
            if (offset >= input.length()) { throw new IllegalArgumentException("invalid test JSON"); }
            final char c = input.charAt(offset);
            if (c == '{') { return object(); }
            if (c == '[') { return array(); }
            if (c == '"') { return string(); }
            if (input.startsWith("true", offset)) { offset += 4; return Boolean.TRUE; }
            if (input.startsWith("false", offset)) { offset += 5; return Boolean.FALSE; }
            if (input.startsWith("null", offset)) { offset += 4; return null; }
            return number();
        }

        private Map<String, Object> object() {
            expect('{');
            final Map<String, Object> map = new LinkedHashMap<>();
            whitespace();
            if (consume('}')) { return map; }
            do {
                whitespace();
                final String key = string();
                whitespace();
                expect(':');
                map.put(key, value());
                whitespace();
            } while (consume(','));
            expect('}');
            return map;
        }

        private List<Object> array() {
            expect('[');
            final List<Object> list = new ArrayList<>();
            whitespace();
            if (consume(']')) { return list; }
            do {
                list.add(value());
                whitespace();
            } while (consume(','));
            expect(']');
            return list;
        }

        private String string() {
            expect('"');
            final StringBuilder value = new StringBuilder();
            while (offset < input.length()) {
                final char c = input.charAt(offset++);
                if (c == '"') { return value.toString(); }
                if (c != '\\') { value.append(c); continue; }
                if (offset >= input.length()) { break; }
                final char escaped = input.charAt(offset++);
                switch (escaped) {
                    case '"': value.append('"'); break;
                    case '\\': value.append('\\'); break;
                    case '/': value.append('/'); break;
                    case 'b': value.append('\b'); break;
                    case 'f': value.append('\f'); break;
                    case 'n': value.append('\n'); break;
                    case 'r': value.append('\r'); break;
                    case 't': value.append('\t'); break;
                    default: throw new IllegalArgumentException("invalid test JSON");
                }
            }
            throw new IllegalArgumentException("invalid test JSON");
        }

        private Number number() {
            final int start = offset;
            while (offset < input.length() && "-+0123456789.eE".indexOf(input.charAt(offset)) >= 0) { offset++; }
            try { return Integer.valueOf(input.substring(start, offset)); }
            catch (final NumberFormatException e) { throw new IllegalArgumentException("invalid test JSON"); }
        }

        private void whitespace() {
            while (offset < input.length() && Character.isWhitespace(input.charAt(offset))) { offset++; }
        }

        private boolean consume(final char wanted) {
            if (offset < input.length() && input.charAt(offset) == wanted) { offset++; return true; }
            return false;
        }

        private void expect(final char wanted) {
            whitespace();
            if (!consume(wanted)) { throw new IllegalArgumentException("invalid test JSON"); }
        }
    }
}
