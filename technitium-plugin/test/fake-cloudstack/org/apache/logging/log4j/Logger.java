/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */

package org.apache.logging.log4j;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Test-only logger that records messages without emitting them. */
public final class Logger {
    private static final List<Entry> ENTRIES = new ArrayList<>();

    /** Captured logger call, including the template, arguments, and rendered message. */
    public static final class Entry {
        private final String template;
        private final List<String> arguments;
        private final String rendered;

        private Entry(final String template, final Object... arguments) {
            this.template = template;
            final List<String> values = new ArrayList<>();
            if (arguments != null) {
                for (final Object argument : arguments) {
                    values.add(String.valueOf(argument));
                }
            }
            this.arguments = Collections.unmodifiableList(values);
            this.rendered = render(template, values);
        }

        public String template() {
            return template;
        }

        public List<String> arguments() {
            return arguments;
        }

        public String rendered() {
            return rendered;
        }
    }

    public static synchronized void clear() {
        ENTRIES.clear();
    }

    public static synchronized List<Entry> entries() {
        return Collections.unmodifiableList(new ArrayList<>(ENTRIES));
    }

    public void debug(final String message, final Object... arguments) {
        record(message, arguments);
    }

    public void info(final String message, final Object... arguments) {
        record(message, arguments);
    }

    public void warn(final String message, final Object... arguments) {
        record(message, arguments);
    }

    public void error(final String message, final Object... arguments) {
        record(message, arguments);
    }

    private static synchronized void record(final String message, final Object... arguments) {
        ENTRIES.add(new Entry(message, arguments));
    }

    private static String render(final String template, final List<String> arguments) {
        final StringBuilder rendered = new StringBuilder(template == null ? "null" : template);
        int start = 0;
        for (final String argument : arguments) {
            final int placeholder = rendered.indexOf("{}", start);
            if (placeholder < 0) {
                rendered.append(' ').append(argument);
            } else {
                rendered.replace(placeholder, placeholder + 2, argument);
                start = placeholder + argument.length();
            }
        }
        return rendered.toString();
    }
}
