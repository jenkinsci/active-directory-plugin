/*
 * The MIT License
 *
 * Copyright (c) 2026, Contributors to the Jenkins Active Directory plugin
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package hudson.plugins.active_directory;

import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.naming.PartialResultException;

/**
 * Helper for configurable logging of {@link PartialResultException} (JENKINS-42687).
 *
 * <h3>Background</h3>
 * <p>When LDAP referral following is disabled (the default since 2.41.1, see SECURITY-3659),
 * Active Directory often returns an unprocessed continuation reference at the end of a search enumeration,
 * causing JNDI to throw a {@link PartialResultException}. When Jenkins starts up or refreshes user/group
 * caches, this can happen repeatedly in two places and flood the Jenkins logs with large stack traces:
 * <ol>
 *   <li>{@link ActiveDirectoryUnixAuthenticationProvider} ({@code parseMembers}) when enumerating a user's groups.</li>
 *   <li>{@link LDAPSearchBuilder} ({@code searchOne}) when looking up a single user or group entry.</li>
 * </ol>
 *
 * <h3>System Properties</h3>
 * <p>Administrators can configure how each location logs {@link PartialResultException} via Java system properties
 * (either passed as {@code -D} startup arguments or changed dynamically at runtime via the Jenkins Script Console):
 * <ul>
 *   <li>{@link #GLOBAL_PROP} ({@code hudson.plugins.active_directory.partialResultException.logLevel}):
 *       Fallback log mode applied to both locations when their specific property is not set.</li>
 *   <li>{@link #PARSE_MEMBERS_PROP} ({@code hudson.plugins.active_directory.partialResultException.parseMembers.logLevel}):
 *       Log mode for {@code ActiveDirectoryUnixAuthenticationProvider#parseMembers} (overrides {@link #GLOBAL_PROP}).</li>
 *   <li>{@link #SEARCH_ONE_PROP} ({@code hudson.plugins.active_directory.partialResultException.searchOne.logLevel}):
 *       Log mode for {@code LDAPSearchBuilder#searchOne} (overrides {@link #GLOBAL_PROP}).</li>
 * </ul>
 *
 * <h3>Mode Formula (case-insensitive)</h3>
 * <p>Valid values follow the pattern {@code <level>[_<traceLevel>][_once]}:
 * <ul>
 *   <li>{@code <level>} — log level for the message: {@code severe}, {@code warn}/{@code warning} (default),
 *       {@code info}, {@code config}, {@code fine}, {@code finer}, {@code finest}, or {@code off} (does not log
 *       anything; cannot be combined with {@code _<traceLevel>} or {@code _once}). If {@code <traceLevel>} is
 *       omitted, the stack trace is logged at this same level.</li>
 *   <li>{@code <traceLevel>} (optional) — separate level for the stack trace:
 *       {@code severe}, {@code warn}/{@code warning}, {@code info}, {@code config}, {@code fine}, {@code finer},
 *       {@code finest}, or {@code off} (omits the stack trace and appends a compact {@code e.toString()} summary
 *       to the message).</li>
 *   <li>{@code _once} (optional) — logs only on the first occurrence per location since Jenkins startup (appending a
 *       notice explaining why subsequent occurrences are suppressed) and ignores subsequent occurrences.</li>
 * </ul>
 * <p>If an unrecognised value is configured, an error ({@link Level#SEVERE}) is logged explaining the expected format
 * and levels, the system property is reconfigured to {@code warn}, and it falls back to {@code warn}.
 */
class PartialResultExceptionLogger {

    static final String GLOBAL_PROP =
            "hudson.plugins.active_directory.partialResultException.logLevel";
    static final String PARSE_MEMBERS_PROP =
            "hudson.plugins.active_directory.partialResultException.parseMembers.logLevel";
    static final String SEARCH_ONE_PROP =
            "hudson.plugins.active_directory.partialResultException.searchOne.logLevel";

    static final String SUPPRESSED_NOTICE_FORMAT =
            " [Further occurrences at this location will not be logged due to %s=%s]";

    /**
     * Tracks which {@code *_once} {@link LogMode} has already emitted its single log entry for a given location
     * (keyed by the location's {@code specificProperty}, i.e. {@link #PARSE_MEMBERS_PROP} or {@link #SEARCH_ONE_PROP}).
     *
     * <p>Storing the {@link LogMode} (rather than a simple boolean) allows a location to log once again if an
     * administrator changes the system property at runtime (e.g. via the Jenkins Script Console) to a different
     * {@code *_once} mode, or switches to a non-{@code _once} mode and back.
     */
    private static final Map<String, LogMode> LOGGED_ONCE = new ConcurrentHashMap<>();

    record LogMode(Level messageLevel, Level stackTraceLevel, boolean once) {
        static final LogMode DEFAULT = new LogMode(Level.WARNING, Level.WARNING, false);

        static LogMode parse(String propertyName, String value, Logger logger) {
            if (value == null || value.trim().isEmpty()) {
                return DEFAULT;
            }
            String normalized = value.trim().toLowerCase(Locale.ROOT);
            try {
                boolean once = normalized.endsWith("_once");
                String levelsPart = once
                        ? normalized.substring(0, normalized.length() - "_once".length())
                        : normalized;

                String[] parts = levelsPart.split("_", -1);
                if (parts.length < 1 || parts.length > 2) {
                    throw new IllegalArgumentException();
                }

                Level msgLevel = parseLevel(parts[0]);
                Level traceLevel = parts.length == 2 ? parseLevel(parts[1]) : msgLevel;

                // 'off' (Level.OFF) cannot be combined with a trace level or '_once'.
                if (msgLevel == Level.OFF && (parts.length > 1 || once)) {
                    throw new IllegalArgumentException();
                }

                return new LogMode(msgLevel, traceLevel, once);
            } catch (IllegalArgumentException e) {
                System.setProperty(propertyName, "warn");
                logger.log(
                        Level.SEVERE,
                        String.format(
                                "Invalid value '%s' for system property '%s'. Expected format '<level>[_<traceLevel>][_once]' "
                                        + "with levels [severe, warn/warning, info, config, fine, finer, finest, off]. "
                                        + "Reconfiguring '%s' to 'warn'.",
                                value, propertyName, propertyName));
                return DEFAULT;
            }
        }

        private static Level parseLevel(String token) {
            return switch (token) {
                case "severe" -> Level.SEVERE;
                case "warn", "warning" -> Level.WARNING;
                case "info" -> Level.INFO;
                case "config" -> Level.CONFIG;
                case "fine" -> Level.FINE;
                case "finer" -> Level.FINER;
                case "finest" -> Level.FINEST;
                case "off" -> Level.OFF;
                default -> throw new IllegalArgumentException();
            };
        }
    }

    private PartialResultExceptionLogger() {
    }

    static void logParseMembers(Logger logger, String userDN, PartialResultException e) {
        log(logger, PARSE_MEMBERS_PROP, String.format("JENKINS-42687 Might be more members for user  %s", userDN), e);
    }

    static void logSearchOne(Logger logger, PartialResultException e) {
        log(logger, SEARCH_ONE_PROP, "JENKINS-42687 The user we are looking for might exist", e);
    }

    static void log(Logger logger, String specificProperty, String message, PartialResultException e) {
        // 1. Resolve the effective property and mode: check the location-specific property first,
        //    and fall back to the global property if the specific one is unset or blank.
        String effectiveProperty = specificProperty;
        String rawValue = System.getProperty(specificProperty);
        if (rawValue == null || rawValue.trim().isEmpty()) {
            effectiveProperty = GLOBAL_PROP;
            rawValue = System.getProperty(GLOBAL_PROP);
        }
        LogMode mode = LogMode.parse(effectiveProperty, rawValue, logger);
        if (mode.messageLevel == Level.OFF) {
            // Mode is 'off': clear any previous *_once state for this location so re-enabling a *_once mode later will log once.
            LOGGED_ONCE.remove(specificProperty);
            return;
        }

        // 2. Handle *_once modes: LOGGED_ONCE maps each location (specificProperty) to the LogMode that was last
        //    logged there. If put(...) returns an equal mode, we have already logged once for this mode and stop.
        //    Otherwise, this is the first occurrence for this *_once mode, so we append a notice explaining which
        //    property/mode will suppress subsequent occurrences.
        String suffix = "";
        if (mode.once) {
            if (mode.equals(LOGGED_ONCE.put(specificProperty, mode))) {
                return;
            }
            suffix = String.format(
                    SUPPRESSED_NOTICE_FORMAT, effectiveProperty, rawValue.trim().toLowerCase(Locale.ROOT));
        } else {
            // Not a *_once mode: clear any recorded state so switching back to a *_once mode later will log once.
            LOGGED_ONCE.remove(specificProperty);
        }

        // 3. Emit the log record(s) according to the mode's messageLevel and stackTraceLevel:
        //    - When both levels are identical (e.g. warn, info, fine, finer, finest and their _once variants),
        //      log the message and stack trace together in a single log call at that level.
        //    - When the levels differ, first log the message with a compact exception summary (e.toString()) and no
        //      stack trace at messageLevel. Then, if stackTraceLevel is not Level.OFF (e.g. warn_fine, info_finer, etc.),
        //      emit a second log entry with the full stack trace at stackTraceLevel (for *_off* modes,
        //      stackTraceLevel is Level.OFF, so the stack trace is omitted completely).
        if (mode.messageLevel.equals(mode.stackTraceLevel)) {
            logger.log(mode.messageLevel, message + suffix, e);
        } else {
            logger.log(mode.messageLevel, formatWithExceptionSummary(message, e) + suffix);
            if (mode.stackTraceLevel != Level.OFF) {
                logger.log(mode.stackTraceLevel, message + suffix, e);
            }
        }
    }

    static void resetLoggedOnce() {
        LOGGED_ONCE.clear();
    }

    private static String formatWithExceptionSummary(String message, PartialResultException e) {
        return e == null ? message : message + " (" + e + ")";
    }
}
