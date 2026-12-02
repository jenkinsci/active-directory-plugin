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
 * Helper for configurable logging of PartialResultException (JENKINS-42687).
 *
 * When LDAP referral following is disabled (the default since 2.41.1, see SECURITY-3659),
 * Active Directory often returns an unprocessed continuation reference at the end of a search
 * enumeration, causing JNDI to throw PartialResultException. During Jenkins startup or cache
 * refresh, this can happen repeatedly in two places and flood the logs with stack traces.
 * These are the methods where this can happen:
 * 
 *   1. ActiveDirectoryUnixAuthenticationProvider#parseMembers (enumerating a user's groups)
 *   2. LDAPSearchBuilder#searchOne (looking up a single user or group entry)
 *
 * System properties (usable as -D startup flags or dynamically via Jenkins Script Console).
 * They all share the same prefix.<key> format:
 * 
 *   hudson.plugins.active_directory.partialResultException.<key> where <key> is one of:
 * 
 *   - logLevel:              Fallback log mode applied when a location-specific property is unset.
 *                            Referred to as GLOBAL_PROP in the documentation.
 * 
 *   - parseMembers.logLevel: Log mode for parseMembers (overrides GLOBAL_PROP).
 *                            Referred to as PARSE_MEMBERS_PROP in the documentation.
 * 
 *   - searchOne.logLevel:    Log mode for searchOne (overrides GLOBAL_PROP)
 *                            Referred to as SEARCH_ONE_PROP in the documentation.
 *
 * Property value format (case-insensitive): <level>[_<traceLevel>][_once]
 * 
 *   - <level>:      message level — severe, warn/warning (default), info, config, fine, finer, finest, or off.
 *                   ('off' silences logging completely and cannot be combined with _<traceLevel> or _once.)
 * 
 *   - <traceLevel>: optional stack trace level — same level names as above. Defaults to <level>.
 *                   When different from <level>, the message log includes a one-line summary (e.toString()),
 *                   and 'off' omits the stack trace completely.
 * 
 *   - _once:        optional suffix — logs only on the first occurrence per location since startup
 *                   (with a notice explaining why subsequent occurrences are suppressed).
 *
 * Invalid values log a single SEVERE error, reset the property to 'warn', and fall back to 'warn'.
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

    /*
     * Tracks which *_once LogMode has already logged its single entry at each location
     * (keyed by PARSE_MEMBERS_PROP or SEARCH_ONE_PROP). Storing the LogMode rather than a
     * boolean lets a location log once again if an admin changes the property at runtime
     * (e.g. via the Jenkins Script Console) to a different *_once mode, or toggles it off and back.
     */
    private static final Map<String, LogMode> LOGGED_ONCE = new ConcurrentHashMap<>();

    record LogMode(Level messageLevel, Level stackTraceLevel, boolean once) {
        static final LogMode DEFAULT = new LogMode(Level.WARNING, Level.WARNING, false);

        static LogMode parse(String propertyName, String value, Logger logger) {
            // Unset or blank property defaults to 'warn' (WARNING for both message and stack trace).
            if (value == null || value.trim().isEmpty()) {
                return DEFAULT;
            }
            String normalized = value.trim().toLowerCase(Locale.ROOT);
            try {
                // Strip optional '_once' suffix so only '<level>' or '<level>_<traceLevel>' remains.
                boolean once = normalized.endsWith("_once");
                String levelsPart = once
                        ? normalized.substring(0, normalized.length() - "_once".length())
                        : normalized;

                // Split into 1 or 2 level tokens; Use limit -1 so trailing '_' (e.g. 'warn_') is rejected.
                String[] parts = levelsPart.split("_", -1);
                if (parts.length < 1 || parts.length > 2) {
                    throw new IllegalArgumentException();
                }

                // Parse message level and optional stack trace level (defaults to message level if omitted).
                Level msgLevel = parseLevel(parts[0]);
                Level traceLevel = parts.length == 2 ? parseLevel(parts[1]) : msgLevel;

                // Reject meaningless combinations with 'off' as message level (e.g. 'off_fine' or 'off_once').
                if (msgLevel == Level.OFF && (parts.length > 1 || once)) {
                    throw new IllegalArgumentException();
                }

                return new LogMode(msgLevel, traceLevel, once);
            } catch (IllegalArgumentException e) {
                // Rewrite invalid property to 'warn' so this SEVERE config error is only logged once.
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
