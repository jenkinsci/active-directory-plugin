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

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import javax.naming.PartialResultException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static hudson.plugins.active_directory.PartialResultExceptionLogger.GLOBAL_PROP;
import static hudson.plugins.active_directory.PartialResultExceptionLogger.PARSE_MEMBERS_PROP;
import static hudson.plugins.active_directory.PartialResultExceptionLogger.SEARCH_ONE_PROP;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PartialResultExceptionLoggerTest {

    private static final String SEARCH_ONE_MSG = "JENKINS-42687 The user we are looking for might exist";

    private Logger logger;
    private TestLogHandler handler;

    @BeforeEach
    void setUp() {
        clearProperties();
        PartialResultExceptionLogger.resetLoggedOnce();
        logger = Logger.getAnonymousLogger();
        logger.setUseParentHandlers(false);
        logger.setLevel(Level.ALL);
        handler = new TestLogHandler();
        handler.setLevel(Level.ALL);
        logger.addHandler(handler);
    }

    @AfterEach
    void tearDown() {
        clearProperties();
        PartialResultExceptionLogger.resetLoggedOnce();
    }

    private void clearProperties() {
        System.clearProperty(GLOBAL_PROP);
        System.clearProperty(PARSE_MEMBERS_PROP);
        System.clearProperty(SEARCH_ONE_PROP);
    }

    /**
     * Verifies all combinations of {@code <level>[_<traceLevel>][_once]} by triggering the logger twice per row.
     *
     * <p>How {@code expectedRecordsAfterTwoCalls} is derived:
     * <ul>
     *   <li>{@code off} emits <b>0</b> records per occurrence.</li>
     *   <li>Modes where message and stack trace share one level (e.g. {@code warn}) or omit the stack trace
     *       (e.g. {@code warn_off}) emit <b>1</b> {@link LogRecord} per occurrence.</li>
     *   <li>Modes with two distinct active levels (e.g. {@code warn_fine}) emit <b>2</b> {@link LogRecord}s per
     *       occurrence: one summary-only record at {@code expectedMsgLevel} and a second record with the stack trace
     *       at {@code expectedTraceLevel} (since a JUL {@link LogRecord} can only have a single {@link Level}).</li>
     *   <li>Because the test invokes the logger <b>twice</b>, non-{@code _once} modes emit {@code 2 * 1 = 2} or
     *       {@code 2 * 2 = 4} records, whereas {@code *_once} modes log only on the first call ({@code 1} or {@code 2}
     *       records total) and suppress the second call.</li>
     * </ul>
     */
    @ParameterizedTest(name = "property={0} -> msg={1}, trace={2}, once={3}, recordsAfter2Calls={4}")
    @CsvSource(delimiter = '|', nullValues = "UNSET", textBlock = """
        # propertyValue    | expectedMsgLevel | expectedTraceLevel | expectedOnce | expectedRecordsAfterTwoCalls
        UNSET              | WARNING          | WARNING            | false        | 2
        ''                 | WARNING          | WARNING            | false        | 2
        '  WARN  '         | WARNING          | WARNING            | false        | 2
        warning            | WARNING          | WARNING            | false        | 2
        warn_once          | WARNING          | WARNING            | true         | 1
        warn_fine          | WARNING          | FINE               | false        | 4
        warn_fine_once     | WARNING          | FINE               | true         | 2
        warn_off           | WARNING          | OFF                | false        | 2
        warn_off_once      | WARNING          | OFF                | true         | 1
        info               | INFO             | INFO               | false        | 2
        info_finer         | INFO             | FINER              | false        | 4
        info_off_once      | INFO             | OFF                | true         | 1
        config_once        | CONFIG           | CONFIG             | true         | 1
        fine               | FINE             | FINE               | false        | 2
        fine_once          | FINE             | FINE               | true         | 1
        fine_off           | FINE             | OFF                | false        | 2
        fine_off_once      | FINE             | OFF                | true         | 1
        fine_warn          | FINE             | WARNING            | false        | 4
        finer_finest       | FINER            | FINEST             | false        | 4
        finest_off_once    | FINEST           | OFF                | true         | 1
        severe_fine_once   | SEVERE           | FINE               | true         | 2
        off                | OFF              | OFF                | false        | 0
        """)
    void testLoggingModes(
            String propertyValue,
            String expectedMsgLevelName,
            String expectedTraceLevelName,
            boolean expectedOnce,
            int expectedRecordsAfterTwoCalls) {
        if (propertyValue != null) {
            System.setProperty(GLOBAL_PROP, propertyValue);
        }
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");

        // Invoke twice to verify both regular repetition and *_once suppression
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);

        assertEquals(expectedRecordsAfterTwoCalls, handler.records.size());

        Level expectedMsgLevel = Level.parse(expectedMsgLevelName);
        Level expectedTraceLevel = Level.parse(expectedTraceLevelName);
        if (expectedMsgLevel == Level.OFF) {
            return;
        }

        // *_once modes append a suppression notice to the message on the first (and only) logged occurrence
        String expectedSuffix = expectedOnce
                ? " [Further occurrences at this location will not be logged due to "
                        + GLOBAL_PROP + "=" + propertyValue.trim().toLowerCase(Locale.ROOT) + "]"
                : "";

        // Check each logged occurrence (1 occurrence for *_once, 2 occurrences otherwise).
        // Each occurrence produces either 1 record (same level or trace=OFF) or 2 records (split msg/trace levels).
        int occurrences = expectedOnce ? 1 : 2;
        int recordsPerOccurrence = (expectedMsgLevel.equals(expectedTraceLevel) || expectedTraceLevel == Level.OFF) ? 1 : 2;

        for (int i = 0; i < occurrences; i++) {
            int offset = i * recordsPerOccurrence;
            LogRecord first = handler.records.get(offset);
            assertEquals(expectedMsgLevel, first.getLevel());

            if (expectedMsgLevel.equals(expectedTraceLevel)) {
                // Single combined record with both message and Throwable attached
                assertEquals(SEARCH_ONE_MSG + expectedSuffix, first.getMessage());
                assertEquals(ex, first.getThrown());
            } else {
                // First record has compact one-line exception summary (e.toString()) and no Throwable
                assertEquals(SEARCH_ONE_MSG + " (" + ex + ")" + expectedSuffix, first.getMessage());
                assertNull(first.getThrown());

                // When trace level is not OFF, a second record carries the full Throwable at expectedTraceLevel
                if (expectedTraceLevel != Level.OFF) {
                    LogRecord second = handler.records.get(offset + 1);
                    assertEquals(expectedTraceLevel, second.getLevel());
                    assertEquals(SEARCH_ONE_MSG + expectedSuffix, second.getMessage());
                    assertEquals(ex, second.getThrown());
                }
            }
        }
    }

    /**
     * Verifies that malformed property values log a single {@link Level#SEVERE} configuration error, rewrite the
     * system property to {@code "warn"} so subsequent calls do not repeat the {@code SEVERE} error, and fall back
     * to logging the {@link PartialResultException} at {@link Level#WARNING}.
     */
    @ParameterizedTest(name = "invalid property={0}")
    @ValueSource(strings = {"invalid_mode", "off_once", "off_fine", "warn_fine_finer", "_once", "warn_"})
    void testInvalidPropertyValueLogsErrorOnceAndReconfiguresToWarn(String invalidValue) {
        System.setProperty(GLOBAL_PROP, invalidValue);
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");

        PartialResultExceptionLogger.logSearchOne(logger, ex);
        assertEquals("warn", System.getProperty(GLOBAL_PROP));

        // Second occurrence uses the reconfigured 'warn' property without logging another SEVERE error
        PartialResultExceptionLogger.logSearchOne(logger, ex);

        assertEquals(3, handler.records.size());
        LogRecord errorRecord = handler.records.get(0);
        assertEquals(Level.SEVERE, errorRecord.getLevel());
        assertTrue(errorRecord.getMessage().contains("Invalid value '" + invalidValue + "' for system property '" + GLOBAL_PROP + "'"));
        assertTrue(errorRecord.getMessage().contains("Expected format '<level>[_<traceLevel>][_once]'"));
        assertTrue(errorRecord.getMessage().contains("Reconfiguring '" + GLOBAL_PROP + "' to 'warn'"));

        assertEquals(Level.WARNING, handler.records.get(1).getLevel());
        assertEquals(ex, handler.records.get(1).getThrown());
        assertEquals(Level.WARNING, handler.records.get(2).getLevel());
        assertEquals(ex, handler.records.get(2).getThrown());
    }

    /**
     * Verifies that location-specific properties ({@link PartialResultExceptionLogger#PARSE_MEMBERS_PROP} and
     * {@link PartialResultExceptionLogger#SEARCH_ONE_PROP}) take precedence over {@link PartialResultExceptionLogger#GLOBAL_PROP},
     * and checks the formatted message and suppression notice for {@code parseMembers}.
     */
    @Test
    void testSpecificPropertyOverridesGlobalProperty() {
        System.setProperty(GLOBAL_PROP, "warn");
        System.setProperty(PARSE_MEMBERS_PROP, "fine_off_once");
        System.setProperty(SEARCH_ONE_PROP, "off");

        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");

        PartialResultExceptionLogger.logSearchOne(logger, ex);
        assertTrue(handler.records.isEmpty());

        PartialResultExceptionLogger.logParseMembers(logger, "CN=Jane,DC=example,DC=com", ex);
        PartialResultExceptionLogger.logParseMembers(logger, "CN=Jane,DC=example,DC=com", ex);
        assertEquals(1, handler.records.size());
        assertEquals(Level.FINE, handler.records.get(0).getLevel());
        assertEquals(
                "JENKINS-42687 Might be more members for user  CN=Jane,DC=example,DC=com (" + ex + ")"
                        + " [Further occurrences at this location will not be logged due to "
                        + PARSE_MEMBERS_PROP + "=fine_off_once]",
                handler.records.get(0).getMessage());
    }

    /**
     * Verifies that {@code *_once} suppression is tracked per location ({@code parseMembers} vs. {@code searchOne}),
     * so an occurrence in {@code parseMembers} does not prevent {@code searchOne} from logging its own first occurrence.
     */
    @Test
    void testOnceTrackedPerLocationIndependently() {
        System.setProperty(GLOBAL_PROP, "warn_off_once");
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");

        PartialResultExceptionLogger.logParseMembers(logger, "CN=Jane,DC=example,DC=com", ex);
        PartialResultExceptionLogger.logParseMembers(logger, "CN=Jane,DC=example,DC=com", ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);

        assertEquals(2, handler.records.size());
        assertTrue(handler.records.get(0).getMessage().startsWith("JENKINS-42687 Might be more members for user"));
        assertTrue(handler.records.get(1).getMessage().startsWith(SEARCH_ONE_MSG));
    }

    /**
     * Verifies that changing a property at runtime (e.g. via the Jenkins Script Console) to a different {@code *_once}
     * mode—or temporarily switching to {@code off}/non-{@code _once} and back—allows the newly configured {@code *_once}
     * mode to log once again.
     */
    @Test
    void testChangingModeAtRuntimeReArmsOnceTracking() {
        System.setProperty(GLOBAL_PROP, "warn_once");
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");

        PartialResultExceptionLogger.logSearchOne(logger, ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        assertEquals(1, handler.records.size());

        // Switching to a different *_once mode logs once under the new mode
        System.setProperty(GLOBAL_PROP, "info_off_once");
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        assertEquals(2, handler.records.size());
        assertEquals(Level.INFO, handler.records.get(1).getLevel());
        assertNull(handler.records.get(1).getThrown());

        // Switching to 'off' and back to 'info_off_once' also logs once again
        System.setProperty(GLOBAL_PROP, "off");
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        System.setProperty(GLOBAL_PROP, "info_off_once");
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        assertEquals(3, handler.records.size());
    }

    private static class TestLogHandler extends Handler {
        final List<LogRecord> records = new ArrayList<>();

        @Override
        public void publish(LogRecord record) {
            records.add(record);
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
        }
    }
}
