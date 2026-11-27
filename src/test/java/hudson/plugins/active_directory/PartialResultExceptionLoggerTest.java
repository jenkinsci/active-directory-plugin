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
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import javax.naming.PartialResultException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static hudson.plugins.active_directory.PartialResultExceptionLogger.GLOBAL_PROP;
import static hudson.plugins.active_directory.PartialResultExceptionLogger.PARSE_MEMBERS_PROP;
import static hudson.plugins.active_directory.PartialResultExceptionLogger.SEARCH_ONE_PROP;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PartialResultExceptionLoggerTest {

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

    @Test
    void testDefaultWarnBehavior() {
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");
        PartialResultExceptionLogger.logParseMembers(logger, "CN=John,DC=example,DC=com", ex);
        PartialResultExceptionLogger.logParseMembers(logger, "CN=John,DC=example,DC=com", ex);

        assertEquals(2, handler.records.size());
        LogRecord record = handler.records.get(0);
        assertEquals(Level.WARNING, record.getLevel());
        assertEquals("JENKINS-42687 Might be more members for user  CN=John,DC=example,DC=com", record.getMessage());
        assertEquals(ex, record.getThrown());
    }

    @Test
    void testWarnOnceBehavior() {
        System.setProperty(GLOBAL_PROP, "warn_once");
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");

        PartialResultExceptionLogger.logSearchOne(logger, ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);

        assertEquals(1, handler.records.size());
        LogRecord record = handler.records.get(0);
        assertEquals(Level.WARNING, record.getLevel());
        assertEquals(
                "JENKINS-42687 The user we are looking for might exist"
                        + " [Further occurrences at this location will not be logged due to "
                        + GLOBAL_PROP + "=warn_once]",
                record.getMessage());
        assertEquals(ex, record.getThrown());
    }

    @Test
    void testWarnFineBehavior() {
        System.setProperty(GLOBAL_PROP, "warn_fine");
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");
        PartialResultExceptionLogger.logSearchOne(logger, ex);

        assertEquals(2, handler.records.size());

        LogRecord warnRecord = handler.records.get(0);
        assertEquals(Level.WARNING, warnRecord.getLevel());
        assertEquals("JENKINS-42687 The user we are looking for might exist (" + ex + ")", warnRecord.getMessage());
        assertNull(warnRecord.getThrown());

        LogRecord fineRecord = handler.records.get(1);
        assertEquals(Level.FINE, fineRecord.getLevel());
        assertEquals("JENKINS-42687 The user we are looking for might exist", fineRecord.getMessage());
        assertEquals(ex, fineRecord.getThrown());
    }

    @Test
    void testWarnFineOnceBehavior() {
        System.setProperty(SEARCH_ONE_PROP, "warn_fine_once");
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");

        PartialResultExceptionLogger.logSearchOne(logger, ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);

        assertEquals(2, handler.records.size());
        assertEquals(Level.WARNING, handler.records.get(0).getLevel());
        assertEquals(
                "JENKINS-42687 The user we are looking for might exist (" + ex + ")"
                        + " [Further occurrences at this location will not be logged due to "
                        + SEARCH_ONE_PROP + "=warn_fine_once]",
                handler.records.get(0).getMessage());
        assertNull(handler.records.get(0).getThrown());

        assertEquals(Level.FINE, handler.records.get(1).getLevel());
        assertEquals(
                "JENKINS-42687 The user we are looking for might exist"
                        + " [Further occurrences at this location will not be logged due to "
                        + SEARCH_ONE_PROP + "=warn_fine_once]",
                handler.records.get(1).getMessage());
        assertEquals(ex, handler.records.get(1).getThrown());
    }

    @Test
    void testWarnOffBehavior() {
        System.setProperty(GLOBAL_PROP, "warn_off");
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);

        assertEquals(2, handler.records.size());
        LogRecord record = handler.records.get(0);
        assertEquals(Level.WARNING, record.getLevel());
        assertEquals("JENKINS-42687 The user we are looking for might exist (" + ex + ")", record.getMessage());
        assertNull(record.getThrown());
    }

    @Test
    void testWarnOffOnceBehavior() {
        System.setProperty(GLOBAL_PROP, "warn_off_once");
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");

        PartialResultExceptionLogger.logSearchOne(logger, ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);

        assertEquals(1, handler.records.size());
        LogRecord record = handler.records.get(0);
        assertEquals(Level.WARNING, record.getLevel());
        assertEquals(
                "JENKINS-42687 The user we are looking for might exist (" + ex + ")"
                        + " [Further occurrences at this location will not be logged due to "
                        + GLOBAL_PROP + "=warn_off_once]",
                record.getMessage());
        assertNull(record.getThrown());
    }

    @Test
    void testFineBehavior() {
        System.setProperty(GLOBAL_PROP, "fine");
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");
        PartialResultExceptionLogger.logParseMembers(logger, "CN=Jane,DC=example,DC=com", ex);

        assertEquals(1, handler.records.size());
        LogRecord record = handler.records.get(0);
        assertEquals(Level.FINE, record.getLevel());
        assertEquals("JENKINS-42687 Might be more members for user  CN=Jane,DC=example,DC=com", record.getMessage());
        assertEquals(ex, record.getThrown());
    }

    @Test
    void testFineOnceBehavior() {
        System.setProperty(GLOBAL_PROP, "fine_once");
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");

        PartialResultExceptionLogger.logParseMembers(logger, "CN=Jane,DC=example,DC=com", ex);
        PartialResultExceptionLogger.logParseMembers(logger, "CN=Jane,DC=example,DC=com", ex);

        assertEquals(1, handler.records.size());
        LogRecord record = handler.records.get(0);
        assertEquals(Level.FINE, record.getLevel());
        assertEquals(
                "JENKINS-42687 Might be more members for user  CN=Jane,DC=example,DC=com"
                        + " [Further occurrences at this location will not be logged due to "
                        + GLOBAL_PROP + "=fine_once]",
                record.getMessage());
        assertEquals(ex, record.getThrown());
    }

    @Test
    void testFineOffBehavior() {
        System.setProperty(GLOBAL_PROP, "fine_off");
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");
        PartialResultExceptionLogger.logParseMembers(logger, "CN=Jane,DC=example,DC=com", ex);

        assertEquals(1, handler.records.size());
        LogRecord record = handler.records.get(0);
        assertEquals(Level.FINE, record.getLevel());
        assertEquals("JENKINS-42687 Might be more members for user  CN=Jane,DC=example,DC=com (" + ex + ")", record.getMessage());
        assertNull(record.getThrown());
    }

    @Test
    void testFineOffOnceBehavior() {
        System.setProperty(PARSE_MEMBERS_PROP, "fine_off_once");
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");

        PartialResultExceptionLogger.logParseMembers(logger, "CN=Jane,DC=example,DC=com", ex);
        PartialResultExceptionLogger.logParseMembers(logger, "CN=Jane,DC=example,DC=com", ex);

        assertEquals(1, handler.records.size());
        LogRecord record = handler.records.get(0);
        assertEquals(Level.FINE, record.getLevel());
        assertEquals(
                "JENKINS-42687 Might be more members for user  CN=Jane,DC=example,DC=com (" + ex + ")"
                        + " [Further occurrences at this location will not be logged due to "
                        + PARSE_MEMBERS_PROP + "=fine_off_once]",
                record.getMessage());
        assertNull(record.getThrown());
    }

    @Test
    void testAdditionalLevelsLikeInfoFinerAndFinest() {
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");

        System.setProperty(GLOBAL_PROP, "info_off_once");
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        assertEquals(1, handler.records.size());
        assertEquals(Level.INFO, handler.records.get(0).getLevel());
        assertEquals(
                "JENKINS-42687 The user we are looking for might exist (" + ex + ")"
                        + " [Further occurrences at this location will not be logged due to "
                        + GLOBAL_PROP + "=info_off_once]",
                handler.records.get(0).getMessage());
        assertNull(handler.records.get(0).getThrown());

        handler.records.clear();
        System.setProperty(GLOBAL_PROP, "info_finer");
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        assertEquals(2, handler.records.size());
        assertEquals(Level.INFO, handler.records.get(0).getLevel());
        assertNull(handler.records.get(0).getThrown());
        assertEquals(Level.FINER, handler.records.get(1).getLevel());
        assertEquals(ex, handler.records.get(1).getThrown());

        handler.records.clear();
        System.setProperty(GLOBAL_PROP, "finest_off_once");
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        assertEquals(1, handler.records.size());
        assertEquals(Level.FINEST, handler.records.get(0).getLevel());
        assertNull(handler.records.get(0).getThrown());
    }

    @Test
    void testOnceTrackedPerLocationIndependently() {
        System.setProperty(GLOBAL_PROP, "warn_off_once");
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");

        PartialResultExceptionLogger.logParseMembers(logger, "CN=Jane,DC=example,DC=com", ex);
        PartialResultExceptionLogger.logParseMembers(logger, "CN=Jane,DC=example,DC=com", ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);

        assertEquals(2, handler.records.size());
        assertTrue(handler.records.get(0).getMessage().contains("JENKINS-42687 Might be more members for user"));
        assertTrue(handler.records.get(1).getMessage().contains("JENKINS-42687 The user we are looking for might exist"));
    }

    @Test
    void testChangingOnceModeAtRuntimeLogsAgainOnce() {
        System.setProperty(GLOBAL_PROP, "warn_once");
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");

        PartialResultExceptionLogger.logSearchOne(logger, ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        assertEquals(1, handler.records.size());

        System.setProperty(GLOBAL_PROP, "warn_off_once");
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);
        assertEquals(2, handler.records.size());
        assertNull(handler.records.get(1).getThrown());
    }

    @Test
    void testOffBehavior() {
        System.setProperty(GLOBAL_PROP, "off");
        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");
        PartialResultExceptionLogger.logParseMembers(logger, "CN=John,DC=example,DC=com", ex);
        PartialResultExceptionLogger.logSearchOne(logger, ex);

        assertTrue(handler.records.isEmpty());
    }

    @Test
    void testSpecificPropertyOverridesGlobalProperty() {
        System.setProperty(GLOBAL_PROP, "warn");
        System.setProperty(PARSE_MEMBERS_PROP, "off");
        System.setProperty(SEARCH_ONE_PROP, "fine");

        PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");
        PartialResultExceptionLogger.logParseMembers(logger, "CN=John,DC=example,DC=com", ex);
        assertTrue(handler.records.isEmpty());

        PartialResultExceptionLogger.logSearchOne(logger, ex);
        assertEquals(1, handler.records.size());
        assertEquals(Level.FINE, handler.records.get(0).getLevel());
    }

    @Test
    void testInvalidPropertyValueLogsErrorOnceAndReconfiguresToWarn() {
        for (String invalid : List.of("invalid_mode", "off_once", "off_fine", "warn_fine_finer")) {
            handler.records.clear();
            System.setProperty(GLOBAL_PROP, invalid);
            PartialResultException ex = new PartialResultException("Unprocessed Continuation Reference(s)");

            PartialResultExceptionLogger.logSearchOne(logger, ex);
            assertEquals("warn", System.getProperty(GLOBAL_PROP));

            // Second occurrence uses the reconfigured 'warn' property without logging another SEVERE error
            PartialResultExceptionLogger.logSearchOne(logger, ex);

            assertEquals(3, handler.records.size());
            LogRecord errorRecord = handler.records.get(0);
            assertEquals(Level.SEVERE, errorRecord.getLevel());
            assertTrue(errorRecord.getMessage().contains("Invalid value '" + invalid + "' for system property '" + GLOBAL_PROP + "'"));
            assertTrue(errorRecord.getMessage().contains("Expected format '<level>[_<traceLevel>][_once]'"));
            assertTrue(errorRecord.getMessage().contains("Reconfiguring '" + GLOBAL_PROP + "' to 'warn'"));

            assertEquals(Level.WARNING, handler.records.get(1).getLevel());
            assertEquals(ex, handler.records.get(1).getThrown());
            assertEquals(Level.WARNING, handler.records.get(2).getLevel());
            assertEquals(ex, handler.records.get(2).getThrown());
        }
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
