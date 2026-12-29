package hudson.plugins.active_directory;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.junit.jupiter.api.Assertions.assertEquals;

import hudson.security.SecurityRealm;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.jvnet.hudson.test.Issue;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.springframework.security.core.userdetails.UserDetails;

/**
 * Looks up a user without any group, on a server that adds a continuation reference to the results of each subtree
 * search. Active Directory does this if the search starts at the root of the domain.
 */
@WithJenkins
class GroupLookupPartialResultTest {

    private static final String USER_DN = "CN=jdoe,DC=test,DC=local";
    private static final String MATCHING_RULE_IN_CHAIN = "1.2.840.113556.1.4.1941";

    private static final int SEQUENCE = 0x30;
    private static final int SET = 0x31;
    private static final int INTEGER = 0x02;
    private static final int OCTET_STRING = 0x04;
    private static final int ENUMERATED = 0x0a;
    private static final int BIND_REQUEST = 0x60;
    private static final int BIND_RESPONSE = 0x61;
    private static final int UNBIND_REQUEST = 0x42;
    private static final int ABANDON_REQUEST = 0x50;
    private static final int SEARCH_REQUEST = 0x63;
    private static final int SEARCH_RESULT_ENTRY = 0x64;
    private static final int SEARCH_RESULT_DONE = 0x65;
    private static final int SEARCH_RESULT_REFERENCE = 0x73;

    private ServerSocket ldapServer;

    @BeforeEach
    void startLdapServer() throws IOException {
        ldapServer = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        startThread(this::acceptConnections);
    }

    @AfterEach
    void stopLdapServer() throws IOException {
        ldapServer.close();
    }

    @Issue("JENKINS-42687")
    @ParameterizedTest
    @EnumSource(GroupLookupStrategy.class)
    void userWithoutGroupsIsFound(GroupLookupStrategy strategy, JenkinsRule j) {
        ActiveDirectoryDomain domain = new ActiveDirectoryDomain(
                "test.local", "127.0.0.1:" + ldapServer.getLocalPort(), null, "CN=admin,DC=test,DC=local", "password");
        ActiveDirectorySecurityRealm realm = new ActiveDirectorySecurityRealm(
                null, Collections.singletonList(domain), null, null, null, null, strategy, false, true, null, false,
                null, false);
        j.jenkins.setSecurityRealm(realm);

        UserDetails user = realm.loadUserByUsername2("jdoe");

        assertEquals("jdoe", user.getUsername());
        assertThat(user.getAuthorities(), contains(SecurityRealm.AUTHENTICATED_AUTHORITY2));
    }

    private static void startThread(Runnable task) {
        Thread thread = new Thread(task, "Fake LDAP server");
        thread.setDaemon(true);
        thread.start();
    }

    private void acceptConnections() {
        while (!ldapServer.isClosed()) {
            try {
                Socket client = ldapServer.accept();
                startThread(() -> handleConnection(client));
            } catch (IOException ignored) {
                // The test is over
            }
        }
    }

    private static void handleConnection(Socket client) {
        try (client) {
            handleRequests(new DataInputStream(client.getInputStream()), client.getOutputStream());
        } catch (IOException ignored) {
            // The client has closed the connection
        }
    }

    private static void handleRequests(DataInputStream in, OutputStream out) throws IOException {
        while (true) {
            in.readUnsignedByte(); // SEQUENCE
            byte[] message = in.readNBytes(readLength(in));
            int messageIdLength = message[1];
            byte[] messageId = ber(INTEGER, Arrays.copyOfRange(message, 2, 2 + messageIdLength));
            int operation = message[2 + messageIdLength] & 0xff;
            if (operation == BIND_REQUEST) {
                out.write(ber(SEQUENCE, messageId, success(BIND_RESPONSE)));
            } else if (operation == SEARCH_REQUEST) {
                if (!new String(message, StandardCharsets.ISO_8859_1).contains(MATCHING_RULE_IN_CHAIN)) {
                    out.write(ber(SEQUENCE, messageId, userEntry()));
                }
                out.write(ber(SEQUENCE, messageId, ber(SEARCH_RESULT_REFERENCE,
                        string("ldap://DomainDnsZones.test.local/DC=DomainDnsZones,DC=test,DC=local"))));
                out.write(ber(SEQUENCE, messageId, success(SEARCH_RESULT_DONE)));
            } else if (operation == UNBIND_REQUEST) {
                return;
            } else if (operation != ABANDON_REQUEST) {
                // The client abandons a search if it does not need the remaining results. This has no response.
                throw new IOException("Unexpected operation " + operation);
            }
            out.flush();
        }
    }

    private static int readLength(DataInputStream in) throws IOException {
        int length = in.readUnsignedByte();
        if (length < 0x80) {
            return length;
        }
        int result = 0;
        for (int i = 0; i < (length & 0x7f); i++) {
            result = result << 8 | in.readUnsignedByte();
        }
        return result;
    }

    private static byte[] userEntry() {
        return ber(SEARCH_RESULT_ENTRY, string(USER_DN),
                ber(SEQUENCE, ber(SEQUENCE, string("cn"), ber(SET, string("jdoe")))));
    }

    private static byte[] success(int operation) {
        return ber(operation, ber(ENUMERATED, new byte[] {0}), string(""), string(""));
    }

    private static byte[] string(String value) {
        return ber(OCTET_STRING, value.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] ber(int tag, byte[]... contents) {
        ByteArrayOutputStream value = new ByteArrayOutputStream();
        for (byte[] content : contents) {
            value.writeBytes(content);
        }
        if (value.size() >= 0x80) {
            throw new IllegalArgumentException("Only the short form of the length is supported");
        }
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        result.write(tag);
        result.write(value.size());
        result.writeBytes(value.toByteArray());
        return result.toByteArray();
    }
}
