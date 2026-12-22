package tw.nekomimi.nekogram.session;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

import org.junit.Test;

import java.nio.ByteBuffer;
import java.util.Base64;

public class TelethonSessionTest {

    private static byte[] buildRaw(int dcId, byte[] ip, int port, int fill) {
        ByteBuffer buffer = ByteBuffer.allocate(1 + ip.length + 2 + 256);
        buffer.put((byte) dcId);
        buffer.put(ip);
        buffer.putShort((short) port);
        byte[] key = new byte[256];
        for (int i = 0; i < key.length; i++) {
            key[i] = (byte) (fill + i);
        }
        buffer.put(key);
        return buffer.array();
    }

    @Test
    public void parseIpv4Session() {
        byte[] ip = {(byte) 149, (byte) 154, (byte) 167, 51};
        byte[] raw = buildRaw(2, ip, 443, 1);
        String encoded = Base64.getUrlEncoder().encodeToString(raw);

        TelethonSession.SessionData data = TelethonSession.parse(encoded);
        assertEquals(2, data.dcId());
        assertEquals(443, data.port());
        assertArrayEquals(ip, data.ipAddress());
        assertEquals(256, data.authKey().length);
        assertEquals(raw[7] & 0xFF, data.authKey()[0] & 0xFF);
    }

    @Test
    public void parseTelethonVersionPrefixedSession() {
        byte[] raw = buildRaw(1, new byte[]{(byte) 149, (byte) 154, (byte) 170, 44}, 443, 3);
        String telethonString = "1" + Base64.getUrlEncoder().encodeToString(raw);
        assertEquals(353, telethonString.length());

        TelethonSession.SessionData data = TelethonSession.parse(telethonString);
        assertEquals(1, data.dcId());
        assertEquals(443, data.port());
        assertEquals(raw[7] & 0xFF, data.authKey()[0] & 0xFF);
    }

    @Test
    public void parseWithoutPaddingAndWrapped() {
        byte[] raw = buildRaw(4, new byte[]{91, 108, 56, (byte) 153}, 80, 5);
        String encoded = Base64.getUrlEncoder().encodeToString(raw).replace("=", "");
        TelethonSession.SessionData data = TelethonSession.parse("  StringSession(\"" + encoded + "\") \n");
        assertEquals(4, data.dcId());
        assertEquals(80, data.port());
    }

    @Test
    public void parseIpv6Session() {
        byte[] ip = new byte[16];
        ip[0] = 0x20;
        ip[1] = 0x01;
        byte[] raw = buildRaw(1, ip, 443, 9);
        TelethonSession.SessionData data = TelethonSession.parse(Base64.getUrlEncoder().encodeToString(raw));
        assertEquals(1, data.dcId());
        assertArrayEquals(ip, data.ipAddress());
    }

    @Test
    public void rejectsInvalidInputs() {
        String[] bad = {
                null,
                "",
                "not base64!!!",
                Base64.getUrlEncoder().encodeToString(new byte[100]),
                Base64.getUrlEncoder().encodeToString(buildRaw(0, new byte[4], 443, 1)),
                Base64.getUrlEncoder().encodeToString(buildRaw(2, new byte[4], 0, 1))
        };
        for (String input : bad) {
            try {
                TelethonSession.parse(input);
                fail("Expected IllegalArgumentException for: " + input);
            } catch (IllegalArgumentException expected) {
                // expected
            }
        }
    }
}
