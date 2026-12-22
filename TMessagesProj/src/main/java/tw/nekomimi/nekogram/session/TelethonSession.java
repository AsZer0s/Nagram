package tw.nekomimi.nekogram.session;

import java.util.Base64;

/**
 * Parser for Telethon StringSession credentials.
 * Binary layout (big endian):
 *   dcId (1 byte) + IP (4 bytes IPv4 or 16 bytes IPv6) + port (2 bytes) + authKey (256 bytes)
 */
public class TelethonSession {

    public static final int IPV4_BYTE_LENGTH = 1 + 4 + 2 + 256;
    public static final int IPV6_BYTE_LENGTH = 1 + 16 + 2 + 256;

    public static SessionData parse(String input) {
        if (input == null) {
            throw new IllegalArgumentException("Session string is empty");
        }
        String text = input.trim();
        if (text.startsWith("StringSession(") && text.endsWith(")")) {
            text = text.substring("StringSession(".length(), text.length() - 1).trim();
        }
        if (text.length() >= 2 && ((text.startsWith("'") && text.endsWith("'")) || (text.startsWith("\"") && text.endsWith("\"")))) {
            text = text.substring(1, text.length() - 1).trim();
        }
        StringBuilder compact = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!Character.isWhitespace(c)) {
                compact.append(c);
            }
        }
        String b64 = compact.toString().replace('+', '-').replace('/', '_');
        if (b64.startsWith("1") && b64.length() > 1) {
            try {
                return decodeSession(b64.substring(1));
            } catch (IllegalArgumentException ignored) {
                // Fall through to unprefixed decoding
            }
        }
        return decodeSession(b64);
    }

    private static SessionData decodeSession(String b64) {
        while (b64.endsWith("=")) {
            b64 = b64.substring(0, b64.length() - 1);
        }
        if (b64.isEmpty() || b64.length() % 4 == 1) {
            throw new IllegalArgumentException("Invalid base64 length");
        }
        int remainder = b64.length() % 4;
        if (remainder != 0) {
            StringBuilder padded = new StringBuilder(b64);
            for (int i = remainder; i < 4; i++) {
                padded.append('=');
            }
            b64 = padded.toString();
        }

        byte[] raw;
        try {
            raw = Base64.getUrlDecoder().decode(b64);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid base64 session string", e);
        }

        int ipLength;
        if (raw.length == IPV4_BYTE_LENGTH) {
            ipLength = 4;
        } else if (raw.length == IPV6_BYTE_LENGTH) {
            ipLength = 16;
        } else {
            throw new IllegalArgumentException("Invalid session byte length: " + raw.length);
        }

        int dcId = raw[0] & 0xFF;
        if (dcId == 0) {
            throw new IllegalArgumentException("Invalid DC id");
        }

        byte[] ipAddress = new byte[ipLength];
        System.arraycopy(raw, 1, ipAddress, 0, ipLength);
        int offset = 1 + ipLength;
        int port = ((raw[offset] & 0xFF) << 8) | (raw[offset + 1] & 0xFF);
        if (port == 0) {
            throw new IllegalArgumentException("Invalid port");
        }

        byte[] authKey = new byte[256];
        System.arraycopy(raw, offset + 2, authKey, 0, 256);
        boolean allZero = true;
        for (byte b : authKey) {
            if (b != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero) {
            throw new IllegalArgumentException("Empty auth key");
        }

        return new SessionData(dcId, ipAddress, port, authKey);
    }

    public static class SessionData {
        private final int dcId;
        private final byte[] ipAddress;
        private final int port;
        private final byte[] authKey;

        public SessionData(int dcId, byte[] ipAddress, int port, byte[] authKey) {
            this.dcId = dcId;
            this.ipAddress = ipAddress;
            this.port = port;
            this.authKey = authKey;
        }

        public int dcId() {
            return dcId;
        }

        public byte[] ipAddress() {
            return ipAddress;
        }

        public int port() {
            return port;
        }

        public byte[] authKey() {
            return authKey;
        }
    }
}
