package io.seswar.warrant.identity;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * SSH 공개키 → 지문. OpenSSH {@code ssh-keygen -lf} 와 같은 {@code SHA256:<base64, = 없음>} 이다 —
 * 노드의 pam_warrant 가 세션에서 뽑는 지문과 이 형식으로 맞춰 본다.
 */
final class SshKeys {

    static final Pattern FINGERPRINT = Pattern.compile("^SHA256:[A-Za-z0-9+/]{43}$");
    static final Set<String> TYPES = Set.of("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com");

    private SshKeys() {
    }

    /** A public key line ({@code type base64 [comment]}) or a {@code SHA256:} fingerprint. IllegalArgumentException otherwise. */
    static String fingerprint(String input) {
        String in = input == null ? "" : input.trim();
        if (in.startsWith("SHA256:")) {
            if (!FINGERPRINT.matcher(in).matches()) {
                throw new IllegalArgumentException("fingerprint is not SHA256:<43 base64 chars>");
            }
            return in;
        }
        String[] parts = in.split("\\s+");
        if (parts.length < 2 || !TYPES.contains(parts[0])) {
            throw new IllegalArgumentException("paste a public key line such as: ssh-ed25519 AAAA... you@host");
        }
        byte[] blob;
        try {
            blob = Base64.getDecoder().decode(parts[1]);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("public key is not valid base64");
        }
        // The blob starts with its own type name; a mismatch means the line was cut or mixed up.
        ByteBuffer b = ByteBuffer.wrap(blob);
        if (blob.length < 4 || b.getInt() != parts[0].length() || blob.length < 4 + parts[0].length()
                || !new String(blob, 4, parts[0].length(), StandardCharsets.US_ASCII).equals(parts[0])) {
            throw new IllegalArgumentException("public key does not match its type " + parts[0]);
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(blob);
            return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
