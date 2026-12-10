package com.vivek.ztiam.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import org.junit.jupiter.api.Test;

/**
 * RFC 6238 Appendix B vectors and base32 round-tripping.
 */
class TotpTest {

    /** ASCII "12345678901234567890", base32-encoded. */
    private static final String RFC_SECRET = Totp.base32Encode("12345678901234567890".getBytes());

    @Test
    void matchesTheRfc6238Sha1Vectors() {
        assertThat(Totp.code(RFC_SECRET, 59L / 30L, 8)).isEqualTo("94287082");
        assertThat(Totp.code(RFC_SECRET, 1111111109L / 30L, 8)).isEqualTo("07081804");
        assertThat(Totp.code(RFC_SECRET, 1111111111L / 30L, 8)).isEqualTo("14050471");
        assertThat(Totp.code(RFC_SECRET, 1234567890L / 30L, 8)).isEqualTo("89005924");
        assertThat(Totp.code(RFC_SECRET, 2000000000L / 30L, 8)).isEqualTo("69279037");
        assertThat(Totp.code(RFC_SECRET, 20000000000L / 30L, 8)).isEqualTo("65353130");
    }

    @Test
    void stepIsSecondsDividedByPeriod() {
        assertThat(Totp.step(Instant.ofEpochSecond(59), 30)).isEqualTo(1);
        assertThat(Totp.step(Instant.ofEpochSecond(60), 30)).isEqualTo(2);
        assertThat(Totp.step(Instant.ofEpochSecond(1234567890), 30)).isEqualTo(41152263);
    }

    @Test
    void generatedSecretsRoundTripThroughBase32() {
        String secret = Totp.generateSecret();
        assertThat(secret).matches("[A-Z2-7]{32}");
        assertThat(Totp.base32Encode(Totp.base32Decode(secret))).isEqualTo(secret);
    }

    @Test
    void codesAreZeroPaddedAndRejectMalformedSecrets() {
        assertThat(Totp.code(RFC_SECRET, 59L / 30L, 8)).hasSize(8);
        assertThatThrownBy(() -> Totp.base32Decode("not base32!"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void comparisonTrimsAndRejectsNull() {
        assertThat(Totp.matches("123456", " 123456 ")).isTrue();
        assertThat(Totp.matches("123456", "123457")).isFalse();
        assertThat(Totp.matches("123456", null)).isFalse();
    }
}
