package com.vivek.ztiam.scim;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Filter parsing and evaluation (RFC 7644 §3.4.2.2) without a Spring context.
 */
class ScimFilterTest {

    @Test
    void andBindsTighterThanOr() {
        ScimFilter filter = ScimFilter.parse(
                "userName eq \"alice\" or department eq \"Eng\" and active eq true");

        assertThat(filter.matches(Map.of("username", "alice", "department", "Finance", "active", false)::get))
                .as("the left-hand OR branch alone satisfies the filter")
                .isTrue();
        assertThat(filter.matches(Map.of("username", "bob", "department", "Eng", "active", true)::get))
                .as("both AND clauses must hold")
                .isTrue();
        assertThat(filter.matches(Map.of("username", "bob", "department", "Eng", "active", false)::get))
                .as("a false AND clause must not fall back to the OR branch")
                .isFalse();
    }

    @Test
    void comparisonsAreCaseInsensitiveAndMultiValued() {
        assertThat(ScimFilter.parse("userName eq \"ALICE\"")
                .matches(Map.of("username", "alice")::get)).isTrue();
        assertThat(ScimFilter.parse("roles.value eq \"admin\"")
                .matches(Map.of("roles.value", List.of("USER", "ADMIN"))::get)).isTrue();
        assertThat(ScimFilter.parse("displayName co \"lov\"").matches(
                Map.of("displayname", "Ada Lovelace")::get)).isTrue();
        assertThat(ScimFilter.parse("active eq true").matches(Map.of("active", true)::get)).isTrue();
    }

    @Test
    void presenceChecksRejectEmptyValues() {
        ScimFilter filter = ScimFilter.parse("department pr");
        assertThat(filter.matches(Map.of("department", "Platform")::get)).isTrue();
        assertThat(filter.matches(Map.of("department", "  ")::get)).isFalse();
        assertThat(filter.matches(Map.of()::get)).isFalse();
    }

    @Test
    void emptyFilterMatchesEverything() {
        assertThat(ScimFilter.parse(null).matches(Map.of()::get)).isTrue();
        assertThat(ScimFilter.parse("   ").matches(Map.of()::get)).isTrue();
    }

    @Test
    void unsupportedSyntaxIsRejectedAsInvalidFilter() {
        assertThatThrownBy(() -> ScimFilter.parse("userName zz \"x\""))
                .isInstanceOf(ScimException.class)
                .hasMessageContaining("Unsupported filter operator");
        assertThatThrownBy(() -> ScimFilter.parse("(userName eq \"x\")"))
                .isInstanceOf(ScimException.class)
                .hasMessageContaining("not supported");
        assertThatThrownBy(() -> ScimFilter.parse("userName eq"))
                .isInstanceOf(ScimException.class)
                .hasMessageContaining("Missing comparison value");
    }
}
