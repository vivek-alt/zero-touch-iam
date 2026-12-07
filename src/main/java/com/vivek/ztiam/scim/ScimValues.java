package com.vivek.ztiam.scim;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Lenient accessors for the untyped JSON maps SCIM requests are bound to. SCIM payloads are
 * sparse and clients differ in which optional attributes they send, so every read has to
 * tolerate absence without a hand-written DTO per resource shape.
 */
final class ScimValues {

    private ScimValues() {
    }

    static Map<String, Object> newMap() {
        return new LinkedHashMap<>();
    }

    /** Builds an ordered map, skipping any entry whose value is null. */
    static Map<String, Object> nonNull(Object... keyValuePairs) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i + 1 < keyValuePairs.length; i += 2) {
            Object value = keyValuePairs[i + 1];
            if (value != null) {
                map.put((String) keyValuePairs[i], value);
            }
        }
        return map;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> asMap(Object value) {
        return value instanceof Map<?, ?> map ? (Map<String, Object>) map : Map.of();
    }

    static List<Object> asList(Object value) {
        if (value instanceof Collection<?> collection) {
            return new ArrayList<>(collection);
        }
        return value == null ? List.of() : List.of(value);
    }

    static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    static boolean hasText(Object value) {
        return value != null && !String.valueOf(value).isBlank();
    }

    static Boolean asBoolean(Object value) {
        if (value instanceof Boolean bool) {
            return bool;
        }
        if (value instanceof String string) {
            if ("true".equalsIgnoreCase(string)) {
                return true;
            }
            if ("false".equalsIgnoreCase(string)) {
                return false;
            }
        }
        return null;
    }

    static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value.trim();
            }
        }
        return null;
    }
}
