package com.vivek.ztiam.scim;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Parses the {@code Operations} array of a SCIM PATCH request (RFC 7644 §3.5.2).
 */
final class ScimPatch {

    private ScimPatch() {
    }

    static List<Map<String, Object>> operations(Map<String, Object> body) {
        Object raw = body.containsKey("Operations") ? body.get("Operations") : body.get("operations");
        List<Map<String, Object>> operations = new ArrayList<>();
        for (Object item : ScimValues.asList(raw)) {
            if (!(item instanceof Map<?, ?>)) {
                throw ScimException.invalidSyntax("Every PATCH operation must be an object.");
            }
            operations.add(ScimValues.asMap(item));
        }
        if (operations.isEmpty()) {
            throw ScimException.invalidSyntax("A PATCH request requires at least one operation.");
        }
        return operations;
    }

    enum Op {
        ADD, REPLACE, REMOVE;

        static Op parse(Map<String, Object> operation) {
            String op = ScimValues.text(operation.get("op"));
            if (op == null || op.isBlank()) {
                throw ScimException.invalidSyntax("Every PATCH operation requires an 'op'.");
            }
            return switch (op.trim().toLowerCase(Locale.ROOT)) {
                case "add" -> ADD;
                case "replace" -> REPLACE;
                case "remove" -> REMOVE;
                default -> throw ScimException.invalidSyntax("Unsupported PATCH op '" + op + "'.");
            };
        }
    }
}
