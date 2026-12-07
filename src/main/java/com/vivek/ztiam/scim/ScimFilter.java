package com.vivek.ztiam.scim;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.function.Function;

/**
 * A parsed SCIM filter expression (RFC 7644 §3.4.2.2).
 *
 * <p>Supports the comparison operators {@code eq, ne, co, sw, ew, gt, ge, lt, le, pr} combined
 * with {@code and} / {@code or}, where {@code and} binds tighter. Parenthesised grouping and
 * value-path filters inside expressions are rejected with {@code invalidFilter} rather than
 * silently mis-evaluated.</p>
 */
public final class ScimFilter {

    private static final List<String> OPERATORS =
            List.of("eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le", "pr");

    /** OR of AND groups. An empty filter matches everything. */
    private final List<List<Clause>> groups;

    private ScimFilter(List<List<Clause>> groups) {
        this.groups = groups;
    }

    public static ScimFilter parse(String expression) {
        if (expression == null || expression.isBlank()) {
            return new ScimFilter(List.of());
        }
        try {
            return new ScimFilter(new Parser(tokenize(expression)).parse());
        } catch (IllegalArgumentException ex) {
            throw ScimException.invalidFilter(ex.getMessage());
        }
    }

    public boolean matches(Function<String, Object> attributeResolver) {
        if (groups.isEmpty()) {
            return true;
        }
        for (List<Clause> group : groups) {
            boolean groupMatches = true;
            for (Clause clause : group) {
                if (!clause.test(attributeResolver.apply(normalizePath(clause.attribute)))) {
                    groupMatches = false;
                    break;
                }
            }
            if (groupMatches) {
                return true;
            }
        }
        return false;
    }

    /** {@code urn:...:enterprise:2.0:User:department} and {@code department} name the same attribute. */
    private static String normalizePath(String path) {
        String prefix = ScimConstants.ENTERPRISE_USER_SCHEMA.toLowerCase(Locale.ROOT) + ":";
        String lower = path.toLowerCase(Locale.ROOT);
        return lower.startsWith(prefix) ? path.substring(prefix.length()) : path;
    }

    private record Clause(String attribute, String operator, String expected) {

        boolean test(Object raw) {
            List<Object> values = values(raw);
            return switch (operator) {
                case "pr" -> values.stream().anyMatch(Clause::present);
                case "eq" -> values.stream().anyMatch(value -> compare(value, expected) == 0);
                case "ne" -> values.stream().noneMatch(value -> compare(value, expected) == 0);
                case "co" -> values.stream().anyMatch(value -> text(value).contains(expected.toLowerCase(Locale.ROOT)));
                case "sw" -> values.stream().anyMatch(value -> text(value).startsWith(expected.toLowerCase(Locale.ROOT)));
                case "ew" -> values.stream().anyMatch(value -> text(value).endsWith(expected.toLowerCase(Locale.ROOT)));
                case "gt" -> values.stream().anyMatch(value -> compare(value, expected) > 0);
                case "ge" -> values.stream().anyMatch(value -> compare(value, expected) >= 0);
                case "lt" -> values.stream().anyMatch(value -> compare(value, expected) < 0);
                case "le" -> values.stream().anyMatch(value -> compare(value, expected) <= 0);
                default -> false;
            };
        }

        private static List<Object> values(Object raw) {
            if (raw == null) {
                return List.of();
            }
            if (raw instanceof Collection<?> collection) {
                return new ArrayList<>(collection);
            }
            return List.of(raw);
        }

        private static boolean present(Object value) {
            if (value == null) {
                return false;
            }
            if (value instanceof String string) {
                return !string.isBlank();
            }
            return !(value instanceof Collection<?> collection) || !collection.isEmpty();
        }

        private static String text(Object value) {
            return value == null ? "" : String.valueOf(value).toLowerCase(Locale.ROOT);
        }

        private static int compare(Object actual, String expected) {
            if (actual instanceof Number || actual instanceof Boolean) {
                BigDecimal left = decimal(String.valueOf(actual));
                BigDecimal right = decimal(expected);
                if (left != null && right != null) {
                    return left.compareTo(right);
                }
            }
            BigDecimal left = decimal(String.valueOf(actual));
            BigDecimal right = decimal(expected);
            if (left != null && right != null) {
                return left.compareTo(right);
            }
            return text(actual).compareTo(expected.toLowerCase(Locale.ROOT));
        }

        private static BigDecimal decimal(String value) {
            try {
                return new BigDecimal(value.trim());
            } catch (NumberFormatException ex) {
                return null;
            }
        }
    }

    // ------------------------------------------------------------- tokenizer

    private record Token(String text, boolean literal) {
    }

    private static List<Token> tokenize(String expression) {
        List<Token> tokens = new ArrayList<>();
        int index = 0;
        while (index < expression.length()) {
            char current = expression.charAt(index);
            if (Character.isWhitespace(current)) {
                index++;
                continue;
            }
            if (current == '"') {
                StringBuilder literal = new StringBuilder();
                index++;
                boolean closed = false;
                while (index < expression.length()) {
                    char character = expression.charAt(index++);
                    if (character == '\\' && index < expression.length()) {
                        literal.append(expression.charAt(index++));
                    } else if (character == '"') {
                        closed = true;
                        break;
                    } else {
                        literal.append(character);
                    }
                }
                if (!closed) {
                    throw new IllegalArgumentException("Unterminated string literal in filter.");
                }
                tokens.add(new Token(literal.toString(), true));
                continue;
            }
            if (current == '(' || current == ')' || current == '[' || current == ']') {
                throw new IllegalArgumentException(
                        "Parentheses and value paths are not supported in filters.");
            }
            int start = index;
            while (index < expression.length()
                    && !Character.isWhitespace(expression.charAt(index))
                    && "()[]".indexOf(expression.charAt(index)) < 0) {
                index++;
            }
            tokens.add(new Token(expression.substring(start, index), false));
        }
        if (tokens.isEmpty()) {
            throw new IllegalArgumentException("Filter is empty.");
        }
        return tokens;
    }

    // ---------------------------------------------------------------- parser

    private static final class Parser {

        private final List<Token> tokens;
        private int index;

        private Parser(List<Token> tokens) {
            this.tokens = tokens;
        }

        private List<List<Clause>> parse() {
            List<List<Clause>> groups = new ArrayList<>();
            List<Clause> current = new ArrayList<>();
            current.add(clause());
            while (index < tokens.size()) {
                String keyword = nextKeyword("'and' or 'or'");
                if ("and".equals(keyword)) {
                    current.add(clause());
                } else if ("or".equals(keyword)) {
                    groups.add(current);
                    current = new ArrayList<>();
                    current.add(clause());
                } else {
                    throw new IllegalArgumentException(
                            "Expected 'and' or 'or' but found '" + keyword + "'.");
                }
            }
            groups.add(current);
            return groups;
        }

        private Clause clause() {
            String attribute = nextKeyword("an attribute name");
            String operator = nextKeyword("a comparison operator");
            if (!OPERATORS.contains(operator)) {
                throw new IllegalArgumentException("Unsupported filter operator '" + operator + "'.");
            }
            if ("pr".equals(operator)) {
                return new Clause(attribute, operator, null);
            }
            if (index >= tokens.size()) {
                throw new IllegalArgumentException(
                        "Missing comparison value for '" + attribute + " " + operator + "'.");
            }
            Token value = tokens.get(index++);
            return new Clause(attribute, operator, value.text());
        }

        private String nextKeyword(String expected) {
            if (index >= tokens.size()) {
                throw new IllegalArgumentException("Filter ended unexpectedly; expected " + expected + ".");
            }
            Token token = tokens.get(index++);
            if (token.literal()) {
                throw new IllegalArgumentException("Expected " + expected + " but found a string literal.");
            }
            return token.text().toLowerCase(Locale.ROOT);
        }
    }
}
