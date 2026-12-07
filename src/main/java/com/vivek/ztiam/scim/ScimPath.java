package com.vivek.ztiam.scim;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A PATCH {@code path}, optionally carrying a {@code value eq "..."} filter
 * (RFC 7644 §3.5.2), for example {@code members[value eq "3f1c..."]}.
 */
record ScimPath(String name, String filterValue) {

    private static final Pattern QUOTED_VALUE_FILTER = Pattern.compile("(?i)^value\\s+eq\\s+\"([^\"]*)\"$");
    private static final Pattern BARE_VALUE_FILTER = Pattern.compile("(?i)^value\\s+eq\\s+(\\S+)$");

    static ScimPath parse(String path) {
        String trimmed = path.trim();
        int bracket = trimmed.indexOf('[');
        if (bracket < 0) {
            return new ScimPath(trimmed.toLowerCase(Locale.ROOT), null);
        }
        int end = trimmed.lastIndexOf(']');
        if (end < bracket) {
            throw ScimException.invalidSyntax("Unbalanced value path in '" + path + "'.");
        }
        String name = trimmed.substring(0, bracket).trim().toLowerCase(Locale.ROOT);
        String filter = trimmed.substring(bracket + 1, end).trim();
        Matcher quoted = QUOTED_VALUE_FILTER.matcher(filter);
        if (quoted.matches()) {
            return new ScimPath(name, quoted.group(1));
        }
        Matcher bare = BARE_VALUE_FILTER.matcher(filter);
        if (bare.matches()) {
            return new ScimPath(name, bare.group(1));
        }
        throw ScimException.invalidSyntax(
                "Only 'value eq \"...\"' path filters are supported, found '" + filter + "'.");
    }
}
