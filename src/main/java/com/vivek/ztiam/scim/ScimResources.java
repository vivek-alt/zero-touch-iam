package com.vivek.ztiam.scim;

import java.net.URI;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

/**
 * Helpers for the SCIM resource envelope: absolute {@code meta.location} values, the version
 * tokens used for ETag / {@code If-Match} optimistic concurrency, and response wrappers that
 * carry both.
 */
final class ScimResources {

    private ScimResources() {
    }

    static String location(String resourceType, Object id) {
        return ServletUriComponentsBuilder.fromCurrentContextPath()
                .path(ScimConstants.BASE_PATH)
                .pathSegment(resourceType, String.valueOf(id))
                .toUriString();
    }

    /**
     * Deterministic version token: last-modified millis plus a hash of the resource state, so two
     * updates landing inside the same millisecond still produce different ETags.
     */
    static String version(Instant lastModified, Object... state) {
        long millis = lastModified == null ? 0L : lastModified.toEpochMilli();
        return millis + "-" + Integer.toHexString(Objects.hash(state));
    }

    static String etag(String version) {
        return "\"" + version + "\"";
    }

    /** {@code If-Match} comparison; {@code *} matches any existing resource. */
    static boolean matchesVersion(String ifMatch, String version) {
        if (ifMatch == null || ifMatch.isBlank()) {
            return true;
        }
        String candidate = ifMatch.trim();
        if ("*".equals(candidate)) {
            return true;
        }
        if (candidate.startsWith("W/")) {
            candidate = candidate.substring(2);
        }
        if (candidate.length() >= 2 && candidate.startsWith("\"") && candidate.endsWith("\"")) {
            candidate = candidate.substring(1, candidate.length() - 1);
        }
        return candidate.equals(version);
    }

    static ResponseEntity<Map<String, Object>> ok(Map<String, Object> resource) {
        return withVersion(ResponseEntity.ok(), resource);
    }

    static ResponseEntity<Map<String, Object>> created(Map<String, Object> resource) {
        Object location = meta(resource, "location");
        ResponseEntity.BodyBuilder builder = location == null
                ? ResponseEntity.status(HttpStatus.CREATED)
                : ResponseEntity.created(URI.create(location.toString()));
        return withVersion(builder, resource);
    }

    private static ResponseEntity<Map<String, Object>> withVersion(ResponseEntity.BodyBuilder builder,
                                                                   Map<String, Object> resource) {
        Object version = meta(resource, "version");
        if (version != null) {
            builder.eTag(etag(String.valueOf(version)));
        }
        return builder.body(resource);
    }

    private static Object meta(Map<String, Object> resource, String name) {
        Object meta = resource.get("meta");
        return meta instanceof Map<?, ?> map ? map.get(name) : null;
    }
}
