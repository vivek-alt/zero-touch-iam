package com.vivek.ztiam.scim;

import java.util.List;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * SCIM discovery endpoints (RFC 7644 §4): what the server supports, which schemas it implements,
 * and which resource types it exposes. IdPs call these before provisioning.
 */
@RestController
@RequestMapping(path = ScimConstants.BASE_PATH, produces = ScimConstants.MEDIA_TYPE)
public class ScimDiscoveryController {

    @GetMapping("/ServiceProviderConfig")
    public Map<String, Object> serviceProviderConfig() {
        Map<String, Object> config = ScimValues.newMap();
        config.put("schemas", List.of(ScimConstants.SERVICE_PROVIDER_CONFIG_SCHEMA));
        config.put("documentationUri", "https://github.com/vivek-alt/zero-touch-iam");
        config.put("patch", Map.of("supported", true));
        config.put("bulk", Map.of("supported", false, "maxOperations", 0, "maxPayloadSize", 0));
        config.put("filter", Map.of("supported", true, "maxResults", 200));
        config.put("changePassword", Map.of("supported", false));
        config.put("sort", Map.of("supported", false));
        config.put("etag", Map.of("supported", true));
        config.put("authenticationSchemes", List.of(ScimValues.nonNull(
                "type", "oauthbearertoken",
                "name", "OAuth Bearer Token",
                "description", "Static bearer token issued by the administrator (ZT_IAM_SCIM_TOKEN).",
                "specUri", "https://www.rfc-editor.org/info/rfc6750",
                "primary", Boolean.TRUE)));
        return config;
    }

    @GetMapping("/Schemas")
    public Map<String, Object> schemas() {
        return listResponse(List.of(userSchema(), groupSchema(), enterpriseUserSchema()));
    }

    @GetMapping("/Schemas/{id}")
    public ResponseEntity<Map<String, Object>> schema(@PathVariable String id) {
        Map<String, Object> schema = switch (id) {
            case ScimConstants.USER_SCHEMA -> userSchema();
            case ScimConstants.GROUP_SCHEMA -> groupSchema();
            case ScimConstants.ENTERPRISE_USER_SCHEMA -> enterpriseUserSchema();
            default -> throw ScimException.notFound("No schema '" + id + "' is served by this instance.");
        };
        return ResponseEntity.ok(schema);
    }

    @GetMapping("/ResourceTypes")
    public Map<String, Object> resourceTypes() {
        return listResponse(List.of(
                resourceType("User", "/Users", ScimConstants.USER_SCHEMA,
                        "User Account", List.of(ScimConstants.ENTERPRISE_USER_SCHEMA)),
                resourceType("Group", "/Groups", ScimConstants.GROUP_SCHEMA,
                        "Group", List.of())));
    }

    // ---------------------------------------------------------------- schemas

    private static Map<String, Object> userSchema() {
        return schema(ScimConstants.USER_SCHEMA, "User", "User Account", List.of(
                attribute("userName", "string", false, true, "readWrite"),
                attribute("name", "complex", false, false, "readWrite",
                        List.of(attribute("formatted", "string", false, false, "readWrite"))),
                attribute("displayName", "string", false, false, "readWrite"),
                attribute("emails", "complex", true, true, "readWrite", List.of(
                        attribute("value", "string", false, true, "readWrite"),
                        attribute("type", "string", false, false, "readWrite"),
                        attribute("primary", "boolean", false, false, "readWrite"))),
                attribute("active", "boolean", false, false, "readWrite"),
                attribute("externalId", "string", false, false, "readWrite"),
                attribute("roles", "complex", true, false, "readOnly", List.of(
                        attribute("value", "string", false, false, "readOnly"),
                        attribute("display", "string", false, false, "readOnly"),
                        attribute("type", "string", false, false, "readOnly")))));
    }

    private static Map<String, Object> groupSchema() {
        return schema(ScimConstants.GROUP_SCHEMA, "Group", "Group", List.of(
                attribute("displayName", "string", false, true, "readWrite"),
                attribute("members", "complex", true, false, "readWrite", List.of(
                        attribute("value", "string", false, true, "readWrite"),
                        attribute("display", "string", false, false, "readOnly"),
                        attribute("$ref", "reference", false, false, "readOnly")))));
    }

    private static Map<String, Object> enterpriseUserSchema() {
        return schema(ScimConstants.ENTERPRISE_USER_SCHEMA, "EnterpriseUser",
                "Enterprise User extension", List.of(
                        attribute("employeeNumber", "string", false, false, "readWrite"),
                        attribute("department", "string", false, false, "readWrite")));
    }

    private static Map<String, Object> schema(String id, String name, String description,
                                              List<Map<String, Object>> attributes) {
        return ScimValues.nonNull(
                "schemas", List.of(ScimConstants.SCHEMA_SCHEMA),
                "id", id,
                "name", name,
                "description", description,
                "attributes", attributes,
                "meta", ScimValues.nonNull(
                        "resourceType", "Schema",
                        "location", ScimResources.location("Schemas", id)));
    }

    private static Map<String, Object> attribute(String name, String type, boolean multiValued,
                                                 boolean required, String mutability) {
        return attribute(name, type, multiValued, required, mutability, null);
    }

    private static Map<String, Object> attribute(String name, String type, boolean multiValued,
                                                 boolean required, String mutability,
                                                 List<Map<String, Object>> subAttributes) {
        Map<String, Object> attribute = ScimValues.nonNull(
                "name", name,
                "type", type,
                "multiValued", multiValued,
                "required", required,
                "caseExact", false,
                "mutability", mutability,
                "returned", "default",
                "uniqueness", "none",
                "subAttributes", subAttributes);
        return attribute;
    }

    private static Map<String, Object> resourceType(String name, String endpoint, String schema,
                                                    String description, List<String> schemaExtensions) {
        return ScimValues.nonNull(
                "schemas", List.of(ScimConstants.RESOURCE_TYPE_SCHEMA),
                "id", name,
                "name", name,
                "endpoint", endpoint,
                "description", description,
                "schema", schema,
                "schemaExtensions", schemaExtensions.isEmpty() ? null : List.of(Map.of(
                        "schema", schemaExtensions.get(0), "required", false)),
                "meta", ScimValues.nonNull(
                        "resourceType", "ResourceType",
                        "location", ScimResources.location("ResourceTypes", name)));
    }

    private static Map<String, Object> listResponse(List<Map<String, Object>> resources) {
        Map<String, Object> body = ScimValues.newMap();
        body.put("schemas", List.of(ScimConstants.LIST_RESPONSE));
        body.put("totalResults", resources.size());
        body.put("itemsPerPage", resources.size());
        body.put("startIndex", 1);
        body.put("Resources", resources);
        return body;
    }
}
