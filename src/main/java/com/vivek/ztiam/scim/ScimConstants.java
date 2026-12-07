package com.vivek.ztiam.scim;

/**
 * SCIM 2.0 (RFC 7643/7644) schema and media type identifiers.
 */
public final class ScimConstants {

    /** SCIM resources are served as {@code application/scim+json} (RFC 7644 §3.1). */
    public static final String MEDIA_TYPE = "application/scim+json";

    public static final String USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
    public static final String GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
    public static final String ENTERPRISE_USER_SCHEMA =
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
    public static final String SERVICE_PROVIDER_CONFIG_SCHEMA =
            "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
    public static final String SCHEMA_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Schema";
    public static final String RESOURCE_TYPE_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
    public static final String LIST_RESPONSE = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
    public static final String PATCH_OP = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
    public static final String ERROR = "urn:ietf:params:scim:api:messages:2.0:Error";

    /** Base path every SCIM endpoint lives under. */
    public static final String BASE_PATH = "/scim/v2";

    private ScimConstants() {
    }
}
