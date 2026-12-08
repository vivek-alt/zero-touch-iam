package com.vivek.ztiam.audit;

/**
 * Canonical audit action names. Kept as constants (not an enum) so downstream consumers
 * receive stable strings and new actions can be added without a migration.
 */
public final class AuditActions {

    public static final String USER_CREATE = "USER_CREATE";
    public static final String USER_UPDATE = "USER_UPDATE";
    public static final String USER_PASSWORD_RESET = "USER_PASSWORD_RESET";
    public static final String USER_DISABLE = "USER_DISABLE";
    public static final String USER_ENABLE = "USER_ENABLE";
    public static final String USER_DELETE = "USER_DELETE";
    public static final String USER_ROLES_UPDATE = "USER_ROLES_UPDATE";

    public static final String ROLE_CREATE = "ROLE_CREATE";

    public static final String GROUP_CREATE = "GROUP_CREATE";
    public static final String GROUP_MEMBER_ADD = "GROUP_MEMBER_ADD";
    public static final String GROUP_MEMBER_REMOVE = "GROUP_MEMBER_REMOVE";

    public static final String BOOTSTRAP_SEED = "BOOTSTRAP_SEED";

    public static final String HR_HIRE = "HR_HIRE";
    public static final String HR_MOVE = "HR_MOVE";
    public static final String HR_TERMINATION = "HR_TERMINATION";

    public static final String SSO_JIT_PROVISION = "SSO_JIT_PROVISION";
    public static final String SSO_LINK = "SSO_LINK";
    public static final String SSO_LOGIN = "SSO_LOGIN";

    private AuditActions() {
    }
}
