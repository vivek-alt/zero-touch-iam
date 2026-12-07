package com.vivek.ztiam.lifecycle;

/**
 * A normalized HRIS record. Real connectors (Workday, BambooHR) map their payloads onto this shape.
 */
public record HrEvent(HrEventType type, String employeeNumber, String username, String email,
                      String displayName, String department) {
}
