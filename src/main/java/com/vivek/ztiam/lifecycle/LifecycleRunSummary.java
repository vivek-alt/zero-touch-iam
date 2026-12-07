package com.vivek.ztiam.lifecycle;

/** Result of one HRIS synchronization run. */
public record LifecycleRunSummary(int hired, int moved, int terminated, int skipped, int events) {
}
