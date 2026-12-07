package com.vivek.ztiam.lifecycle;

import java.util.List;

/**
 * Source of truth for the employee lifecycle. Implementations may poll an HRIS API, consume a
 * webhook queue, or replay a bundled fixture.
 */
public interface HrConnector {

    List<HrEvent> fetchEvents();
}
