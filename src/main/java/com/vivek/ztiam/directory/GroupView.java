package com.vivek.ztiam.directory;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Public representation of a directory group and its members. */
public record GroupView(UUID id, String name, String description, List<MemberView> members,
                        int memberCount, Instant createdAt) {

    public record MemberView(UUID id, String username, String displayName) {
    }
}
