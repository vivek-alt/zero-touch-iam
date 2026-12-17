package com.vivek.ztiam.lifecycle;

import com.vivek.ztiam.directory.DirectoryService;
import com.vivek.ztiam.user.User;
import com.vivek.ztiam.user.UserRepository;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.springframework.stereotype.Service;

/**
 * Runs the bundled joiner → mover → leaver scenario one step at a time so each committed change is
 * observable while it happens (poll the users or audit API between steps).
 *
 * <p>Replayable: the two demo employees are removed first, but only when the account still matches
 * the demo feed (same employee number <em>and</em> username), so pointing this at a real directory
 * cannot delete a colleague who happens to share the number.</p>
 */
@Service
public class DemoScenarioService {

    private static final Set<String> DEMO_USERNAMES = Set.of("priya.sharma", "arjun.rao");

    private final LifecycleService lifecycle;
    private final HrConnector hrConnector;
    private final UserRepository users;
    private final DirectoryService directory;

    public DemoScenarioService(LifecycleService lifecycle, HrConnector hrConnector,
                               UserRepository users, DirectoryService directory) {
        this.lifecycle = lifecycle;
        this.hrConnector = hrConnector;
        this.users = users;
        this.directory = directory;
    }

    public record ScenarioStep(int step, String type, String employeeNumber, String username,
                               String department, String outcome, Instant at) {
    }

    public record ScenarioRun(List<ScenarioStep> timeline, int hired, int moved, int terminated,
                              int skipped, long durationMs) {
    }

    public ScenarioRun run(long stepDelayMs) {
        long started = System.currentTimeMillis();
        resetDemoAccounts();

        List<HrEvent> feed = hrConnector.fetchEvents();
        List<ScenarioStep> timeline = new ArrayList<>();
        int hired = 0;
        int moved = 0;
        int terminated = 0;
        int skipped = 0;
        int step = 0;

        for (HrEvent event : feed) {
            // The demo must never rewrite an unrelated account that happens to share an employee
            // number with the feed; such events are reported as skipped instead.
            LifecycleService.Outcome outcome = conflictsWithAnotherAccount(event)
                    ? LifecycleService.Outcome.SKIPPED
                    : lifecycle.applyEvent(event);
            switch (outcome) {
                case HIRED -> hired++;
                case MOVED -> moved++;
                case TERMINATED -> terminated++;
                case SKIPPED -> skipped++;
            }
            timeline.add(new ScenarioStep(++step, event.type().name(), event.employeeNumber(),
                    event.username(), event.department(), outcome.name(), Instant.now()));
            if (stepDelayMs > 0 && step < feed.size()) {
                pause(stepDelayMs);
            }
        }
        return new ScenarioRun(timeline, hired, moved, terminated, skipped,
                System.currentTimeMillis() - started);
    }

    /** True when the employee number already belongs to an account that is not the demo identity. */
    private boolean conflictsWithAnotherAccount(HrEvent event) {
        return users.findByEmployeeNumber(event.employeeNumber())
                .filter(existing -> !existing.getUsername().equals(event.username()))
                .isPresent();
    }

    /** Removes the two demo employees so the scenario can be run again from scratch. */
    public void resetDemoAccounts() {
        for (HrEvent event : hrConnector.fetchEvents()) {
            if (!DEMO_USERNAMES.contains(event.username())) {
                continue;
            }
            Optional<User> existing = users.findByEmployeeNumber(event.employeeNumber());
            if (existing.isPresent() && existing.get().getUsername().equals(event.username())) {
                directory.deleteUser(existing.get().getId());
            }
        }
    }

    private static void pause(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Demo run interrupted", ex);
        }
    }
}
