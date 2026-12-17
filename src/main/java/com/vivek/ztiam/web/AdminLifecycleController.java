package com.vivek.ztiam.web;

import com.vivek.ztiam.lifecycle.DemoScenarioService;
import com.vivek.ztiam.lifecycle.LifecycleRunSummary;
import com.vivek.ztiam.lifecycle.LifecycleService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Drives the HRIS synchronization (ADMIN by policy). The scheduled trigger arrives with the
 * reconciliation job in Phase 3; the same service also applies SCIM and JIT events.
 */
@RestController
@RequestMapping("/api/admin/lifecycle")
public class AdminLifecycleController {

    private static final long MAX_DEMO_DELAY_MS = 5000;

    private final LifecycleService lifecycle;
    private final DemoScenarioService scenario;

    public AdminLifecycleController(LifecycleService lifecycle, DemoScenarioService scenario) {
        this.lifecycle = lifecycle;
        this.scenario = scenario;
    }

    @PostMapping("/sync")
    public LifecycleRunSummary sync() {
        return lifecycle.sync();
    }

    /**
     * Replays the bundled joiner → mover → leaver feed step by step, pausing between events so an
     * observer can watch accounts appear, move and lose access. {@code stepDelayMs} defaults to
     * 1.2s and is clamped to 0–5000ms for tests and demos.
     */
    @PostMapping("/demo")
    public DemoScenarioService.ScenarioRun demo(
            @RequestParam(defaultValue = "1200") long stepDelayMs) {
        return scenario.run(Math.min(Math.max(stepDelayMs, 0L), MAX_DEMO_DELAY_MS));
    }
}
