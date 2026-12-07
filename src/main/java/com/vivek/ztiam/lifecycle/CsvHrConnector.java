package com.vivek.ztiam.lifecycle;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

/**
 * Bundled demo HRIS: replays {@code demo/hr-events.csv}. Replaying the same feed is safe because
 * lifecycle application is idempotent.
 */
@Component
public class CsvHrConnector implements HrConnector {

    private static final String FEED = "demo/hr-events.csv";

    @Override
    public List<HrEvent> fetchEvents() {
        ClassPathResource resource = new ClassPathResource(FEED);
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(resource.getInputStream(), StandardCharsets.UTF_8))) {
            return reader.lines()
                    .skip(1)
                    .filter(line -> !line.isBlank() && !line.startsWith("#"))
                    .map(this::parse)
                    .toList();
        } catch (IOException e) {
            throw new IllegalStateException("Unable to read the mock HR feed " + FEED, e);
        }
    }

    private HrEvent parse(String line) {
        String[] columns = line.split(",", -1);
        if (columns.length != 6) {
            throw new IllegalStateException("Malformed HR feed line: " + line);
        }
        return new HrEvent(
                HrEventType.valueOf(columns[0].trim().toUpperCase(Locale.ROOT)),
                columns[1].trim(),
                columns[2].trim(),
                columns[3].trim(),
                columns[4].trim(),
                columns[5].trim());
    }
}
