package com.vivek.ztiam.authz;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import org.casbin.jcasbin.main.Enforcer;
import org.casbin.jcasbin.model.Model;

/**
 * Builds a Casbin {@link Enforcer} from the model and policy files, loading them from the classpath
 * (default) or from mounted files. Policies are code-reviewed artifacts, so there is no adapter
 * writing back to them: the enforcer is read-only by design.
 */
public final class PolicyLoader {

    private PolicyLoader() {
    }

    public static Enforcer load(String modelLocation, String policyLocation) {
        Model model = new Model();
        model.loadModelFromText(read(modelLocation));

        Enforcer enforcer = new Enforcer(model);
        for (String rawLine : read(policyLocation).split("\\R")) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            List<String> parts = Arrays.stream(line.split(",")).map(String::trim).toList();
            if (parts.size() < 4 || !"p".equals(parts.get(0))) {
                continue;
            }
            enforcer.addPolicy(parts.subList(1, parts.size()));
        }
        return enforcer;
    }

    /** Reads a {@code classpath:} resource, a {@code file:} URI or a plain filesystem path. */
    public static String read(String location) {
        try {
            if (location.startsWith("classpath:")) {
                String path = location.substring("classpath:".length());
                if (!path.startsWith("/")) {
                    path = "/" + path;
                }
                try (InputStream in = PolicyLoader.class.getResourceAsStream(path)) {
                    if (in == null) {
                        throw new IllegalStateException("Policy resource not found: " + location);
                    }
                    return new String(in.readAllBytes(), StandardCharsets.UTF_8);
                }
            }
            Path path = location.startsWith("file:") ? Path.of(URI.create(location)) : Path.of(location);
            return Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new UncheckedIOException("Could not read " + location, ex);
        }
    }
}
