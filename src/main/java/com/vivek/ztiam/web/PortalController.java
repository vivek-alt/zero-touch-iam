package com.vivek.ztiam.web;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.Resource;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Serves the user self-service portal (static HTML/JS/CSS under {@code /portal}, same model as the
 * admin console). The root path lands here after sign-in; the page itself requires authentication,
 * and only the {@code /api/me} family plus the console link for administrators is exposed to it.
 */
@Controller
public class PortalController {

    private final Resource index;

    public PortalController(@Value("classpath:static/portal/index.html") Resource index) {
        this.index = index;
    }

    @GetMapping("/")
    public String root() {
        return "redirect:/portal";
    }

    @GetMapping({"/portal", "/portal/"})
    public ResponseEntity<String> portal() throws IOException {
        return ResponseEntity.ok()
                .contentType(new MediaType(MediaType.TEXT_HTML, StandardCharsets.UTF_8))
                .body(index.getContentAsString(StandardCharsets.UTF_8));
    }
}
