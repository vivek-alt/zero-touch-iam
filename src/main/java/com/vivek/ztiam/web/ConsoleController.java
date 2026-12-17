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
 * Serves the admin console shell (its JS and CSS are static under {@code /console}). The page sits
 * behind the normal authenticated rule, so an anonymous browser gets the login form and resumes
 * here afterwards.
 */
@Controller
public class ConsoleController {

    private final Resource index;

    public ConsoleController(@Value("classpath:static/console/index.html") Resource index) {
        this.index = index;
    }

    @GetMapping("/")
    public String root() {
        return "redirect:/console";
    }

    @GetMapping({"/console", "/console/"})
    public ResponseEntity<String> console() throws IOException {
        return ResponseEntity.ok()
                .contentType(new MediaType(MediaType.TEXT_HTML, StandardCharsets.UTF_8))
                .body(index.getContentAsString(StandardCharsets.UTF_8));
    }
}
